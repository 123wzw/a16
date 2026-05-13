mod bpf;

use libbpf_rs::PerfBufferBuilder;
use std::sync::{Arc, Mutex, Condvar, OnceLock};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

static BPF_SKEL: OnceLock<Arc<Mutex<Option<SyscallTraceSkel<'static>>>>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallEvent {
    pub pid: u32,
    pub comm: String,
    pub syscall: String,
    pub details: String,
    pub timestamp: u64,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BufferStats {
    pub current_size: usize,
    pub max_size: usize,
    pub overflow_count: u64,
    pub total_received: u64,
    pub total_sent: u64,
}

struct RingBuffer<T> {
    buffer: VecDeque<T>,
    capacity: usize,
    overflow_count: u64,
    total_received: u64,
}

impl<T> RingBuffer<T> {
    fn new(capacity: usize) -> Self {
        RingBuffer {
            buffer: VecDeque::with_capacity(capacity),
            capacity,
            overflow_count: 0,
            total_received: 0,
        }
    }

    fn push(&mut self, item: T) -> bool {
        self.total_received += 1;
        if self.buffer.len() >= self.capacity {
            self.overflow_count += 1;
            self.buffer.pop_front();
        }
        self.buffer.push_back(item);
        true
    }

    fn pop(&mut self) -> Option<T> {
        self.buffer.pop_front()
    }

    fn len(&self) -> usize {
        self.buffer.len()
    }

    fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    fn stats(&self) -> (usize, usize, u64, u64) {
        (self.buffer.len(), self.capacity, self.overflow_count, self.total_received)
    }
}

struct SharedBuffer {
    ring_buffer: Mutex<RingBuffer<SyscallEvent>>,
    condvar: Condvar,
    total_sent: Mutex<u64>,
}

impl SharedBuffer {
    fn new(capacity: usize) -> Self {
        SharedBuffer {
            ring_buffer: Mutex::new(RingBuffer::new(capacity)),
            condvar: Condvar::new(),
            total_sent: Mutex::new(0),
        }
    }

    fn push(&self, event: SyscallEvent) {
        let mut buffer = self.ring_buffer.lock().unwrap();
        buffer.push(event);
        self.condvar.notify_one();
    }

    fn pop_batch(&self, batch_size: usize, timeout: Duration) -> Vec<SyscallEvent> {
        let mut buffer = self.ring_buffer.lock().unwrap();
        let start = Instant::now();
        
        while buffer.is_empty() && start.elapsed() < timeout {
            buffer = self.condvar.wait_timeout(buffer, timeout).unwrap().0;
        }

        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            if let Some(event) = buffer.pop() {
                batch.push(event);
            } else {
                break;
            }
        }

        let mut total_sent = self.total_sent.lock().unwrap();
        *total_sent += batch.len() as u64;

        batch
    }

    fn get_stats(&self) -> BufferStats {
        let buffer = self.ring_buffer.lock().unwrap();
        let (current_size, max_size, overflow_count, total_received) = buffer.stats();
        let total_sent = *self.total_sent.lock().unwrap();
        
        BufferStats {
            current_size,
            max_size,
            overflow_count,
            total_received,
            total_sent,
        }
    }
}

struct AppState {
    is_monitoring: Arc<Mutex<bool>>,
    shared_buffer: Arc<SharedBuffer>,
    block_etc_passwd: Arc<Mutex<bool>>,
}

fn main() {
    let shared_buffer = Arc::new(SharedBuffer::new(10000));
    let skel_wrapper = Arc::new(Mutex::new(None));
    BPF_SKEL.set(skel_wrapper).unwrap();
    
    tauri::Builder::default()
        .manage(AppState {
            is_monitoring: Arc::new(Mutex::new(false)),
            shared_buffer: shared_buffer.clone(),
            block_etc_passwd: Arc::new(Mutex::new(false)),
        })
        .invoke_handler(tauri::generate_handler![
            start_monitoring,
            stop_monitoring,
            get_buffer_stats,
            set_block_etc_passwd,
            get_block_etc_passwd
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[tauri::command]
async fn start_monitoring(app: AppHandle, state: tauri::State<'_, AppState>) -> Result<(), String> {
    let mut is_monitoring = state.is_monitoring.lock().unwrap();
    if *is_monitoring {
        return Ok(());
    }
    *is_monitoring = true;

    let is_monitoring_clone = state.is_monitoring.clone();
    let shared_buffer_clone = state.shared_buffer.clone();
    let app_clone = app.clone();
    let skel_wrapper = BPF_SKEL.get().unwrap().clone();
    let initial_block_state = *state.block_etc_passwd.lock().unwrap();

    std::thread::spawn(move || {
        if let Err(e) = run_ebpf_monitoring(&shared_buffer_clone, &is_monitoring_clone, &skel_wrapper, initial_block_state) {
            eprintln!("eBPF monitoring error: {}", e);
        }
        let mut monitoring = is_monitoring_clone.lock().unwrap();
        *monitoring = false;
    });

    let is_monitoring_clone = state.is_monitoring.clone();
    let shared_buffer_clone = state.shared_buffer.clone();
    
    std::thread::spawn(move || {
        if let Err(e) = run_forwarding_thread(&app_clone, &shared_buffer_clone, &is_monitoring_clone) {
            eprintln!("Forwarding thread error: {}", e);
        }
    });

    Ok(())
}

#[tauri::command]
async fn set_block_etc_passwd(enabled: bool, state: tauri::State<'_, AppState>) -> Result<(), String> {
    *state.block_etc_passwd.lock().unwrap() = enabled;
    
    let skel_wrapper = BPF_SKEL.get().unwrap().lock().unwrap();
    if let Some(skel) = &*skel_wrapper {
        let key = 0u32;
        let value = enabled as u8;
        if let Err(e) = unsafe {
            libbpf_rs::Map::from_ptr(skel.maps().block_etc_passwd().as_mut() as *mut _)
                .update(&key.to_ne_bytes(), &value.to_ne_bytes(), libbpf_rs::MapFlags::empty())
        } {
            return Err(format!("Failed to update BPF map: {}", e));
        }
    }
    
    Ok(())
}

#[tauri::command]
async fn get_block_etc_passwd(state: tauri::State<'_, AppState>) -> Result<bool, String> {
    Ok(*state.block_etc_passwd.lock().unwrap())
}

#[tauri::command]
async fn stop_monitoring(state: tauri::State<'_, AppState>) -> Result<(), String> {
    let mut is_monitoring = state.is_monitoring.lock().unwrap();
    *is_monitoring = false;
    state.shared_buffer.condvar.notify_all();
    Ok(())
}

#[tauri::command]
async fn get_buffer_stats(state: tauri::State<'_, AppState>) -> Result<BufferStats, String> {
    Ok(state.shared_buffer.get_stats())
}

fn run_ebpf_monitoring(
    shared_buffer: &Arc<SharedBuffer>,
    is_monitoring: &Arc<Mutex<bool>>,
    skel_wrapper: &Arc<Mutex<Option<SyscallTraceSkel<'static>>>>,
    initial_block_state: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut skel_builder = SyscallTraceSkelBuilder::default();
    skel_builder.obj_builder.debug(true);
    
    let mut open_skel = skel_builder.open()?;
    let mut skel = open_skel.load()?;
    
    {
        let key = 0u32;
        let value = initial_block_state as u8;
        unsafe {
            libbpf_rs::Map::from_ptr(skel.maps().block_etc_passwd().as_mut() as *mut _)
                .update(&key.to_ne_bytes(), &value.to_ne_bytes(), libbpf_rs::MapFlags::empty())?;
        }
    }
    
    skel.attach()?;
    
    {
        let mut skel_guard = skel_wrapper.lock().unwrap();
        *skel_guard = Some(skel);
    }

    let shared_buffer_clone = shared_buffer.clone();
    let is_monitoring_clone = is_monitoring.clone();
    
    let perf_buffer = {
        let skel_guard = skel_wrapper.lock().unwrap();
        let skel = skel_guard.as_ref().unwrap();
        
        PerfBufferBuilder::new(unsafe { &mut *(skel.maps().events().as_mut() as *mut _) })
            .sample_pages(256)
            .lost_callback(move |_cpu, lost_count| {
                eprintln!("Perf Buffer lost {} events on CPU {}", lost_count, _cpu);
            })
            .build(move |_cpu, data| {
                if !*is_monitoring_clone.lock().unwrap() {
                    return;
                }
                
                if let Ok(event) = parse_event(data) {
                    shared_buffer_clone.push(event);
                }
            })?
    };

    while *is_monitoring.lock().unwrap() {
        perf_buffer.poll(Duration::from_millis(10))?;
    }
    
    {
        let mut skel_guard = skel_wrapper.lock().unwrap();
        *skel_guard = None;
    }

    Ok(())
}

fn run_forwarding_thread(
    app: &AppHandle,
    shared_buffer: &Arc<SharedBuffer>,
    is_monitoring: &Arc<Mutex<bool>>,
) -> Result<(), Box<dyn std::error::Error>> {
    const BATCH_SIZE: usize = 50;
    const TIMEOUT: Duration = Duration::from_millis(10);
    const BATCH_DELAY: Duration = Duration::from_millis(5);

    while *is_monitoring.lock().unwrap() {
        let batch = shared_buffer.pop_batch(BATCH_SIZE, TIMEOUT);
        
        if !batch.is_empty() {
            for event in batch {
                let _ = app.emit("syscall-event", event);
            }
            
            if *is_monitoring.lock().unwrap() {
                std::thread::sleep(BATCH_DELAY);
            }
        }
    }

    Ok(())
}

fn parse_event(data: &[u8]) -> Result<SyscallEvent, Box<dyn std::error::Error>> {
    if data.len() < 9 {
        return Err("Invalid event data".into());
    }

    let pid = u32::from_ne_bytes(data[0..4].try_into()?);
    
    let comm_end = 4 + 16;
    let comm_bytes = &data[4..comm_end];
    let comm = String::from_utf8_lossy(comm_bytes)
        .trim_end_matches('\0')
        .to_string();
    
    let syscall_end = comm_end + 16;
    let syscall_bytes = &data[comm_end..syscall_end];
    let syscall = String::from_utf8_lossy(syscall_bytes)
        .trim_end_matches('\0')
        .to_string();
    
    let details_end = syscall_end + 4096;
    let details_end = details_end.min(data.len() - 9);
    let details_bytes = &data[syscall_end..details_end];
    let details = String::from_utf8_lossy(details_bytes)
        .trim_end_matches('\0')
        .to_string();
    
    let blocked_offset = data.len() - 9;
    let blocked = data[blocked_offset] != 0;

    Ok(SyscallEvent {
        pid,
        comm,
        syscall,
        details,
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis() as u64,
        blocked,
    })
}
