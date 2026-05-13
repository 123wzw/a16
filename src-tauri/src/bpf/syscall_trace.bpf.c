#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 16
#define PATH_MAX 4096
#define TARGET_PATH "/etc/passwd"

struct event {
    u32 pid;
    char comm[TASK_COMM_LEN];
    char syscall[16];
    char details[PATH_MAX];
    u64 timestamp;
    u8 blocked;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u8);
} block_etc_passwd SEC(".maps");

static __always_inline void get_comm(char *comm) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    BPF_CORE_READ_STR_INTO(comm, task, comm);
}

static __always_inline int str_starts_with(const char *str, const char *prefix) {
    for (int i = 0; prefix[i] != '\0'; i++) {
        if (str[i] != prefix[i] || str[i] == '\0') {
            return 0;
        }
    }
    return 1;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct trace_event_raw_sys_enter *ctx) {
    struct event e = {};
    u64 id = bpf_get_current_pid_tgid();
    e.pid = id >> 32;
    e.timestamp = bpf_ktime_get_ns();
    e.blocked = 0;
    
    get_comm(e.comm);
    
    __builtin_memcpy(e.syscall, "execve", 6);
    
    const char *filename = (const char *)ctx->args[0];
    bpf_probe_read_user_str(&e.details, sizeof(e.details), filename);
    
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &e, sizeof(e));
    return 0;
}

SEC("lsm/path_open")
int BPF_PROG(block_path_open, struct path *path, int flags) {
    u32 key = 0;
    u8 *enabled = bpf_map_lookup_elem(&block_etc_passwd, &key);
    
    if (!enabled || !*enabled) {
        return 0;
    }
    
    struct event e = {};
    u64 id = bpf_get_current_pid_tgid();
    e.pid = id >> 32;
    e.timestamp = bpf_ktime_get_ns();
    
    get_comm(e.comm);
    __builtin_memcpy(e.syscall, "openat", 6);
    
    struct dentry *dentry = path->dentry;
    struct vfsmount *mnt = path->mnt;
    
    char *pathname = NULL;
    long len = bpf_d_path(&path->mnt, path->dentry, &e.details, sizeof(e.details));
    
    if (len > 0) {
        if (str_starts_with(e.details, TARGET_PATH)) {
            e.blocked = 1;
            bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &e, sizeof(e));
            return -EPERM;
        }
    }
    
    e.blocked = 0;
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &e, sizeof(e));
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat(struct trace_event_raw_sys_enter *ctx) {
    u32 key = 0;
    u8 *enabled = bpf_map_lookup_elem(&block_etc_passwd, &key);
    
    struct event e = {};
    u64 id = bpf_get_current_pid_tgid();
    e.pid = id >> 32;
    e.timestamp = bpf_ktime_get_ns();
    e.blocked = 0;
    
    get_comm(e.comm);
    
    __builtin_memcpy(e.syscall, "openat", 6);
    
    const char *filename = (const char *)ctx->args[1];
    bpf_probe_read_user_str(&e.details, sizeof(e.details), filename);
    
    if (enabled && *enabled && str_starts_with(e.details, TARGET_PATH)) {
        e.blocked = 1;
    }
    
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &e, sizeof(e));
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
char _version[] SEC("version") = "1.0.0";
