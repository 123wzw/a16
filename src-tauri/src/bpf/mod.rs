#[allow(warnings, unused)]
mod syscall_trace {
    include!(concat!(env!("OUT_DIR"), "/syscall_trace.skel.rs"));
}

pub use syscall_trace::*;
