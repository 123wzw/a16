use libbpf_cargo::SkeletonBuilder;
use std::path::PathBuf;

fn main() {
    let mut src = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    src.push("src/bpf/syscall_trace.bpf.c");

    let mut out = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    out.push("src/bpf");

    SkeletonBuilder::new()
        .source(&src)
        .build_and_generate(&out)
        .expect("Failed to build BPF skeleton");

    println!("cargo:rerun-if-changed={}", src.display());
    tauri_build::build()
}
