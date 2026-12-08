//! Workspace build automation (`cargo xtask build-ebpf`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask must live in workspace root")
        .to_path_buf()
}

fn build_ebpf() -> Result<(), String> {
    let root = workspace_root();
    let ebpf_dir = root.join("kavach-ebpf");
    let out_dir = ebpf_dir.join("target");
    fs::create_dir_all(&out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;

    let vmlinux_h = out_dir.join("vmlinux.h");
    if !vmlinux_h.is_file() {
        println!(
            "Generating {} from /sys/kernel/btf/vmlinux...",
            vmlinux_h.display()
        );
        let output = Command::new("bpftool")
            .args([
                "btf",
                "dump",
                "file",
                "/sys/kernel/btf/vmlinux",
                "format",
                "c",
            ])
            .output()
            .map_err(|e| format!("failed to run bpftool: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "bpftool failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        fs::write(&vmlinux_h, &output.stdout)
            .map_err(|e| format!("write {}: {e}", vmlinux_h.display()))?;
    }

    let src_c = ebpf_dir.join("bpf/kavach_probes.bpf.c");
    let obj_o = out_dir.join("kavach_probes.bpf.o");
    println!("Compiling {} -> {}...", src_c.display(), obj_o.display());

    let status = Command::new("clang")
        .args([
            "-target",
            "bpf",
            "-O2",
            "-g",
            "-Wall",
            "-Werror",
            "-Wno-missing-declarations",
            "-D__TARGET_ARCH_x86",
            "-I",
        ])
        .arg(&out_dir)
        .arg("-c")
        .arg(&src_c)
        .arg("-o")
        .arg(&obj_o)
        .status()
        .map_err(|e| format!("failed to run clang: {e}"))?;

    if !status.success() {
        return Err(format!("clang failed with status {status}"));
    }

    println!("Built eBPF object: {}", obj_o.display());
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("build-ebpf") => {
            if let Err(err) = build_ebpf() {
                eprintln!("xtask error: {err}");
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!("Usage: cargo xtask <build-ebpf>");
            std::process::exit(2);
        }
    }
}
