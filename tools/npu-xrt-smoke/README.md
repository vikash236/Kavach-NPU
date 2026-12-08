# `tools/npu-xrt-smoke` — Physical XDNA 1 XRT Device Smoke Test

Standalone C++17 harness proving physical AMD XDNA 1 (`aie2` / `RyzenAI-npu1`) execution through XRT and `/opt/xilinx/xrt/lib/libxrt_coreutil.so` without requiring `/opt/xilinx/xrt` during `cargo test --workspace`.

## Prerequisites

- AMD `amdxdna` kernel driver exposing `/dev/accel/accel0` (read/write permissions via `render` group or udev rule)
- XRT runtime installed under `/opt/xilinx/xrt` including `/opt/xilinx/xrt/share/amdxdna/bins/xrt_smi_phx.a`
- `g++`, `ar`, and `libuuid` (`uuid-dev`)

## Build & Run

```bash
make -C tools/npu-xrt-smoke run
```

`Makefile` extracts `validate.xclbin` and `nop.elf` from `/opt/xilinx/xrt/share/amdxdna/bins/xrt_smi_phx.a` into `tools/npu-xrt-smoke/build/` (gitignored), compiles `xrt_smoke`, executes one functional verification run (`ERT_CMD_STATE_COMPLETED` + BO readback), and measures kernel dispatch, end-to-end BO sync (40 B to 1 MiB), and pipelined batch (`B=16`, `B=64`) latencies.
