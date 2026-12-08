# Linux XDNA 1 (`aie2`) Device Smoke Test & CPU vs. NPU Crossover Benchmark

**Date:** 2026-12-08  
**Hardware:** AMD Ryzen 7 7840HS (`Phoenix`), Integrated NPU `[0000:06:00.1]` `RyzenAI-npu1` (`aie2`, 6x5 array, PCI `1022:1502`, `/dev/accel/accel0`)  
**Software Stack:** XRT `2.25.37`, `amdxdna` `2.25.260102.56.release_20260630`, NPU Firmware `1.5.5.391`, Power Mode `default`  
**Decision:** Retain `NativeCpuBaseline` (`ExecutionProviderBackend::NativeCpuBaseline`) for Kavach-NPU's current 3-head INT8 scoring tensors (`[1, 10, 4]`, `[1, 32, 4]`, `[1, 16, 4]`). **No CPU-to-NPU crossover exists at current tensor sizes** because XRT/`amdxdna` kernel launch and BO synchronization impose an irreducible ~120–125 µs synchronous floor (or ~42.5 µs/op pipelined at B=64), whereas CPU evaluation takes ~18.6–33.2 ns per head (~80.2 ns per full 3-head tick).

---

## 1. Measurement Methodology & Reproducibility

Every latency and hardware claim in this document is reproducible from the repository root (`/home/hell-gamer/Projects/Kavach-NPU/Kavach-NPU`):

1. **Physical XDNA 1 Built-In Validation:**
   ```bash
   /opt/xilinx/xrt/bin/xrt-smi validate -d 0000:06:00.1
   ```
2. **Standalone XRT C++ Device Smoke & Dispatch Benchmark (`tools/npu-xrt-smoke`):**
   Opens `xrt::device("0000:06:00.1")`, registers `validate.xclbin` (`4171a2ec-87ca-06ef-4ff2-775a7b237135`) and loads `nop.elf` extracted from `/opt/xilinx/xrt/share/amdxdna/bins/xrt_smi_phx.a`, constructs `xrt::hw_context` + `xrt::ext::kernel(..., "DPU")`, allocates `xrt::ext::bo` host buffers, verifies `ERT_CMD_STATE_COMPLETED` and readback, and sweeps pre-bound dispatch, end-to-end synchronous BO sync + execution (40 B to 1 MiB), and pipelined batches (`B=16`, `B=64`):
   ```bash
   make -C tools/npu-xrt-smoke run
   ```
3. **Kavach Release-Mode CPU Baseline Probe & Criterion Microbenchmarks:**
   ```bash
   cargo run --release -- npu-check
   cargo bench --bench npu_baseline
   ```

---

## 2. Raw Observed Outputs

### 2.1 `xrt-smi validate -d 0000:06:00.1`
```text
Validate Device           : [0000:06:00.1]
    Platform              : RyzenAI-npu1
    Power Mode            : default
-------------------------------------------------------------------------------
Test 1 [0000:06:00.1]     : latency 
    Details               : Average latency: 121.0 us
    Test Status           : [PASSED]
-------------------------------------------------------------------------------
Test 2 [0000:06:00.1]     : throughput 
    Details               : Average throughput: 17933.0 op/s
    Test Status           : [PASSED]
```

### 2.2 `tools/npu-xrt-smoke` (`./build/xrt_smoke`)
```text
device_bdf=0000:06:00.1
device_name=RyzenAI-npu1
xclbin_uuid=4171a2ec-87ca-06ef-4ff2-775a7b237135
kernel=DPU
smoke_verify=ERT_CMD_STATE_COMPLETED bo_readback_bytes=20
xrt_kernel_dispatch_only: min=99.85 us, p50=120.54 us, mean=123.89 us, p95=154.20 us, p99=198.89 us, max=429.48 us, throughput=8071.61 op/s
xrt_e2e_sync_40B: min=100.59 us, p50=122.48 us, mean=124.22 us, p95=151.91 us, p99=198.84 us, max=522.26 us, throughput=8050.43 op/s
xrt_e2e_sync_64B: min=101.38 us, p50=121.59 us, mean=125.67 us, p95=176.18 us, p99=201.15 us, max=306.37 us, throughput=7957.47 op/s
xrt_e2e_sync_128B: min=100.15 us, p50=118.72 us, mean=123.26 us, p95=155.44 us, p99=201.33 us, max=276.38 us, throughput=8112.64 op/s
xrt_e2e_sync_4096B: min=102.40 us, p50=123.41 us, mean=128.07 us, p95=183.21 us, p99=211.97 us, max=363.70 us, throughput=7807.99 op/s
xrt_e2e_sync_65536B: min=114.31 us, p50=141.87 us, mean=144.78 us, p95=182.03 us, p99=210.00 us, max=314.71 us, throughput=6906.99 op/s
xrt_e2e_sync_1048576B: min=241.88 us, p50=306.82 us, mean=335.82 us, p95=458.26 us, p99=518.38 us, max=876.18 us, throughput=2977.77 op/s
xrt_pipelined_per_item_B16: min=44.64 us, p50=45.22 us, mean=45.23 us, p95=45.69 us, p99=46.24 us, max=46.45 us, throughput=22108.37 op/s
xrt_pipelined_per_item_B64: min=42.14 us, p50=42.45 us, mean=42.49 us, p95=42.67 us, p99=42.85 us, max=48.51 us, throughput=23535.32 op/s
```

### 2.3 `cargo run --release -- npu-check`
```text
=== Kavach-NPU Hardware & Runtime Probe ===
  Hardware Device Detected: YES (PCI VEN_1022 DEV_1502 - AMD IPU)
  NPU Driver Version:       2.25.260102.56.release_20260630,88dda53eee336c998abca38c71d5bc79fb3633b8
  Runtime Bin Directory:    /opt/xilinx/xrt
  Phoenix xclbin Bitstream: MISSING
  Active Execution Engine:  Native SIMD CPU Baseline
  ONNX Runtime Provider:    Pure Rust Baseline (build with --features npu-hardware for DirectML/NPU)
-------------------------------------------
Running Live Inference Smoke Test (3 Heads)...
  [+] Head 1 (Tripwire I/O Autoencoder):     score=0.4236, latency=331ns
  [+] Head 2 (Beacon C2 Network TCN):        score=0.3937, latency=250ns
  [+] Head 3 (Event Sequence Embedding):     score=0.3543, latency=100ns
```

### 2.4 `cargo bench --bench npu_baseline` (Criterion Release Mode)
```text
npu_cpu_baseline/head1_io_1x10x4_40B
                        time:   [18.442 ns 18.554 ns 18.661 ns]
npu_cpu_baseline/head2_net_1x32x4_128B
                        time:   [33.095 ns 33.170 ns 33.252 ns]
npu_cpu_baseline/head3_audit_1x16x4_64B
                        time:   [22.194 ns 22.302 ns 22.416 ns]
npu_cpu_baseline/all_3heads_tick_232B
                        time:   [79.752 ns 80.188 ns 80.648 ns]
npu_cpu_baseline/head2_batch16_2048B
                        time:   [504.54 ns 505.56 ns 506.70 ns]
npu_cpu_baseline/head2_batch64_8192B
                        time:   [2.1018 µs 2.1090 µs 2.1175 µs]
npu_cpu_baseline/synthetic_int8_gemv_256x256
                        time:   [4.8467 µs 4.8505 µs 4.8549 µs]
npu_cpu_baseline/synthetic_int8_gemm_128x128x128
                        time:   [328.21 µs 329.97 µs 331.87 µs]
```

---

## 3. CPU vs. XDNA 1 Crossover Analysis

| Workload | Payload Size | CPU Baseline (Release Mean) | XRT / XDNA 1 `nop.elf` Sync Mean | Ratio (XRT / CPU) | Winner |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Head 1 (`[1, 10, 4]` INT8) | 40 B | **18.55 ns** (`331 ns` cold) | 124.22 µs | ~6,695× slower on XRT | **CPU** |
| Head 2 (`[1, 32, 4]` INT8) | 128 B | **33.17 ns** (`250 ns` cold) | 123.26 µs | ~3,716× slower on XRT | **CPU** |
| Head 3 (`[1, 16, 4]` INT8) | 64 B | **22.30 ns** (`100 ns` cold) | 125.67 µs | ~5,635× slower on XRT | **CPU** |
| All 3 Heads (1 telemetry tick) | 232 B | **80.19 ns** | ~124–372 µs | >1,546× slower on XRT | **CPU** |
| Head 2 Batch 16 (pipelined XRT) | 2,048 B | **0.51 µs** total | 723.7 µs total (`45.23 µs/op`) | ~1,430× slower on XRT | **CPU** |
| Head 2 Batch 64 (pipelined XRT) | 8,192 B | **2.11 µs** total | 2,719 µs total (`42.49 µs/op`) | ~1,289× slower on XRT | **CPU** |

### Why No Crossover Exists for Current Models — And When One Appears

1. **Dispatch & `amdxdna` IOCTL Floor:** Even with zero compute (`nop.elf`), a single synchronous `run.start() + run.wait()` over `/dev/accel/accel0` takes **~120–125 µs** (`99.85 µs` minimum observed), dominated by kernel DRM ioctl submission, firmware mailbox round-trip, and completion interrupt wakeup. Even 64-deep async pipelining only amortizes dispatch overhead to **~42.5 µs per item**.
2. **Current Kavach Models Are Arithmetic-Tiny:** The three current scoring heads process 40 B, 128 B, and 64 B INT8 slices in **~80 ns** combined on a Zen 4 core (`Ryzen 7 7840HS`). Offloading them individually—or even batched at `B=64`—to XDNA 1 cannot beat pure dispatch latency.
3. **Crossover Criterion for Future Workloads:** CPU compute on Zen 4 first surpasses the **~125 µs** synchronous XRT dispatch + BO sync floor only when per-submission INT8 arithmetic reaches roughly **1M+ MACs** (for comparison, `synthetic_int8_gemm_128x128x128` = ~2.10M MACs takes **330 µs** in naive scalar Rust, or smaller quantized workloads using AVX-VNNI). Once Kavach replaces its sub-kilobyte linear heads with multi-layer quantized models (e.g., transformer/TCN sequence encoders or batched 4 KiB+ entropy autoencoders exceeding ~150 µs CPU execution time per batch), XDNA 1 offload via `xrt_smoke`'s `xrt::ext::kernel` / custom AIE2 `.xclbin` becomes latency-positive and power-efficient.
