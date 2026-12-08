# FastFlowLM (`ROCm/FastFlowLM`) & XDNA 1 (Phoenix) Linux Research Notes

> **Context:** Notes from investigating `ROCm/FastFlowLM` (`flm-dev-kit/`) and the Linux XDNA 1 (`aie2` / `RyzenAI-npu1`) ecosystem for `Kavach-NPU`.

## 1. What FastFlowLM Open-Sourced (`flm-dev-kit/`)

`ROCm/FastFlowLM` made its NPU backend design open-source under MIT (with `mlir-aie` derivatives under their respective licenses):
- **`flm-dev-kit/`:** Engine libraries, NPU kernel sources, `.xclbin` containers, and the `Q4NX` weight converter.
- **`aiebu` & XRT Integration:** Prebuilt `aiebu` (AI Engine Buffer) link libraries and direct Linux `amdxdna` (`/dev/accel/accel0`) + XRT userspace plugin dispatch.

## 2. Critical Distinction: XDNA 2 vs. XDNA 1 (Our Hardware)

| Aspect | FastFlowLM Target | `Kavach-NPU` Target Machine |
| :--- | :--- | :--- |
| **NPU Generation** | **XDNA 2** (Ryzen AI 300: Strix Point, Strix Halo, Kraken Point) | **XDNA 1** (`RyzenAI-npu1`, Phoenix Ryzen 7 7840HS, PCI `1022:1502`) |
| **Out-of-the-Box LLM Kernels** | Supported natively in FLM | **Not supported** by stock FLM prebuilt kernels |
| **Linux Driver / Runtime** | `amdxdna` + XRT (`/dev/accel/accel0`) | **Already active on this host:** `amdxdna 2.25.260102.56`, XRT `2.25.37`, FW `1.5.5.391`, `6x5` topology |

## 3. What *Is* Reusable from FastFlowLM & Open XDNA 1 Tooling

Even though FLM targets XDNA 2 for LLMs, two paths are directly actionable for `Kavach-NPU`'s tiny 1D INT8 models (`[1, 10, 4]`, `[1, 32, 4]`, `[1, 16, 4]`):

1. **Host-Side XRT / `amdxdna` / `aiebu` Dispatch Patterns (`flm-dev-kit/`):**
   - Inspect how `flm-dev-kit` manages XRT device handles, BO (Buffer Object) zero-copy memory allocation, `aiebu` command buffers, and `.xclbin` loading via `/opt/xilinx/xrt/lib/libxrt_core.so` & `libxrt_driver_xdna.so` (notice `/opt/xilinx/xrt/lib/libaiebu.a` is already installed on this machine!).
2. **Actual XDNA 1 (`npu1`) Kernel Compilation:**
   - **`mlir-aie` / AMD IRON + `peano` (`llvm-aie`):** Open-source LLVM-based AIE compiler stack that genuinely supports **XDNA 1 / Phoenix (`npu1`)** on Linux to compile custom INT8 MatMul / 1D-CNN / TCN `.xclbin` kernels without proprietary toolchains.
   - **`open-xdna`:** Community reference project demonstrating verified XDNA 1 matrix-multiply bring-up on Linux over `amdxdna` + `libxrt_driver_xdna.so` (whose prerequisites are already satisfied on this Ubuntu host).
3. **ONNX Runtime + Vitis AI EP on Linux:**
   - Alternative higher-level path using `libonnxruntime.so` with Vitis AI EP (`ort::ep::Vitis`) if Phoenix `.xclbin` + `vaip_config.json` subgraphs are supplied cleanly.
