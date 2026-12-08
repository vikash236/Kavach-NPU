// Reproducible XDNA 1 (aie2 / RyzenAI-npu1) XRT smoke test & latency harness.
//
// Proves physical device communication over /dev/accel/accel* via XRT C++ API:
//   1. xrt::device open
//   2. xrt::device::register_xclbin
//   3. xrt::hw_context + xrt::elf + xrt::module + xrt::ext::kernel
//   4. xrt::ext::bo host_only allocation, host write, XCL_BO_SYNC_BO_TO_DEVICE,
//      kernel launch, ERT_CMD_STATE_COMPLETED verification, and
//      XCL_BO_SYNC_BO_FROM_DEVICE + host readback
//   5. Warmup + N iterations latency percentiles (min, p50, mean, p95, p99, max)
//      and pipelined batch latency for end-to-end CPU-vs-NPU crossover evaluation.

#include "xrt/xrt_bo.h"
#include "xrt/xrt_device.h"
#include "xrt/xrt_kernel.h"
#include "xrt/experimental/xrt_elf.h"
#include "xrt/experimental/xrt_ext.h"
#include "xrt/experimental/xrt_hw_context.h"
#include "xrt/experimental/xrt_module.h"
#include "xrt/experimental/xrt_xclbin.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

struct Options {
  std::string device = "0000:06:00.1";
  std::string xclbin;
  std::string elf;
  std::string kernel = "DPU";
  size_t warmup = 50;
  size_t iters = 1000;
};

void print_usage(const char* argv0) {
  std::cerr << "Usage: " << argv0
            << " --xclbin <path> --elf <path> [--device <bdf|idx>] [--kernel <name>]"
            << " [--warmup <n>] [--iters <n>]\n";
}

Options parse_args(int argc, char** argv) {
  Options opts;
  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    auto need_val = [&](const std::string& flag) -> std::string {
      if (i + 1 >= argc) {
        throw std::runtime_error("missing value for " + flag);
      }
      return argv[++i];
    };
    if (arg == "--device") {
      opts.device = need_val(arg);
    } else if (arg == "--xclbin") {
      opts.xclbin = need_val(arg);
    } else if (arg == "--elf") {
      opts.elf = need_val(arg);
    } else if (arg == "--kernel") {
      opts.kernel = need_val(arg);
    } else if (arg == "--warmup") {
      opts.warmup = std::stoull(need_val(arg));
    } else if (arg == "--iters") {
      opts.iters = std::stoull(need_val(arg));
    } else if (arg == "--help" || arg == "-h") {
      print_usage(argv[0]);
      std::exit(0);
    } else {
      throw std::runtime_error("unknown argument: " + arg);
    }
  }
  if (opts.xclbin.empty() || opts.elf.empty()) {
    throw std::runtime_error("both --xclbin and --elf are required");
  }
  return opts;
}

struct Stats {
  double min_us = 0.0;
  double p50_us = 0.0;
  double mean_us = 0.0;
  double p95_us = 0.0;
  double p99_us = 0.0;
  double max_us = 0.0;
  double ops_per_sec = 0.0;
};

Stats compute_stats(std::vector<double> samples_us) {
  Stats s;
  if (samples_us.empty()) {
    return s;
  }
  std::sort(samples_us.begin(), samples_us.end());
  const size_t n = samples_us.size();
  auto pct = [&](double p) -> double {
    const size_t idx = std::min(n - 1, static_cast<size_t>(p * static_cast<double>(n - 1)));
    return samples_us[idx];
  };
  const double sum = std::accumulate(samples_us.begin(), samples_us.end(), 0.0);
  s.min_us = samples_us.front();
  s.p50_us = pct(0.50);
  s.mean_us = sum / static_cast<double>(n);
  s.p95_us = pct(0.95);
  s.p99_us = pct(0.99);
  s.max_us = samples_us.back();
  s.ops_per_sec = (s.mean_us > 0.0) ? (1'000'000.0 / s.mean_us) : 0.0;
  return s;
}

void print_stats(const std::string& label, const Stats& s) {
  std::cout << std::fixed << std::setprecision(2)
            << label
            << ": min=" << s.min_us << " us"
            << ", p50=" << s.p50_us << " us"
            << ", mean=" << s.mean_us << " us"
            << ", p95=" << s.p95_us << " us"
            << ", p99=" << s.p99_us << " us"
            << ", max=" << s.max_us << " us"
            << ", throughput=" << s.ops_per_sec << " op/s\n";
}

}  // namespace

int main(int argc, char** argv) {
  try {
    const Options opts = parse_args(argc, argv);

    xrt::device device(opts.device);
    const std::string bdf = device.get_info<xrt::info::device::bdf>();
    const std::string dev_name = device.get_info<xrt::info::device::name>();

    xrt::xclbin xclbin(opts.xclbin);
    xrt::uuid xclbin_uuid = device.register_xclbin(xclbin);
    xrt::hw_context hwctx(device, xclbin_uuid);

    xrt::elf elf(opts.elf);
    xrt::module mod(elf);
    xrt::ext::kernel krnl(hwctx, mod, opts.kernel);

    std::cout << "device_bdf=" << bdf << "\n";
    std::cout << "device_name=" << dev_name << "\n";
    std::cout << "xclbin_uuid=" << xclbin_uuid.to_string() << "\n";
    std::cout << "kernel=" << krnl.get_name() << "\n";

    // Buffers matching amdxdna recipe_latency.json (DPU opcode=3 + argidx 3..7).
    // Verify both tiny Kavach-scale payload (40/64/128 B) and larger BOs.
    const size_t min_bo_bytes = 20;
    xrt::bo ifm_bo = xrt::ext::bo(device, min_bo_bytes);
    xrt::bo param_bo = xrt::ext::bo(device, min_bo_bytes);
    xrt::bo ofm_bo = xrt::ext::bo(device, min_bo_bytes);
    xrt::bo inter_bo = xrt::ext::bo(device, min_bo_bytes);
    xrt::bo mc_bo = xrt::ext::bo(device, min_bo_bytes);

    std::vector<uint8_t> init_pattern(min_bo_bytes, 0x5A);
    std::vector<uint8_t> out_readback(min_bo_bytes, 0);
    ifm_bo.write(init_pattern.data(), min_bo_bytes, 0);
    ifm_bo.sync(XCL_BO_SYNC_BO_TO_DEVICE);
    param_bo.sync(XCL_BO_SYNC_BO_TO_DEVICE);
    inter_bo.sync(XCL_BO_SYNC_BO_TO_DEVICE);
    mc_bo.sync(XCL_BO_SYNC_BO_TO_DEVICE);

    xrt::run run(krnl);
    const int opcode = 3;
    run.set_arg(0, opcode);
    run.set_arg(3, ifm_bo);
    run.set_arg(4, param_bo);
    run.set_arg(5, ofm_bo);
    run.set_arg(6, inter_bo);
    run.set_arg(7, mc_bo);

    // Single verification run
    run.start();
    const ert_cmd_state state = run.wait();
    if (state != ERT_CMD_STATE_COMPLETED) {
      std::cerr << "smoke run failed with ert_cmd_state=" << static_cast<int>(state) << "\n";
      return 2;
    }
    ofm_bo.sync(XCL_BO_SYNC_BO_FROM_DEVICE);
    ofm_bo.read(out_readback.data(), min_bo_bytes, 0);
    std::cout << "smoke_verify=ERT_CMD_STATE_COMPLETED bo_readback_bytes=" << out_readback.size() << "\n";

    // Warmup
    for (size_t i = 0; i < opts.warmup; ++i) {
      run.start();
      if (run.wait() != ERT_CMD_STATE_COMPLETED) {
        std::cerr << "warmup failure at iter " << i << "\n";
        return 3;
      }
    }

    // 1. Kernel dispatch latency (pre-bound BOs: start + wait)
    std::vector<double> dispatch_us;
    dispatch_us.reserve(opts.iters);
    for (size_t i = 0; i < opts.iters; ++i) {
      const auto t0 = std::chrono::steady_clock::now();
      run.start();
      const ert_cmd_state st = run.wait();
      const auto t1 = std::chrono::steady_clock::now();
      if (st != ERT_CMD_STATE_COMPLETED) {
        std::cerr << "dispatch benchmark failed at iter " << i << "\n";
        return 4;
      }
      dispatch_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }
    print_stats("xrt_kernel_dispatch_only", compute_stats(dispatch_us));

    // 2. End-to-end synchronous cycle across Kavach & larger payload sizes:
    //    BO::write + sync(TO_DEVICE) + start + wait + sync(FROM_DEVICE) + BO::read
    for (size_t payload_bytes : {size_t{40}, size_t{64}, size_t{128}, size_t{4096}, size_t{65536}, size_t{1048576}}) {
      xrt::bo in_b = xrt::ext::bo(device, payload_bytes);
      xrt::bo out_b = xrt::ext::bo(device, payload_bytes);
      std::vector<uint8_t> host_in(payload_bytes, 0x11);
      std::vector<uint8_t> host_out(payload_bytes, 0);

      xrt::run io_run(krnl);
      io_run.set_arg(0, opcode);
      io_run.set_arg(3, in_b);
      io_run.set_arg(4, param_bo);
      io_run.set_arg(5, out_b);
      io_run.set_arg(6, inter_bo);
      io_run.set_arg(7, mc_bo);

      for (size_t w = 0; w < 20; ++w) {
        in_b.write(host_in.data(), payload_bytes, 0);
        in_b.sync(XCL_BO_SYNC_BO_TO_DEVICE);
        io_run.start();
        io_run.wait();
        out_b.sync(XCL_BO_SYNC_BO_FROM_DEVICE);
        out_b.read(host_out.data(), payload_bytes, 0);
      }

      const size_t io_iters = (payload_bytes >= 1048576) ? std::min<size_t>(opts.iters, 200) : opts.iters;
      std::vector<double> e2e_us;
      e2e_us.reserve(io_iters);
      for (size_t i = 0; i < io_iters; ++i) {
        const auto t0 = std::chrono::steady_clock::now();
        in_b.write(host_in.data(), payload_bytes, 0);
        in_b.sync(XCL_BO_SYNC_BO_TO_DEVICE);
        io_run.start();
        const ert_cmd_state st = io_run.wait();
        out_b.sync(XCL_BO_SYNC_BO_FROM_DEVICE);
        out_b.read(host_out.data(), payload_bytes, 0);
        const auto t1 = std::chrono::steady_clock::now();
        if (st != ERT_CMD_STATE_COMPLETED) {
          std::cerr << "e2e failed payload=" << payload_bytes << "\n";
          return 5;
        }
        e2e_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
      }
      print_stats("xrt_e2e_sync_" + std::to_string(payload_bytes) + "B", compute_stats(e2e_us));
    }

    // 3. Pipelined batch submission (amortizing host->ioctl wakeup overhead across B runs)
    for (size_t batch : {size_t{16}, size_t{64}}) {
      std::vector<xrt::run> runs;
      runs.reserve(batch);
      for (size_t b = 0; b < batch; ++b) {
        xrt::run r(krnl);
        r.set_arg(0, opcode);
        r.set_arg(3, ifm_bo);
        r.set_arg(4, param_bo);
        r.set_arg(5, ofm_bo);
        r.set_arg(6, inter_bo);
        r.set_arg(7, mc_bo);
        runs.push_back(std::move(r));
      }

      const size_t batch_iters = 100;
      std::vector<double> per_item_us;
      per_item_us.reserve(batch_iters);
      for (size_t i = 0; i < batch_iters; ++i) {
        const auto t0 = std::chrono::steady_clock::now();
        for (auto& r : runs) {
          r.start();
        }
        for (auto& r : runs) {
          if (r.wait() != ERT_CMD_STATE_COMPLETED) {
            std::cerr << "pipelined batch failed\n";
            return 6;
          }
        }
        const auto t1 = std::chrono::steady_clock::now();
        const double total_us = std::chrono::duration<double, std::micro>(t1 - t0).count();
        per_item_us.push_back(total_us / static_cast<double>(batch));
      }
      print_stats("xrt_pipelined_per_item_B" + std::to_string(batch), compute_stats(per_item_us));
    }

    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "XRT smoke test error: " << ex.what() << "\n";
    return 1;
  }
}
