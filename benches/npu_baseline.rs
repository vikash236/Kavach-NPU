use criterion::{Criterion, black_box, criterion_group, criterion_main};
use kavach_core::npu_backend::NpuEngine;

fn bench_npu_cpu_baseline(c: &mut Criterion) {
    let engine = NpuEngine::with_reference_model();
    let sample_io = [[64i8, 20, 10, 30]; 10];
    let sample_net = [[50i8, 10, 0, 0]; 32];
    let sample_audit = [[45i8, 5, 0, 0]; 16];

    let mut group = c.benchmark_group("npu_cpu_baseline");

    group.bench_function("head1_io_1x10x4_40B", |b| {
        b.iter(|| black_box(engine.run_io_inference(black_box(&sample_io))))
    });

    group.bench_function("head2_net_1x32x4_128B", |b| {
        b.iter(|| black_box(engine.run_net_inference(black_box(&sample_net))))
    });

    group.bench_function("head3_audit_1x16x4_64B", |b| {
        b.iter(|| black_box(engine.run_audit_inference(black_box(&sample_audit))))
    });

    group.bench_function("all_3heads_tick_232B", |b| {
        b.iter(|| {
            let io = engine.run_io_inference(black_box(&sample_io));
            let net = engine.run_net_inference(black_box(&sample_net));
            let aud = engine.run_audit_inference(black_box(&sample_audit));
            black_box((io, net, aud))
        })
    });

    group.bench_function("head2_batch16_2048B", |b| {
        let batch = [sample_net; 16];
        b.iter(|| {
            let mut acc = 0.0f32;
            for item in &batch {
                acc += engine.run_net_inference(black_box(item));
            }
            black_box(acc)
        })
    });

    group.bench_function("head2_batch64_8192B", |b| {
        let batch = [sample_net; 64];
        b.iter(|| {
            let mut acc = 0.0f32;
            for item in &batch {
                acc += engine.run_net_inference(black_box(item));
            }
            black_box(acc)
        })
    });

    // Synthetic larger dense INT8 GEMV / GEMM workloads to identify CPU compute scaling
    // vs XRT dispatch floor (~123 us single sync, ~42.5 us pipelined B=64).
    group.bench_function("synthetic_int8_gemv_256x256", |b| {
        let weights = vec![3i8; 256 * 256];
        let input = vec![5i8; 256];
        b.iter(|| {
            let mut sum = 0i32;
            for row in weights.as_chunks::<256>().0 {
                let mut dot = 0i32;
                for (w, x) in row.iter().zip(input.iter()) {
                    dot += (*w as i32) * (*x as i32);
                }
                sum = sum.wrapping_add(dot);
            }
            black_box(sum)
        })
    });

    group.bench_function("synthetic_int8_gemm_128x128x128", |b| {
        let lhs = vec![3i8; 128 * 128];
        let rhs = vec![5i8; 128 * 128];
        let mut out = vec![0i32; 128 * 128];
        b.iter(|| {
            out.fill(0);
            for i in 0..128 {
                let a_row = &lhs[i * 128..(i + 1) * 128];
                let c_row = &mut out[i * 128..(i + 1) * 128];
                for k in 0..128 {
                    let a = a_row[k] as i32;
                    let b_row = &rhs[k * 128..(k + 1) * 128];
                    for (c_val, &b_val) in c_row.iter_mut().zip(b_row.iter()) {
                        *c_val += a * (b_val as i32);
                    }
                }
            }
            black_box(out[0])
        })
    });

    group.finish();
}

criterion_group!(benches, bench_npu_cpu_baseline);
criterion_main!(benches);
