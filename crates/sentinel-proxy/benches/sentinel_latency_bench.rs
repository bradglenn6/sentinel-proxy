use criterion::{black_box, criterion_group, criterion_main, Criterion};
use sentinel_core::{SentinelPolicy, StatelessEngine};

fn bench_sentinel_evaluation(c: &mut Criterion) {
    let mut group = c.benchmark_group("Sentinel Core Evaluation");

    // 1. Compile the default DFA and PII ruleset once outside the hot loop
    let engine = StatelessEngine::new();

    // 2. Simulate an unstructured payload containing an AWS API key
    let malicious_payload = "The architectural metadata maps to the following key: AKIA-IOSFODNN7EXAMPLE. Proceed with parsing.";

    // 3. Benchmark the full DFA + PII redaction path
    group.bench_function("DFA Regex & PII Redaction", |b| {
        b.iter(|| {
            let result = engine.inspect(black_box(malicious_payload), SentinelPolicy::Redact);
            black_box(result)
        })
    });

    // 4. Benchmark the strict fast-block path
    group.bench_function("DFA Regex Strict", |b| {
        b.iter(|| {
            let result = engine.inspect(black_box(malicious_payload), SentinelPolicy::Strict);
            black_box(result)
        })
    });

    group.finish();
}

criterion_group!(benches, bench_sentinel_evaluation);
criterion_main!(benches);
