use criterion::{criterion_group, criterion_main, Criterion};
use rsdns::records::{data::*, RecordSet};
use rsdns_benches::*;

pub fn rrset_benchmark(c: &mut Criterion) {
    c.bench_function("a_4", |b| {
        b.iter(|| RecordSet::<A>::from_msg(&A_DOCS_RS[..]))
    });
    c.bench_function("a_miss_8", |b| {
        b.iter(|| RecordSet::<A>::from_msg(&AAAA_DOCS_RS[..]))
    });
    c.bench_function("aaaa_8", |b| {
        b.iter(|| RecordSet::<Aaaa>::from_msg(&AAAA_DOCS_RS[..]))
    });
    c.bench_function("aaaa_miss_4", |b| {
        b.iter(|| RecordSet::<Aaaa>::from_msg(&A_DOCS_RS[..]))
    });
    c.bench_function("a_cname_chain", |b| {
        b.iter(|| RecordSet::<A>::from_msg(&CNAME_CHAIN[..]))
    });
}

criterion_group!(benches, rrset_benchmark);
criterion_main!(benches);
