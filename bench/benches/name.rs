use criterion::{criterion_group, criterion_main, Criterion};
use rsdns::{message::reader::MessageIterator, names::Name};
use rsdns_benches::*;
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    hint::black_box,
    str::FromStr,
};

const SHORT: &str = "docs.rs.";
const LONG: &str = "www.microsoft.com-c-3.edgekey.net.globalredir.akadns.net.";

fn owner_names(msg: &[u8]) -> Vec<Name> {
    MessageIterator::new(msg)
        .unwrap()
        .records()
        .map(|r| Name::from_str(&r.unwrap().1.name.to_string()).unwrap())
        .collect()
}

pub fn name_benchmark(c: &mut Criterion) {
    let short = Name::from_str(SHORT).unwrap();
    let long = Name::from_str(LONG).unwrap();
    let long_upper = Name::from_str(&LONG.to_uppercase()).unwrap();
    let names = owner_names(&BBC_COM[..]);

    c.bench_function("name_from_str_short", |b| {
        b.iter(|| Name::from_str(black_box(SHORT)))
    });
    c.bench_function("name_from_str_long", |b| {
        b.iter(|| Name::from_str(black_box(LONG)))
    });
    c.bench_function("name_to_string_short", |b| {
        b.iter(|| black_box(&short).to_string())
    });
    c.bench_function("name_to_string_long", |b| {
        b.iter(|| black_box(&long).to_string())
    });
    c.bench_function("name_clone_long", |b| b.iter(|| black_box(&long).clone()));
    c.bench_function("name_eq_long", |b| {
        b.iter(|| black_box(&long) == black_box(&long_upper))
    });
    c.bench_function("name_hash_long", |b| {
        b.iter(|| {
            let mut h = DefaultHasher::new();
            black_box(&long).hash(&mut h);
            h.finish()
        })
    });
    c.bench_function("name_sort_bbc_com", |b| {
        b.iter(|| {
            let mut v = names.clone();
            v.sort();
            v
        })
    });
}

criterion_group!(benches, name_benchmark);
criterion_main!(benches);
