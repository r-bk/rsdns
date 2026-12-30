use criterion::{criterion_group, criterion_main, Criterion};
use rsdns::{
    message::reader::{MessageIterator, MessageReader},
    records::{
        data::{Aaaa, Cname, Ns, Txt, A},
        Type,
    },
};
use rsdns_benches::*;
use std::hint::black_box;

fn keep_records(msgs: &[&[u8]]) -> Vec<Vec<impl Sized>> {
    msgs.iter()
        .map(|msg| {
            MessageIterator::new(msg)
                .unwrap()
                .records()
                .map(|r| r.unwrap())
                .collect()
        })
        .collect()
}

fn read_records(msg: &[u8]) -> usize {
    let mi = MessageIterator::new(msg).unwrap();
    let mut count = 0;
    for r in mi.records() {
        black_box(r.unwrap());
        count += 1;
    }
    count
}

fn read_records_ref(msg: &[u8]) -> usize {
    let mut mr = MessageReader::new(msg).unwrap();
    mr.header().unwrap();
    mr.skip_questions().unwrap();
    let mut count = 0;
    while mr.has_records() {
        let h = mr.record_header_ref().unwrap();
        black_box(h.name());
        let m = h.marker();
        let t = m.rtype();
        if t == Type::A {
            black_box(mr.record_data::<A>(m).unwrap());
        } else if t == Type::AAAA {
            black_box(mr.record_data::<Aaaa>(m).unwrap());
        } else if t == Type::NS {
            black_box(mr.record_data::<Ns>(m).unwrap());
        } else if t == Type::CNAME {
            black_box(mr.record_data::<Cname>(m).unwrap());
        } else if t == Type::TXT {
            black_box(mr.record_data::<Txt>(m).unwrap());
        } else {
            mr.skip_record_data(m).unwrap();
        }
        count += 1;
    }
    count
}

pub fn records_benchmark(c: &mut Criterion) {
    c.bench_function("records_a_docs_rs", |b| {
        b.iter(|| read_records(black_box(&A_DOCS_RS[..])))
    });
    c.bench_function("records_bbc_com", |b| {
        b.iter(|| read_records(black_box(&BBC_COM[..])))
    });
    c.bench_function("records_cname_chain", |b| {
        b.iter(|| read_records(black_box(&CNAME_CHAIN[..])))
    });
    c.bench_function("records_txt_example_com", |b| {
        b.iter(|| read_records(black_box(&TXT_EXAMPLE_COM[..])))
    });

    c.bench_function("records_ref_a_docs_rs", |b| {
        b.iter(|| read_records_ref(black_box(&A_DOCS_RS[..])))
    });
    c.bench_function("records_ref_bbc_com", |b| {
        b.iter(|| read_records_ref(black_box(&BBC_COM[..])))
    });
    c.bench_function("records_ref_cname_chain", |b| {
        b.iter(|| read_records_ref(black_box(&CNAME_CHAIN[..])))
    });
    c.bench_function("records_ref_txt_example_com", |b| {
        b.iter(|| read_records_ref(black_box(&TXT_EXAMPLE_COM[..])))
    });

    let msgs: Vec<&[u8]> = [&BBC_COM[..], &CNAME_CHAIN[..]].repeat(32);
    c.bench_function("records_keep_64", |b| {
        b.iter(|| keep_records(black_box(&msgs)))
    });
}

criterion_group!(benches, records_benchmark);
criterion_main!(benches);
