// SPDX-License-Identifier: GPL-3.0-only
//! Checks the Rust codec against vectors produced by the reference C codec
//! (nanors, commit a9b1636f9c98dbfdd0daeaf6982ccd24d1c30f29; see
//! `fixtures/fec_vectors_gen.c`).
//!
//! Fixture format (little-endian): `"FECV"`, u32 version (1), u32 case count;
//! per case: u16 data shards, u16 parity shards, u32 block size, u16 pattern
//! count, data shards, parity shards (as encoded by the C), then per pattern
//! `data + parity` bytes where 1 marks a missing shard.

use wittycouch_host::fec::{FecError, ReedSolomon};

static FIXTURE: &[u8] = include_bytes!("fixtures/fec_vectors.bin");

struct Case {
    ds: usize,
    ps: usize,
    bs: usize,
    shards: Vec<Vec<u8>>,
    patterns: Vec<Vec<bool>>,
}

fn parse() -> Vec<Case> {
    let mut pos = 0;
    let mut take = |n: usize| {
        let s = &FIXTURE[pos..pos + n];
        pos += n;
        s
    };
    let u16le = |b: &[u8]| u16::from_le_bytes([b[0], b[1]]) as usize;
    let u32le = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
    assert_eq!(take(4), b"FECV");
    assert_eq!(u32le(take(4)), 1);
    let n = u32le(take(4));
    let mut cases = Vec::new();
    for _ in 0..n {
        let ds = u16le(take(2));
        let ps = u16le(take(2));
        let bs = u32le(take(4));
        let np = u16le(take(2));
        let shards = (0..ds + ps).map(|_| take(bs).to_vec()).collect();
        let patterns = (0..np)
            .map(|_| take(ds + ps).iter().map(|&b| b != 0).collect())
            .collect();
        cases.push(Case {
            ds,
            ps,
            bs,
            shards,
            patterns,
        });
    }
    assert_eq!(pos, FIXTURE.len());
    cases
}

fn views(bufs: &mut [Vec<u8>]) -> Vec<&mut [u8]> {
    bufs.iter_mut().map(|b| &mut b[..]).collect()
}

#[test]
fn encode_matches_c() {
    for c in parse() {
        let rs = ReedSolomon::new(c.ds, c.ps).unwrap();
        let mut bufs = c.shards.clone();
        for p in &mut bufs[c.ds..] {
            p.fill(0xEE);
        }
        rs.encode(&mut views(&mut bufs)).unwrap();
        assert_eq!(bufs, c.shards, "{}+{} bs {}", c.ds, c.ps, c.bs);
    }
}

#[test]
fn reconstruct_matches_original() {
    for c in parse() {
        let rs = ReedSolomon::new(c.ds, c.ps).unwrap();
        for (k, pat) in c.patterns.iter().enumerate() {
            let mut bufs = c.shards.clone();
            for (b, &m) in bufs.iter_mut().zip(pat) {
                if m {
                    b.fill(0xA5);
                }
            }
            rs.reconstruct(&mut views(&mut bufs), pat).unwrap();
            assert_eq!(
                bufs[..c.ds],
                c.shards[..c.ds],
                "{}+{} bs {} pattern {k}",
                c.ds,
                c.ps,
                c.bs
            );
            // parity is untouched (missing parity keeps its filler)
            for i in c.ds..c.ds + c.ps {
                let expect = if pat[i] {
                    vec![0xA5; c.bs]
                } else {
                    c.shards[i].clone()
                };
                assert_eq!(bufs[i], expect);
            }
        }
    }
}

#[test]
fn too_many_missing_errors() {
    let rs = ReedSolomon::new(4, 2).unwrap();
    let mut bufs = vec![vec![1u8; 8]; 6];
    // three data missing, two parity
    let missing = [true, true, true, false, false, false];
    assert_eq!(
        rs.reconstruct(&mut views(&mut bufs), &missing),
        Err(FecError::TooManyMissing)
    );
    // two data missing but one parity lost too
    let missing = [true, true, false, false, true, false];
    assert_eq!(
        rs.reconstruct(&mut views(&mut bufs), &missing),
        Err(FecError::TooManyMissing)
    );
}

#[test]
fn bad_inputs_error() {
    let rs = ReedSolomon::new(2, 1).unwrap();
    let mut bufs = vec![vec![0u8; 4]; 2];
    assert_eq!(rs.encode(&mut views(&mut bufs)), Err(FecError::ShardCount));
    let mut bufs = vec![vec![0u8; 4], vec![0u8; 4], vec![0u8; 3]];
    assert_eq!(rs.encode(&mut views(&mut bufs)), Err(FecError::ShardSize));
    let mut bufs = vec![Vec::new(), Vec::new(), Vec::new()];
    assert_eq!(rs.encode(&mut views(&mut bufs)), Err(FecError::ShardSize));
    let mut bufs = vec![vec![0u8; 4]; 3];
    assert_eq!(
        rs.reconstruct(&mut views(&mut bufs), &[true, false]),
        Err(FecError::ShardCount)
    );
}

#[test]
fn invalid_shapes_return_none() {
    assert!(ReedSolomon::new(0, 1).is_none());
    assert!(ReedSolomon::new(1, 0).is_none());
    assert!(ReedSolomon::new(0, 0).is_none());
    assert!(ReedSolomon::new(200, 56).is_none());
    assert!(ReedSolomon::new(256, 1).is_none());
    assert!(ReedSolomon::new(1, 255).is_none());
    let rs = ReedSolomon::new(200, 55).unwrap();
    assert_eq!((rs.data_shards(), rs.parity_shards()), (200, 55));
    assert!(ReedSolomon::new(254, 1).is_some());
}
