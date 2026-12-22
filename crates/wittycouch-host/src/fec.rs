// SPDX-License-Identifier: GPL-3.0-only
//! Reed-Solomon erasure coding over GF(2^8), translated from nanors (MIT,
//! by its authors) and bit-compatible with it.
//!
//! A codec with `d` data shards and `p` parity shards (`d + p <= 255`) uses
//! the same Cauchy-style encoding matrix as nanors: parity row `j`, column `i`
//! holds `inv((p + i) ^ j)`. Reconstruction rebuilds missing *data* shards
//! only, using the same row selection and in-place elimination order, so the
//! output is identical byte for byte. Parity shards are never modified by
//! [`ReedSolomon::reconstruct`].
//!
//! All shards passed in one call must have the same non-zero length. The field
//! uses the polynomial `0x11d` with generator 2; the tables are computed at
//! compile time.

use std::fmt;

/// Largest value of `data_shards + parity_shards`.
const MAX_SHARDS: usize = 255;

const fn build_tables() -> ([u8; 256], [u8; 510], [u8; 256]) {
    let mut log = [0u8; 256];
    let mut exp = [0u8; 510];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    let mut inv = [0u8; 256];
    let mut v = 1;
    while v < 256 {
        inv[v] = exp[255 - log[v] as usize];
        v += 1;
    }
    (log, exp, inv)
}

const TABLES: ([u8; 256], [u8; 510], [u8; 256]) = build_tables();
/// Discrete log base 2 (entry 0 is unused).
const LOG: [u8; 256] = TABLES.0;
/// Antilog table, doubled so a sum of two logs indexes without reduction.
const EXP: [u8; 510] = TABLES.1;
/// Multiplicative inverse (`INV[0] == 0`).
const INV: [u8; 256] = TABLES.2;

#[inline]
fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        EXP[LOG[a as usize] as usize + LOG[b as usize] as usize]
    }
}

/// Block length from which a 256-entry row table beats per-byte log lookups.
const ROW_TABLE_MIN: usize = 128;

fn row_table(u: u8) -> [u8; 256] {
    let mut t = [0u8; 256];
    let lu = LOG[u as usize] as usize;
    for (b, slot) in t.iter_mut().enumerate().skip(1) {
        *slot = EXP[LOG[b] as usize + lu];
    }
    t
}

/// `a ^= u * b`
fn axpy(a: &mut [u8], b: &[u8], u: u8) {
    match u {
        0 => {}
        1 => a.iter_mut().zip(b).for_each(|(x, y)| *x ^= *y),
        _ if a.len() >= ROW_TABLE_MIN => {
            let t = row_table(u);
            a.iter_mut().zip(b).for_each(|(x, y)| *x ^= t[*y as usize]);
        }
        _ => a.iter_mut().zip(b).for_each(|(x, y)| *x ^= mul(*y, u)),
    }
}

/// `a *= u`; values below 2 are left alone (zero is never used as a scale
/// factor, and one is the identity).
fn scal(a: &mut [u8], u: u8) {
    if u < 2 {
        return;
    }
    if a.len() >= ROW_TABLE_MIN {
        let t = row_table(u);
        a.iter_mut().for_each(|x| *x = t[*x as usize]);
    } else {
        a.iter_mut().for_each(|x| *x = mul(*x, u));
    }
}

/// Two distinct elements of a slice, the first mutably.
fn pair_mut<T>(s: &mut [T], dst: usize, src: usize) -> (&mut T, &T) {
    debug_assert_ne!(dst, src);
    if dst < src {
        let (lo, hi) = s.split_at_mut(src);
        (&mut lo[dst], &hi[0])
    } else {
        let (lo, hi) = s.split_at_mut(dst);
        (&mut hi[0], &lo[src])
    }
}

/// Why an encode or reconstruct call was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FecError {
    /// Fewer shards (or flags) were given than `data_shards + parity_shards`.
    ShardCount,
    /// A shard is empty, or the shards differ in length.
    ShardSize,
    /// More data shards are missing than intact parity shards can rebuild.
    TooManyMissing,
}

impl fmt::Display for FecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FecError::ShardCount => "too few shards",
            FecError::ShardSize => "shards are empty or of unequal length",
            FecError::TooManyMissing => "too many shards missing to reconstruct",
        })
    }
}

impl std::error::Error for FecError {}

/// A Reed-Solomon codec for a fixed shard layout. Shards are ordered data
/// first, then parity.
#[derive(Debug, Clone)]
pub struct ReedSolomon {
    ds: usize,
    ps: usize,
    /// Parity rows, `ps * ds` entries, row major.
    matrix: Vec<u8>,
}

impl ReedSolomon {
    /// Builds a codec. Returns `None` unless `data_shards >= 1`,
    /// `parity_shards >= 1` and `data_shards + parity_shards <= 255`.
    pub fn new(data_shards: usize, parity_shards: usize) -> Option<Self> {
        if data_shards == 0
            || parity_shards == 0
            || data_shards > MAX_SHARDS
            || parity_shards > MAX_SHARDS
            || data_shards + parity_shards > MAX_SHARDS
        {
            return None;
        }
        let mut matrix = Vec::with_capacity(data_shards * parity_shards);
        for j in 0..parity_shards {
            for i in 0..data_shards {
                matrix.push(INV[(parity_shards + i) ^ j]);
            }
        }
        Some(Self {
            ds: data_shards,
            ps: parity_shards,
            matrix,
        })
    }

    /// Builds a codec with a given parity matrix (`parity_shards` rows of
    /// `data_shards` coefficients, row major) in place of the computed one.
    /// The audio stream needs this: its host computes parity with a fixed
    /// matrix that differs from the one [`ReedSolomon::new`] builds.
    pub fn with_parity_matrix(
        data_shards: usize,
        parity_shards: usize,
        matrix: &[u8],
    ) -> Option<Self> {
        let mut rs = Self::new(data_shards, parity_shards)?;
        if matrix.len() != rs.matrix.len() {
            return None;
        }
        rs.matrix.copy_from_slice(matrix);
        Some(rs)
    }

    pub fn data_shards(&self) -> usize {
        self.ds
    }

    pub fn parity_shards(&self) -> usize {
        self.ps
    }

    /// Checks the shard count and that the first `ds + ps` shards share one
    /// non-zero length.
    fn check(&self, shards: &[&mut [u8]]) -> Result<(), FecError> {
        let ts = self.ds + self.ps;
        if shards.len() < ts {
            return Err(FecError::ShardCount);
        }
        let bs = shards[0].len();
        if bs == 0 || shards[..ts].iter().any(|s| s.len() != bs) {
            return Err(FecError::ShardSize);
        }
        Ok(())
    }

    /// Fills the parity shards (indices `data_shards..`) from the data shards.
    pub fn encode(&self, shards: &mut [&mut [u8]]) -> Result<(), FecError> {
        self.check(shards)?;
        let ts = self.ds + self.ps;
        let (data, parity) = shards[..ts].split_at_mut(self.ds);
        for (row, out) in self.matrix.chunks_exact(self.ds).zip(parity.iter_mut()) {
            out.fill(0);
            for (&coef, src) in row.iter().zip(data.iter()) {
                axpy(out, src, coef);
            }
        }
        Ok(())
    }

    /// Rebuilds missing data shards in place. `missing[i]` marks shard `i` as
    /// lost (its buffer must still be allocated and writable; its content is
    /// ignored). Parity shards are left unchanged. Fails with
    /// [`FecError::TooManyMissing`] when fewer intact parity shards remain than
    /// data shards are missing; shard contents are unspecified in that case.
    pub fn reconstruct(&self, shards: &mut [&mut [u8]], missing: &[bool]) -> Result<(), FecError> {
        let ds = self.ds;
        let ts = ds + self.ps;
        self.check(shards)?;
        if missing.len() < ts {
            return Err(FecError::ShardCount);
        }

        // Same permutations as the C: `colperm` lists intact data shards then
        // the erased ones; `rowperm` pairs each erased shard with the next
        // intact parity row.
        let mut erasures = [0u8; MAX_SHARDS];
        let mut colperm = [0u8; MAX_SHARDS];
        let mut rowperm = [0u8; MAX_SHARDS];
        let mut gaps = 0;
        let mut intact = 0;
        for (i, &m) in missing[..ds].iter().enumerate() {
            if m {
                erasures[gaps] = i as u8;
                gaps += 1;
            } else {
                colperm[intact] = i as u8;
                intact += 1;
            }
        }
        if gaps == 0 {
            return Ok(());
        }
        colperm[intact..ds].copy_from_slice(&erasures[..gaps]);

        let mut j = ds;
        for i in 0..gaps {
            while j < ts && missing[j] {
                j += 1;
            }
            if j >= ts {
                return Err(FecError::TooManyMissing);
            }
            rowperm[i] = (j - ds) as u8;
            let (dst, src) = pair_mut(shards, erasures[i] as usize, j);
            dst.copy_from_slice(src);
            j += 1;
        }

        self.invert(shards, ds - gaps, &colperm, &rowperm);
        Ok(())
    }

    /// Port of nanors' `invert_mat`: solves for the erased shards in place.
    fn invert(&self, shards: &mut [&mut [u8]], v0: usize, c: &[u8], d: &[u8]) {
        let k = self.ds;
        let w = k - v0;
        let p = &self.matrix;
        let mut wrk = vec![0u8; w * w];
        for i in 0..w {
            let dr = d[i] as usize * k;
            for j in 0..w {
                wrk[i * w + j] = p[dr + c[v0 + j] as usize];
            }
        }
        for v in v0..k {
            let dr = d[v - v0] as usize * k;
            for row in 0..v0 {
                let u = p[dr + c[row] as usize];
                let (dst, src) = pair_mut(shards, c[v] as usize, c[row] as usize);
                axpy(dst, src, u);
            }
        }
        for x in 0..w {
            let u = INV[wrk[x * w + x] as usize];
            scal(&mut wrk[x * w + x..(x + 1) * w], u);
            scal(shards[c[v0 + x] as usize], u);
            for row in x + 1..w {
                let u = wrk[row * w + x];
                // Row operation on two rows of `wrk` (each `w` long); row > x.
                let (lo, hi) = wrk.split_at_mut(row * w);
                axpy(&mut hi[..w], &lo[x * w..(x + 1) * w], u);
                let (dst, src) = pair_mut(shards, c[v0 + row] as usize, c[v0 + x] as usize);
                axpy(dst, src, u);
            }
        }
        for x in (0..w).rev() {
            for row in 0..x {
                let u = wrk[row * w + x];
                let (dst, src) = pair_mut(shards, c[v0 + row] as usize, c[v0 + x] as usize);
                axpy(dst, src, u);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_match_known_values() {
        assert_eq!(EXP[8], 29);
        assert_eq!(EXP[254], 142);
        assert_eq!(LOG[2], 1);
        assert_eq!(INV[2], 142);
        assert_eq!(INV[3], 244);
        for a in 1..=255u8 {
            assert_eq!(mul(a, INV[a as usize]), 1);
        }
    }

    #[test]
    fn row_table_matches_mul() {
        for u in 2..=255u8 {
            let t = row_table(u);
            for b in 0..=255u8 {
                assert_eq!(t[b as usize], mul(b, u));
            }
        }
    }

    #[test]
    fn small_roundtrip() {
        let rs = ReedSolomon::new(3, 2).unwrap();
        let mut bufs: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i.wrapping_mul(37) ^ 5; 9]).collect();
        {
            let mut v: Vec<&mut [u8]> = bufs.iter_mut().map(|b| &mut b[..]).collect();
            rs.encode(&mut v).unwrap();
        }
        let orig = bufs.clone();
        bufs[0].fill(0);
        bufs[2].fill(0);
        let mut v: Vec<&mut [u8]> = bufs.iter_mut().map(|b| &mut b[..]).collect();
        rs.reconstruct(&mut v, &[true, false, true, false, false])
            .unwrap();
        assert_eq!(bufs, orig);
    }
}
