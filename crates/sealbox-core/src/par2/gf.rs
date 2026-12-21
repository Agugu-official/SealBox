use std::sync::OnceLock;

use crate::{Result, SealBoxError};

use super::MAX_INPUT_SLICES;

/// Primitive polynomial for PAR2 `GF(2^16)`: `x^16 + x^12 + x^3 + x + 1` (`0x1100B`).
const GF16_PRIMITIVE_POLY: u32 = 0x1100B;
/// Multiplicative group order `2^16 - 1 = 3 * 5 * 17 * 257`.
pub(super) const GF16_ORDER: usize = 65_535;
/// Table size (`65,536` entries) for precomputed log/antilog lookups.
pub(super) const GF16_TABLE_LEN: usize = 65_536;
/// Hard ceiling for in-memory `GF(2^16)` inversion/elimination matrices (256 MiB).
const MAX_MATRIX_MEMORY_BYTES: usize = 256 * 1024 * 1024;

// ============================================================================
// GF(2^16) Galois Field Arithmetic & Matrix Solver
// ============================================================================

pub(super) struct Gf16Tables {
    log: Box<[u16]>,
    antilog: Box<[u16]>,
    pub(super) input_constants: Box<[u16]>,
}

static GF16_TABLES: OnceLock<Gf16Tables> = OnceLock::new();

#[inline]
pub(super) fn gf16() -> &'static Gf16Tables {
    GF16_TABLES.get_or_init(Gf16Tables::init)
}

impl Gf16Tables {
    fn init() -> Self {
        let mut log = vec![0u16; GF16_TABLE_LEN];
        let mut antilog = vec![0u16; GF16_TABLE_LEN];

        let mut val: u32 = 1;
        for (i, slot) in antilog.iter_mut().enumerate().take(GF16_ORDER) {
            *slot = val as u16;
            log[val as usize] = i as u16;
            val <<= 1;
            if (val & 0x1_0000) != 0 {
                val ^= GF16_PRIMITIVE_POLY;
            }
        }
        debug_assert_eq!(val, 1, "0x1100B must generate full order-65535 group");
        // 2^65535 == 2^0 == 1 in GF(2^16)*; simplifies branchless modular reduction.
        antilog[GF16_ORDER] = 1;

        let mut constants = Vec::with_capacity(MAX_INPUT_SLICES);
        for (n, &entry) in antilog.iter().enumerate().take(GF16_ORDER).skip(1) {
            if n % 3 != 0 && n % 5 != 0 && n % 17 != 0 && n % 257 != 0 {
                constants.push(entry);
            }
        }
        debug_assert_eq!(constants.len(), MAX_INPUT_SLICES);

        Self {
            log: log.into_boxed_slice(),
            antilog: antilog.into_boxed_slice(),
            input_constants: constants.into_boxed_slice(),
        }
    }

    #[inline]
    pub(super) fn mul(&self, a: u16, b: u16) -> u16 {
        if a == 0 || b == 0 {
            return 0;
        }
        let sum = u32::from(self.log[a as usize]) + u32::from(self.log[b as usize]);
        // Max sum is 65534 + 65534 = 131068 = 0x1FFFC; (sum & 0xFFFF) + (sum >> 16) <= 65535.
        let idx = (sum & 0xFFFF) + (sum >> 16);
        self.antilog[idx as usize]
    }

    #[inline]
    pub(super) fn inv(&self, a: u16) -> u16 {
        assert!(a != 0, "cannot invert 0 in GF(2^16)");
        let idx = GF16_ORDER - usize::from(self.log[a as usize]);
        self.antilog[idx]
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn div(&self, a: u16, b: u16) -> u16 {
        assert!(b != 0, "cannot divide by 0 in GF(2^16)");
        if a == 0 {
            return 0;
        }
        let diff =
            GF16_ORDER + usize::from(self.log[a as usize]) - usize::from(self.log[b as usize]);
        let idx = if diff >= GF16_ORDER {
            diff - GF16_ORDER
        } else {
            diff
        };
        self.antilog[idx]
    }

    #[inline]
    pub(super) fn pow(&self, base: u16, exp: u32) -> u16 {
        if exp == 0 {
            return 1;
        }
        if base == 0 {
            return 0;
        }
        let prod = (u64::from(self.log[base as usize]) * u64::from(exp)) % (GF16_ORDER as u64);
        self.antilog[prod as usize]
    }

    #[inline]
    pub(super) fn input_constant(&self, slice_index: usize) -> u16 {
        self.input_constants[slice_index]
    }

    /// Accumulates `dst[p] ^= gf_mul(src[p], factor)` across little-endian 16-bit words.
    ///
    /// Uses L1-cache-resident 8-bit split multiplication tables (`mul_lo` / `mul_hi`) for
    /// slices >= 512 bytes, exploiting linearity of `GF(2^16)` multiplication:
    /// `factor * (lo ^ (hi << 8)) == (factor * lo) ^ (factor * (hi << 8))`.
    pub(super) fn mul_add_slice(&self, dst: &mut [u8], src: &[u8], factor: u16) {
        debug_assert_eq!(dst.len(), src.len());
        debug_assert_eq!(dst.len() % 2, 0);

        if factor == 0 || dst.is_empty() {
            return;
        }
        if factor == 1 {
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                *d ^= s;
            }
            return;
        }

        if dst.len() < 512 {
            for (d, s) in dst.chunks_exact_mut(2).zip(src.chunks_exact(2)) {
                let word = u16::from_le_bytes([s[0], s[1]]);
                let prod = self.mul(word, factor);
                let [p0, p1] = prod.to_le_bytes();
                d[0] ^= p0;
                d[1] ^= p1;
            }
            return;
        }

        let mut mul_lo = [0u16; 256];
        let mut mul_hi = [0u16; 256];
        for x in 1u16..=255 {
            mul_lo[x as usize] = self.mul(x, factor);
            mul_hi[x as usize] = self.mul(x << 8, factor);
        }

        for (d, s) in dst.chunks_exact_mut(2).zip(src.chunks_exact(2)) {
            let prod = mul_lo[s[0] as usize] ^ mul_hi[s[1] as usize];
            let [p0, p1] = prod.to_le_bytes();
            d[0] ^= p0;
            d[1] ^= p1;
        }
    }
}

/// Attempts Gauss-Jordan inversion of the `k x k` matrix `A[r][c] = missing_constants[c]^exponents[r]`.
fn try_invert_gf16_matrix(
    gf: &Gf16Tables,
    missing_constants: &[u16],
    exponents: &[u32],
) -> Option<Vec<Vec<u16>>> {
    let k = missing_constants.len();
    debug_assert_eq!(k, exponents.len());
    if k == 0 {
        return Some(Vec::new());
    }

    let width = 2 * k;
    let mut aug = vec![vec![0u16; width]; k];
    for (r, &exp) in exponents.iter().enumerate() {
        for (c, &base) in missing_constants.iter().enumerate() {
            aug[r][c] = gf.pow(base, exp);
        }
        aug[r][k + r] = 1;
    }

    for col in 0..k {
        let piv = (col..k).find(|&r| aug[r][col] != 0)?;
        if piv != col {
            aug.swap(col, piv);
        }

        let inv_piv = gf.inv(aug[col][col]);
        if inv_piv != 1 {
            for val in &mut aug[col][col..width] {
                *val = gf.mul(*val, inv_piv);
            }
        }

        let pivot_row = aug[col][col..width].to_vec();
        for (r, row) in aug.iter_mut().enumerate() {
            if r == col {
                continue;
            }
            let factor = row[col];
            if factor == 0 {
                continue;
            }
            for (dst, &src) in row[col..width].iter_mut().zip(pivot_row.iter()) {
                *dst ^= gf.mul(factor, src);
            }
        }
    }

    let inv = aug.into_iter().map(|row| row[k..width].to_vec()).collect();
    Some(inv)
}

/// Selects `k` linearly independent recovery slices from `available_exponents` and returns
/// `(chosen_indices, inverse_matrix)` where `inverse_matrix * A == I` over `GF(2^16)`.
pub(super) fn select_and_invert_recovery_matrix(
    gf: &Gf16Tables,
    missing_constants: &[u16],
    available_exponents: &[u32],
) -> Result<(Vec<usize>, Vec<Vec<u16>>)> {
    let k = missing_constants.len();
    let total_avail = available_exponents.len();
    if total_avail < k {
        return Err(SealBoxError::CorruptArchive(format!(
            "insufficient PAR2 recovery slices: need {k}, only {total_avail} available"
        )));
    }
    if k == 0 {
        return Ok((Vec::new(), Vec::new()));
    }

    let aug_bytes = k
        .checked_mul(k)
        .and_then(|v| v.checked_mul(4))
        .ok_or_else(|| {
            SealBoxError::LimitExceeded("PAR2 recovery matrix dimensions overflow memory".into())
        })?;
    if aug_bytes > MAX_MATRIX_MEMORY_BYTES {
        return Err(SealBoxError::LimitExceeded(format!(
            "PAR2 recovery matrix ({aug_bytes} bytes for {k} missing slices) exceeds memory budget ({MAX_MATRIX_MEMORY_BYTES} bytes)"
        )));
    }

    // Fast path: the first `k` recovery slices are almost always full rank (guaranteed for
    // consecutive exponents `0..k`).
    if let Some(inv) = try_invert_gf16_matrix(gf, missing_constants, &available_exponents[..k]) {
        return Ok(((0..k).collect(), inv));
    }

    if total_avail == k {
        return Err(SealBoxError::CorruptArchive(
            "PAR2 recovery matrix is singular for the available recovery slice exponents".into(),
        ));
    }

    let work_bytes = total_avail
        .checked_mul(k)
        .and_then(|v| v.checked_mul(2))
        .ok_or_else(|| {
            SealBoxError::LimitExceeded("PAR2 elimination matrix dimensions overflow memory".into())
        })?;
    if work_bytes > MAX_MATRIX_MEMORY_BYTES {
        return Err(SealBoxError::LimitExceeded(format!(
            "PAR2 elimination matrix ({work_bytes} bytes) exceeds memory budget ({MAX_MATRIX_MEMORY_BYTES} bytes)"
        )));
    }

    // General path for non-consecutive exponents with surplus recovery blocks: find `k`
    // linearly independent rows via forward elimination across all available recovery slices.
    let mut work: Vec<Vec<u16>> = available_exponents
        .iter()
        .map(|&exp| {
            missing_constants
                .iter()
                .map(|&base| gf.pow(base, exp))
                .collect()
        })
        .collect();
    let mut orig_indices: Vec<usize> = (0..total_avail).collect();

    for col in 0..k {
        let Some(piv) = (col..total_avail).find(|&r| work[r][col] != 0) else {
            return Err(SealBoxError::CorruptArchive(
                "PAR2 recovery matrix is rank-deficient; insufficient independent recovery slices"
                    .into(),
            ));
        };
        if piv != col {
            work.swap(col, piv);
            orig_indices.swap(col, piv);
        }

        let inv_piv = gf.inv(work[col][col]);
        let piv_tail: Vec<u16> = work[col][col..k]
            .iter()
            .map(|&v| gf.mul(v, inv_piv))
            .collect();
        for row in &mut work[(col + 1)..total_avail] {
            let factor = row[col];
            if factor == 0 {
                continue;
            }
            for (dst, &src) in row[col..k].iter_mut().zip(piv_tail.iter()) {
                *dst ^= gf.mul(factor, src);
            }
        }
    }

    let chosen_indices = orig_indices[..k].to_vec();
    let chosen_exps: Vec<u32> = chosen_indices
        .iter()
        .map(|&idx| available_exponents[idx])
        .collect();
    let inv = try_invert_gf16_matrix(gf, missing_constants, &chosen_exps).ok_or_else(|| {
        SealBoxError::CorruptArchive(
            "selected PAR2 recovery submatrix unexpectedly failed inversion".into(),
        )
    })?;

    Ok((chosen_indices, inv))
}
