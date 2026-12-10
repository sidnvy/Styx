//! BoringSSL-compatible `SPAKE25519` (Ed25519 + SHA-512) in safe Rust.
//!
//! Matches BoringSSL's `crypto/curve25519/spake25519.cc` (`SPAKE2_CTX_new`,
//! `SPAKE2_generate_msg`, `SPAKE2_process_msg`) used by Android `adbd`
//! Wireless Debugging pairing.

use super::AdbTlsError;
use aws_lc_rs::{
    digest::{Context as DigestContext, SHA512},
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

/// BoringSSL `kM` (compressed Ed25519 point; torsion annihilated by 8-multiple scalars).
const BORINGSSL_KM: [u8; 32] = [
    0x5a, 0xda, 0x7e, 0x4b, 0xf6, 0xdd, 0xd9, 0xad, 0xb6, 0x62, 0x6d, 0x32, 0x13, 0x1c, 0x6b, 0x5c,
    0x51, 0xa1, 0xe3, 0x47, 0xa3, 0x47, 0x8f, 0x53, 0xcf, 0xcf, 0x44, 0x1b, 0x88, 0xee, 0xd1, 0x2e,
];

/// BoringSSL `kN` (compressed Ed25519 point; torsion annihilated by 8-multiple scalars).
const BORINGSSL_KN: [u8; 32] = [
    0x10, 0xe3, 0xdf, 0x0a, 0xe3, 0x7d, 0x8e, 0x7a, 0x99, 0xb5, 0xfe, 0x74, 0xb4, 0x46, 0x72, 0x10,
    0x3d, 0xbd, 0xdc, 0xbd, 0x06, 0xaf, 0x68, 0x0d, 0x71, 0x32, 0x9a, 0x11, 0x69, 0x3b, 0xc7, 0x78,
];

/// Standard Ed25519 base point B (y = 4/5 mod p, x positive/even).
const ED25519_BASEPOINT: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian 64-bit limbs).
const ORDER_L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spake2Role {
    /// Alice (ADB pairing client).
    Alice,
    /// Bob (ADB pairing server).
    Bob,
}

pub struct Spake25519 {
    role: Spake2Role,
    my_name: Vec<u8>,
    their_name: Vec<u8>,
    private_key: Zeroizing<[u8; 32]>,
    password_scalar: Zeroizing<[u8; 32]>,
    password_hash: Zeroizing<[u8; 64]>,
    my_msg: Option<[u8; 32]>,
}

impl Spake25519 {
    pub fn new(role: Spake2Role, my_name: &[u8], their_name: &[u8]) -> Self {
        Self {
            role,
            my_name: my_name.to_vec(),
            their_name: their_name.to_vec(),
            private_key: Zeroizing::new([0u8; 32]),
            password_scalar: Zeroizing::new([0u8; 32]),
            password_hash: Zeroizing::new([0u8; 64]),
            my_msg: None,
        }
    }

    /// Generates the 32-byte SPAKE2 public message (`T = x*G + w*M` for Alice,
    /// `S = y*G + w*N` for Bob), matching BoringSSL `SPAKE2_generate_msg`.
    pub fn generate_msg(&mut self, password: &[u8]) -> Result<[u8; 32], AdbTlsError> {
        let rng = SystemRandom::new();
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill(seed.as_mut())
            .map_err(|_| AdbTlsError::Crypto("spake2_rng"))?;
        self.generate_msg_with_seed(password, &seed)
    }

    /// Deterministic variant for unit testing.
    pub fn generate_msg_with_seed(
        &mut self,
        password: &[u8],
        seed: &[u8; 32],
    ) -> Result<[u8; 32], AdbTlsError> {
        if self.my_msg.is_some() {
            return Err(AdbTlsError::Protocol("spake2_already_generated"));
        }
        // BoringSSL: private_key = scalar_reduce(SHA512(seed))
        let mut h_priv = DigestContext::new(&SHA512);
        h_priv.update(seed);
        let priv_hash = h_priv.finish();
        // BoringSSL SPAKE2_generate_msg: private_key = scalar_reduce(SHA512(seed)) << 3
        // (exact multiple of 8 without reducing mod L, clearing any peer torsion component).
        let priv_scalar = scalar_shl3_no_mod(&reduce_scalar_64(priv_hash.as_ref()));
        *self.private_key = priv_scalar;

        // BoringSSL: password_hash = SHA512(password) (64 bytes, hashed in transcript);
        // password_scalar = w + k*L (k in 0..7) so password_scalar == w (mod L) AND
        // password_scalar % 8 == 0, annihilating the torsion component of BoringSSL kM/kN.
        let mut h_pw = DigestContext::new(&SHA512);
        h_pw.update(password);
        let pw_hash = h_pw.finish();
        self.password_hash.copy_from_slice(pw_hash.as_ref());
        let pw_scalar = scalar_clear_cofactor_8(&reduce_scalar_64(pw_hash.as_ref()));
        *self.password_scalar = pw_scalar;

        let base = Point::decompress(&ED25519_BASEPOINT)?;
        let mask_point = match self.role {
            Spake2Role::Alice => Point::decompress(&BORINGSSL_KM)?,
            Spake2Role::Bob => Point::decompress(&BORINGSSL_KN)?,
        };

        // my_msg = priv_scalar * G + pw_scalar * (M or N)
        let msg_pt = base
            .scalar_mul(&priv_scalar)
            .add(&mask_point.scalar_mul(&pw_scalar));
        let encoded = msg_pt.compress();
        self.my_msg = Some(encoded);
        Ok(encoded)
    }

    /// Processes the peer's 32-byte SPAKE2 message and returns the 64-byte
    /// derived key (`SHA-512` transcript), matching BoringSSL `SPAKE2_process_msg`.
    pub fn process_msg(&self, their_msg: &[u8]) -> Result<Zeroizing<[u8; 64]>, AdbTlsError> {
        let my_msg = self
            .my_msg
            .ok_or(AdbTlsError::Protocol("spake2_missing_my_msg"))?;
        if their_msg.len() != 32 {
            return Err(AdbTlsError::Pairing("spake2_bad_peer_msg_len"));
        }
        let their_arr: [u8; 32] = their_msg
            .try_into()
            .map_err(|_| AdbTlsError::Pairing("spake2_bad_peer_msg_len"))?;
        let their_pt = Point::decompress(&their_arr)?;

        let peer_mask = match self.role {
            Spake2Role::Alice => Point::decompress(&BORINGSSL_KN)?,
            Spake2Role::Bob => Point::decompress(&BORINGSSL_KM)?,
        };

        // K = priv_scalar * (their_pt - pw_scalar * peer_mask)
        let unmasked = their_pt.add(&peer_mask.scalar_mul(&self.password_scalar).neg());
        let shared_pt = unmasked.scalar_mul(&self.private_key);
        let dh_shared = Zeroizing::new(shared_pt.compress());

        // BoringSSL SPAKE2_process_msg transcript:
        // SHA512(len64(alice_name)||alice_name || len64(bob_name)||bob_name
        //        || len64(alice_msg)||alice_msg || len64(bob_msg)||bob_msg
        //        || len64(dh_shared)||dh_shared || len64(password_scalar)||password_scalar)
        let mut ctx = DigestContext::new(&SHA512);
        match self.role {
            Spake2Role::Alice => {
                update_with_len(&mut ctx, &self.my_name);
                update_with_len(&mut ctx, &self.their_name);
                update_with_len(&mut ctx, &my_msg);
                update_with_len(&mut ctx, &their_arr);
            }
            Spake2Role::Bob => {
                update_with_len(&mut ctx, &self.their_name);
                update_with_len(&mut ctx, &self.my_name);
                update_with_len(&mut ctx, &their_arr);
                update_with_len(&mut ctx, &my_msg);
            }
        }
        update_with_len(&mut ctx, dh_shared.as_ref());
        update_with_len(&mut ctx, self.password_hash.as_ref());

        let digest = ctx.finish();
        let mut key = Zeroizing::new([0u8; 64]);
        key.copy_from_slice(digest.as_ref());
        Ok(key)
    }
}

fn update_with_len(ctx: &mut DigestContext, data: &[u8]) {
    ctx.update(&(data.len() as u64).to_le_bytes());
    ctx.update(data);
}

// ============================================================================
// Pure safe Rust Ed25519 arithmetic (field GF(2^255 - 19) & extended coords)
// ============================================================================

/// Field element mod p = 2^255 - 19 represented in 5 radix-2^51 limbs.
#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

const MASK51: u64 = (1u64 << 51) - 1;

impl Fe {
    const ZERO: Fe = Fe([0, 0, 0, 0, 0]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);
    /// d = -121665 / 121666 mod p
    const D: Fe = Fe([
        0x0003_4dca_1359_78a3,
        0x0001_a828_3b15_6ebd,
        0x0005_e7a2_6001_c029,
        0x0007_39c6_63a0_3cbb,
        0x0005_2036_cee2_b6ff,
    ]);
    /// 2 * d mod p
    const D2: Fe = Fe([
        0x0006_9b94_26b2_f159,
        0x0003_5050_762a_dd7a,
        0x0003_cf44_c003_8052,
        0x0006_738c_c740_7977,
        0x0002_406d_9dc5_6dff,
    ]);
    /// sqrt(-1) mod p = 2^((p-1)/4) mod p
    const SQRT_M1: Fe = Fe([
        0x0006_1b27_4a0e_a0b0,
        0x0000_d5a5_fc8f_189d,
        0x0007_ef5e_9cbd_0c60,
        0x0007_8595_a680_4c9e,
        0x0002_b832_4804_fc1d,
    ]);

    fn from_bytes(b: &[u8; 32]) -> Fe {
        let load8 = |off: usize| -> u64 { u64::from_le_bytes(b[off..off + 8].try_into().unwrap()) };
        let t0 = load8(0);
        let t1 = load8(8);
        let t2 = load8(16);
        let t3 = load8(24);
        Fe([
            t0 & MASK51,
            ((t0 >> 51) | (t1 << 13)) & MASK51,
            ((t1 >> 38) | (t2 << 26)) & MASK51,
            ((t2 >> 25) | (t3 << 39)) & MASK51,
            (t3 >> 12) & ((1u64 << 51) - 1),
        ])
    }

    fn reduce(mut self) -> Fe {
        let mut c = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c;
        c = self.0[1] >> 51;
        self.0[1] &= MASK51;
        self.0[2] += c;
        c = self.0[2] >> 51;
        self.0[2] &= MASK51;
        self.0[3] += c;
        c = self.0[3] >> 51;
        self.0[3] &= MASK51;
        self.0[4] += c;
        c = self.0[4] >> 51;
        self.0[4] &= MASK51;
        self.0[0] += c * 19;
        c = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c;
        self
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.reduce().reduce().0;
        // Subtract p = 2^255 - 19 if h >= p
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    fn add(self, rhs: Fe) -> Fe {
        Fe([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce()
    }

    fn sub(self, rhs: Fe) -> Fe {
        // Add 2*p to avoid underflow
        const P2_0: u64 = 0x000f_ffff_ffff_ffda;
        const P2_I: u64 = 0x000f_ffff_ffff_fffe;
        Fe([
            self.0[0] + P2_0 - rhs.0[0],
            self.0[1] + P2_I - rhs.0[1],
            self.0[2] + P2_I - rhs.0[2],
            self.0[3] + P2_I - rhs.0[3],
            self.0[4] + P2_I - rhs.0[4],
        ])
        .reduce()
    }

    fn neg(self) -> Fe {
        Fe::ZERO.sub(self)
    }

    fn mul(self, rhs: Fe) -> Fe {
        let a = self.0;
        let b = rhs.0;
        let b1_19 = (b[1] as u128) * 19;
        let b2_19 = (b[2] as u128) * 19;
        let b3_19 = (b[3] as u128) * 19;
        let b4_19 = (b[4] as u128) * 19;

        let t0 = (a[0] as u128) * (b[0] as u128)
            + (a[1] as u128) * b4_19
            + (a[2] as u128) * b3_19
            + (a[3] as u128) * b2_19
            + (a[4] as u128) * b1_19;
        let t1 = (a[0] as u128) * (b[1] as u128)
            + (a[1] as u128) * (b[0] as u128)
            + (a[2] as u128) * b4_19
            + (a[3] as u128) * b3_19
            + (a[4] as u128) * b2_19;
        let t2 = (a[0] as u128) * (b[2] as u128)
            + (a[1] as u128) * (b[1] as u128)
            + (a[2] as u128) * (b[0] as u128)
            + (a[3] as u128) * b4_19
            + (a[4] as u128) * b3_19;
        let t3 = (a[0] as u128) * (b[3] as u128)
            + (a[1] as u128) * (b[2] as u128)
            + (a[2] as u128) * (b[1] as u128)
            + (a[3] as u128) * (b[0] as u128)
            + (a[4] as u128) * b4_19;
        let t4 = (a[0] as u128) * (b[4] as u128)
            + (a[1] as u128) * (b[3] as u128)
            + (a[2] as u128) * (b[2] as u128)
            + (a[3] as u128) * (b[1] as u128)
            + (a[4] as u128) * (b[0] as u128);

        let mut r0 = (t0 as u64) & MASK51;
        let t1 = t1 + (t0 >> 51);
        let mut r1 = (t1 as u64) & MASK51;
        let t2 = t2 + (t1 >> 51);
        let r2 = (t2 as u64) & MASK51;
        let t3 = t3 + (t2 >> 51);
        let r3 = (t3 as u64) & MASK51;
        let t4 = t4 + (t3 >> 51);
        let r4 = (t4 as u64) & MASK51;
        let c = (t4 >> 51) as u64;

        r0 += c * 19;
        r1 += r0 >> 51;
        r0 &= MASK51;
        Fe([r0, r1, r2, r3, r4]).reduce()
    }

    fn sq(self) -> Fe {
        self.mul(self)
    }

    fn pow2k(mut self, k: usize) -> Fe {
        for _ in 0..k {
            self = self.sq();
        }
        self
    }

    /// Computes self^(p - 2) = self^(-1) mod p.
    fn invert(self) -> Fe {
        let z2 = self.sq();
        let z9 = z2.pow2k(2).mul(self);
        let z11 = z9.mul(z2);
        let z2_5_0 = z11.sq().mul(z9);
        let z2_10_0 = z2_5_0.pow2k(5).mul(z2_5_0);
        let z2_20_0 = z2_10_0.pow2k(10).mul(z2_10_0);
        let z2_40_0 = z2_20_0.pow2k(20).mul(z2_20_0);
        let z2_50_0 = z2_40_0.pow2k(10).mul(z2_10_0);
        let z2_100_0 = z2_50_0.pow2k(50).mul(z2_50_0);
        let z2_200_0 = z2_100_0.pow2k(100).mul(z2_100_0);
        let z2_250_0 = z2_200_0.pow2k(50).mul(z2_50_0);
        z2_250_0.pow2k(5).mul(z11)
    }

    /// Computes self^((p - 5) / 8) = self^(2^252 - 3).
    fn pow_p58(self) -> Fe {
        let z2 = self.sq();
        let z9 = z2.pow2k(2).mul(self);
        let z11 = z9.mul(z2);
        let z2_5_0 = z11.sq().mul(z9);
        let z2_10_0 = z2_5_0.pow2k(5).mul(z2_5_0);
        let z2_20_0 = z2_10_0.pow2k(10).mul(z2_10_0);
        let z2_40_0 = z2_20_0.pow2k(20).mul(z2_20_0);
        let z2_50_0 = z2_40_0.pow2k(10).mul(z2_10_0);
        let z2_100_0 = z2_50_0.pow2k(50).mul(z2_50_0);
        let z2_200_0 = z2_100_0.pow2k(100).mul(z2_100_0);
        let z2_250_0 = z2_200_0.pow2k(50).mul(z2_50_0);
        z2_250_0.pow2k(2).mul(self)
    }

    fn is_negative(self) -> bool {
        (self.to_bytes()[0] & 1) == 1
    }

    fn eq_ct(self, other: Fe) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

/// Extended twisted Edwards point (X : Y : Z : T) with x = X/Z, y = Y/Z, xy = T/Z.
#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    const IDENTITY: Point = Point {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn decompress(bytes: &[u8; 32]) -> Result<Point, AdbTlsError> {
        let sign = (bytes[31] >> 7) & 1 == 1;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y = Fe::from_bytes(&y_bytes);
        // Reject non-canonical y >= p.
        if y.to_bytes() != y_bytes {
            return Err(AdbTlsError::Pairing("ed25519_non_canonical_y"));
        }
        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = y2.mul(Fe::D).add(Fe::ONE);

        // Candidate x = u * v^3 * (u * v^7)^((p-5)/8)
        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow_p58());

        let vx2 = v.mul(x.sq());
        if !vx2.eq_ct(u) {
            if vx2.eq_ct(u.neg()) {
                x = x.mul(Fe::SQRT_M1);
            } else {
                return Err(AdbTlsError::Pairing("ed25519_invalid_point"));
            }
        }
        if x.eq_ct(Fe::ZERO) && sign {
            return Err(AdbTlsError::Pairing("ed25519_negative_zero"));
        }
        if x.is_negative() != sign {
            x = x.neg();
        }
        let t = x.mul(y);
        Ok(Point {
            x,
            y,
            z: Fe::ONE,
            t,
        })
    }

    fn compress(self) -> [u8; 32] {
        let inv_z = self.z.invert();
        let x = self.x.mul(inv_z);
        let y = self.y.mul(inv_z);
        let mut out = y.to_bytes();
        if x.is_negative() {
            out[31] |= 0x80;
        }
        out
    }

    fn neg(self) -> Point {
        Point {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
            t: self.t.neg(),
        }
    }

    /// Complete unified twisted Edwards addition (`a = -1`).
    fn add(self, q: &Point) -> Point {
        let a = self.y.sub(self.x).mul(q.y.sub(q.x));
        let b = self.y.add(self.x).mul(q.y.add(q.x));
        let c = self.t.mul(Fe::D2).mul(q.t);
        let d = self.z.add(self.z).mul(q.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Point {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn double(self) -> Point {
        self.add(&self)
    }

    fn scalar_mul(self, scalar: &[u8; 32]) -> Point {
        let mut acc = Point::IDENTITY;
        let mut base = self;
        for byte in scalar {
            for bit in 0..8 {
                if (byte >> bit) & 1 == 1 {
                    acc = acc.add(&base);
                }
                base = base.double();
            }
        }
        acc
    }
}

/// Reduces a 64-byte little-endian integer modulo the Ed25519 group order L.
fn reduce_scalar_64(input: &[u8]) -> [u8; 32] {
    debug_assert_eq!(input.len(), 64);
    // Compute sum_{i=0..63} input[i] * 2^(8*i) mod L using simple MSB-first shift-and-reduce.
    let mut rem = [0u64; 4];
    for &byte in input.iter().rev() {
        for bit in (0..8).rev() {
            let b = ((byte >> bit) & 1) as u64;
            let mut carry = b;
            for limb in &mut rem {
                let next_carry = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next_carry;
            }
            if carry != 0 || ge_u256(&rem, &ORDER_L) {
                sub_u256_in_place(&mut rem, &ORDER_L);
            }
        }
    }
    let mut out = [0u8; 32];
    for (i, limb) in rem.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

/// Multiplies a reduced scalar (`< L < 2^253`) by 8 without reducing mod L.
/// The result is `< 8*L < 2^256` and divisible by 8, matching BoringSSL `SPAKE2_generate_msg`.
fn scalar_shl3_no_mod(scalar: &[u8; 32]) -> [u8; 32] {
    let mut rem = [0u64; 4];
    for i in 0..4 {
        rem[i] = u64::from_le_bytes(scalar[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    for _ in 0..3 {
        let mut carry = 0u64;
        for limb in &mut rem {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
    }
    let mut out = [0u8; 32];
    for (i, limb) in rem.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

/// Adjusts a reduced scalar `w < L` by adding `0..7` multiples of `L` (since `L = 5 mod 8`)
/// so the output satisfies `w_adj == w (mod L)` and `w_adj % 8 == 0` (`< 8*L < 2^256`),
/// matching BoringSSL `SPAKE2_generate_msg` (0x1629af) to annihilate torsion in `kM`/`kN`.
fn scalar_clear_cofactor_8(scalar: &[u8; 32]) -> [u8; 32] {
    let mut acc = [0u64; 4];
    for i in 0..4 {
        acc[i] = u64::from_le_bytes(scalar[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    let mut mult_l = ORDER_L;
    for bit in 0..3 {
        if (acc[0] >> bit) & 1 == 1 {
            add_u256_in_place(&mut acc, &mult_l);
        }
        // Double mult_l for next bit (L -> 2L -> 4L)
        let mut carry = 0u64;
        for limb in &mut mult_l {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
    }
    debug_assert_eq!(acc[0] & 7, 0);
    let mut out = [0u8; 32];
    for (i, limb) in acc.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

fn add_u256_in_place(a: &mut [u64; 4], b: &[u64; 4]) {
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        a[i] = sum as u64;
        carry = sum >> 64;
    }
}

fn ge_u256(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn sub_u256_in_place(a: &mut [u64; 4], b: &[u64; 4]) {
    let mut borrow = 0u128;
    for i in 0..4 {
        let diff = (a[i] as u128)
            .wrapping_sub(b[i] as u128)
            .wrapping_sub(borrow);
        a[i] = diff as u64;
        borrow = (diff >> 127) & 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boringssl_constants_valid_and_cofactor_cleared() {
        let m = Point::decompress(&BORINGSSL_KM).expect("decompress kM");
        let n = Point::decompress(&BORINGSSL_KN).expect("decompress kN");
        assert_eq!(m.compress(), BORINGSSL_KM);
        assert_eq!(n.compress(), BORINGSSL_KN);

        let mut order_bytes = [0u8; 32];
        for (i, limb) in ORDER_L.iter().enumerate() {
            order_bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        // BoringSSL kM/kN include torsion; multiplying by any cofactor-cleared scalar (multiple of 8)
        // maps them into the prime-order L subgroup.
        let eight = {
            let mut s = [0u8; 32];
            s[0] = 8;
            s
        };
        assert_eq!(
            m.scalar_mul(&eight).scalar_mul(&order_bytes).compress(),
            Point::IDENTITY.compress()
        );
        assert_eq!(
            n.scalar_mul(&eight).scalar_mul(&order_bytes).compress(),
            Point::IDENTITY.compress()
        );
    }

    #[test]
    fn spake25519_alice_and_bob_derive_identical_key() {
        let mut alice = Spake25519::new(
            Spake2Role::Alice,
            b"adb pairing client",
            b"adb pairing server",
        );
        let mut bob = Spake25519::new(
            Spake2Role::Bob,
            b"adb pairing server",
            b"adb pairing client",
        );

        let msg_a = alice
            .generate_msg_with_seed(b"123456secret", &[0x11; 32])
            .unwrap();
        let msg_b = bob
            .generate_msg_with_seed(b"123456secret", &[0x22; 32])
            .unwrap();

        let key_a = alice.process_msg(&msg_b).unwrap();
        let key_b = bob.process_msg(&msg_a).unwrap();
        assert_eq!(key_a.as_ref(), key_b.as_ref());
    }

    #[test]
    fn spake25519_wrong_password_yields_different_key() {
        let mut alice = Spake25519::new(
            Spake2Role::Alice,
            b"adb pairing client",
            b"adb pairing server",
        );
        let mut bob = Spake25519::new(
            Spake2Role::Bob,
            b"adb pairing server",
            b"adb pairing client",
        );

        let msg_a = alice
            .generate_msg_with_seed(b"123456", &[0x11; 32])
            .unwrap();
        let msg_b = bob.generate_msg_with_seed(b"654321", &[0x22; 32]).unwrap();

        let key_a = alice.process_msg(&msg_b).unwrap();
        let key_b = bob.process_msg(&msg_a).unwrap();
        assert_ne!(key_a.as_ref(), key_b.as_ref());
    }
}
