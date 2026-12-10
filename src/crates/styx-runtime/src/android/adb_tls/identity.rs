//! RSA-2048 client identity, self-signed X.509 certificate, and Android
//! `RSAPublicKey` wire encoding for ADB-over-TLS.

use super::AdbTlsError;
use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der},
    rsa::{KeySize, PrivateDecryptingKey},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_RSA_SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo};
use zeroize::Zeroizing;

/// Number of 32-bit limbs in a 2048-bit RSA modulus (`2048 / 32`).
const ANDROID_PUBKEY_MODULUS_WORDS: usize = 64;
const ANDROID_PUBKEY_MODULUS_BYTES: usize = ANDROID_PUBKEY_MODULUS_WORDS * 4;
/// Total size of Android's `RSAPublicKey` C struct:
/// `u32 len` + `u32 n0inv` + `u32[64] n` + `u32[64] rr` + `u32 exponent` = 524 bytes.
const ANDROID_PUBKEY_STRUCT_BYTES: usize = 4 + 4 + ANDROID_PUBKEY_MODULUS_BYTES * 2 + 4;

/// Persistent client identity for loopback ADB-over-TLS pairing and connections.
pub struct AdbClientIdentity {
    pkcs8_pem: Zeroizing<String>,
    pkcs8_der: Zeroizing<Vec<u8>>,
    cert_der: Vec<u8>,
    android_pubkey: String,
}

impl std::fmt::Debug for AdbClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdbClientIdentity")
            .field("cert_der_len", &self.cert_der.len())
            .field("android_pubkey_len", &self.android_pubkey.len())
            .finish()
    }
}

impl AdbClientIdentity {
    /// Generates a fresh RSA-2048 identity suitable for ADB Wireless Debugging.
    pub fn generate() -> Result<Self, AdbTlsError> {
        let key = PrivateDecryptingKey::generate(KeySize::Rsa2048)
            .map_err(|_| AdbTlsError::Crypto("rsa2048_generate"))?;
        let pkcs8 = AsDer::<Pkcs8V1Der<'static>>::as_der(&key)
            .map_err(|_| AdbTlsError::Crypto("rsa2048_pkcs8"))?;
        let pkcs8_der = Zeroizing::new(pkcs8.as_ref().to_vec());
        let rcgen_key = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(pkcs8_der.as_slice()),
            &PKCS_RSA_SHA256,
        )
        .map_err(|_| AdbTlsError::Crypto("rcgen_keypair"))?;
        let pkcs8_pem = Zeroizing::new(rcgen_key.serialize_pem());
        Self::from_parts(pkcs8_pem, pkcs8_der, &key, &rcgen_key)
    }

    /// Loads an existing RSA-2048 identity from a PKCS#8 PEM private key.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, AdbTlsError> {
        let mut reader = std::io::Cursor::new(pem.as_bytes());
        let key_der = rustls_pemfile::pkcs8_private_keys(&mut reader)
            .next()
            .ok_or(AdbTlsError::Crypto("missing_pkcs8_pem"))?
            .map_err(|_| AdbTlsError::Crypto("invalid_pkcs8_pem"))?;
        let pkcs8_der = Zeroizing::new(key_der.secret_pkcs8_der().to_vec());
        let key = PrivateDecryptingKey::from_pkcs8(&pkcs8_der)
            .map_err(|_| AdbTlsError::Crypto("rsa2048_load"))?;
        if key.key_size_bits() != 2048 {
            return Err(AdbTlsError::InvalidArgument("adb_requires_rsa2048"));
        }
        let rcgen_key = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(pkcs8_der.as_slice()),
            &PKCS_RSA_SHA256,
        )
        .map_err(|_| AdbTlsError::Crypto("rcgen_load"))?;
        Self::from_parts(Zeroizing::new(pem.to_string()), pkcs8_der, &key, &rcgen_key)
    }

    fn from_parts(
        pkcs8_pem: Zeroizing<String>,
        pkcs8_der: Zeroizing<Vec<u8>>,
        key: &PrivateDecryptingKey,
        rcgen_key: &KeyPair,
    ) -> Result<Self, AdbTlsError> {
        let mut params = CertificateParams::new(Vec::<String>::new())
            .map_err(|_| AdbTlsError::Crypto("cert_params"))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "styx-host");
        params.distinguished_name = dn;
        let cert = params
            .self_signed(rcgen_key)
            .map_err(|_| AdbTlsError::Crypto("cert_self_sign"))?;

        let spki_der = AsDer::<PublicKeyX509Der<'static>>::as_der(&key.public_key())
            .map_err(|_| AdbTlsError::Crypto("spki_der"))?;
        let android_pubkey = encode_android_rsa_pubkey_from_spki(spki_der.as_ref(), "styx-host")?;

        Ok(Self {
            pkcs8_pem,
            pkcs8_der,
            cert_der: cert.der().to_vec(),
            android_pubkey,
        })
    }

    pub fn pkcs8_pem(&self) -> &str {
        &self.pkcs8_pem
    }

    /// Returns the Android `adb_keys`-formatted public key string (`<base64> styx-host`).
    pub fn android_public_key(&self) -> &str {
        &self.android_pubkey
    }

    pub fn certificate_der(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.cert_der.clone())
    }

    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.to_vec()))
    }
}

/// Encodes an RSA-2048 SubjectPublicKeyInfo DER into Android's `RSAPublicKey`
/// base64 format (`<base64(struct)> <label>`).
pub fn encode_android_rsa_pubkey_from_spki(
    spki_der: &[u8],
    label: &str,
) -> Result<String, AdbTlsError> {
    let (_, spki) =
        SubjectPublicKeyInfo::from_der(spki_der).map_err(|_| AdbTlsError::Crypto("parse_spki"))?;
    let (modulus_be, exponent) = parse_rsa_pkcs1_pubkey(spki.subject_public_key.as_ref())?;
    let raw = encode_android_rsa_struct(&modulus_be, exponent)?;
    Ok(format!("{} {}", BASE64.encode(raw), label))
}

/// Minimal DER parser for PKCS#1 `RSAPublicKey ::= SEQUENCE { n INTEGER, e INTEGER }`.
fn parse_rsa_pkcs1_pubkey(der: &[u8]) -> Result<(Vec<u8>, u32), AdbTlsError> {
    fn read_len(input: &[u8]) -> Result<(usize, &[u8]), AdbTlsError> {
        let (&first, rest) = input
            .split_first()
            .ok_or(AdbTlsError::Crypto("der_eof_len"))?;
        if first < 0x80 {
            return Ok((first as usize, rest));
        }
        let nbytes = (first & 0x7f) as usize;
        if nbytes == 0 || nbytes > 4 || rest.len() < nbytes {
            return Err(AdbTlsError::Crypto("der_bad_len"));
        }
        let mut len = 0usize;
        for &b in &rest[..nbytes] {
            len = (len << 8) | (b as usize);
        }
        Ok((len, &rest[nbytes..]))
    }
    fn read_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), AdbTlsError> {
        let (&tag, rest) = input
            .split_first()
            .ok_or(AdbTlsError::Crypto("der_eof_tag"))?;
        if tag != expected_tag {
            return Err(AdbTlsError::Crypto("der_unexpected_tag"));
        }
        let (len, rest) = read_len(rest)?;
        if rest.len() < len {
            return Err(AdbTlsError::Crypto("der_truncated"));
        }
        Ok((&rest[..len], &rest[len..]))
    }

    let (seq, trailing) = read_tlv(der, 0x30)?;
    if !trailing.is_empty() {
        return Err(AdbTlsError::Crypto("der_trailing_bytes"));
    }
    let (n_raw, rest) = read_tlv(seq, 0x02)?;
    let (e_raw, rest) = read_tlv(rest, 0x02)?;
    if !rest.is_empty() {
        return Err(AdbTlsError::Crypto("der_extra_fields"));
    }

    // Strip leading zero sign byte from positive DER INTEGERs.
    let n_trimmed = n_raw.strip_prefix(&[0x00]).unwrap_or(n_raw);
    if n_trimmed.len() != ANDROID_PUBKEY_MODULUS_BYTES {
        return Err(AdbTlsError::InvalidArgument("rsa_modulus_not_2048"));
    }
    let e_trimmed = e_raw.strip_prefix(&[0x00]).unwrap_or(e_raw);
    if e_trimmed.is_empty() || e_trimmed.len() > 4 {
        return Err(AdbTlsError::InvalidArgument("rsa_exponent_too_large"));
    }
    let mut exponent = 0u32;
    for &b in e_trimmed {
        exponent = (exponent << 8) | (b as u32);
    }
    Ok((n_trimmed.to_vec(), exponent))
}

/// Computes Android's 524-byte `RSAPublicKey` wire struct using Montgomery
/// parameters (`n0inv = -N^{-1} mod 2^32`, `rr = 2^4096 mod N`).
pub fn encode_android_rsa_struct(
    modulus_be: &[u8],
    exponent: u32,
) -> Result<[u8; ANDROID_PUBKEY_STRUCT_BYTES], AdbTlsError> {
    if modulus_be.len() != ANDROID_PUBKEY_MODULUS_BYTES {
        return Err(AdbTlsError::InvalidArgument("modulus_len"));
    }
    // Convert big-endian bytes to 64 little-endian u32 limbs.
    let mut n = [0u32; ANDROID_PUBKEY_MODULUS_WORDS];
    for (i, chunk) in modulus_be.rchunks_exact(4).enumerate() {
        n[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    if n[0] & 1 == 0 {
        return Err(AdbTlsError::Crypto("even_rsa_modulus"));
    }

    // Compute n0inv = (-n[0]^{-1}) mod 2^32 via Newton-Raphson.
    let n0 = n[0];
    let mut inv = 1u32;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
    }
    let n0inv = inv.wrapping_neg();

    // Compute rr = 2^(2 * 2048) mod N = 2^4096 mod N by repeated doubling mod N.
    let mut rr = [0u32; ANDROID_PUBKEY_MODULUS_WORDS];
    rr[0] = 1;
    for _ in 0..4096 {
        double_mod(&mut rr, &n);
    }

    let mut out = [0u8; ANDROID_PUBKEY_STRUCT_BYTES];
    let mut offset = 0;
    out[offset..offset + 4].copy_from_slice(&(ANDROID_PUBKEY_MODULUS_WORDS as u32).to_le_bytes());
    offset += 4;
    out[offset..offset + 4].copy_from_slice(&n0inv.to_le_bytes());
    offset += 4;
    for limb in &n {
        out[offset..offset + 4].copy_from_slice(&limb.to_le_bytes());
        offset += 4;
    }
    for limb in &rr {
        out[offset..offset + 4].copy_from_slice(&limb.to_le_bytes());
        offset += 4;
    }
    out[offset..offset + 4].copy_from_slice(&exponent.to_le_bytes());
    Ok(out)
}

fn double_mod(
    a: &mut [u32; ANDROID_PUBKEY_MODULUS_WORDS],
    n: &[u32; ANDROID_PUBKEY_MODULUS_WORDS],
) {
    let mut carry = 0u32;
    for limb in a.iter_mut() {
        let next_carry = *limb >> 31;
        *limb = (*limb << 1) | carry;
        carry = next_carry;
    }
    if carry != 0 || ge_limbs(a, n) {
        let mut borrow = 0u64;
        for i in 0..ANDROID_PUBKEY_MODULUS_WORDS {
            let diff = (a[i] as u64).wrapping_sub(n[i] as u64).wrapping_sub(borrow);
            a[i] = diff as u32;
            borrow = (diff >> 63) & 1;
        }
    }
}

fn ge_limbs(
    a: &[u32; ANDROID_PUBKEY_MODULUS_WORDS],
    b: &[u32; ANDROID_PUBKEY_MODULUS_WORDS],
) -> bool {
    for i in (0..ANDROID_PUBKEY_MODULUS_WORDS).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_reload_rsa2048_identity() {
        let id = AdbClientIdentity::generate().expect("generate RSA-2048 identity");
        assert!(id.android_public_key().ends_with(" styx-host"));
        let b64 = id.android_public_key().split(' ').next().unwrap();
        let decoded = BASE64.decode(b64).unwrap();
        assert_eq!(decoded.len(), ANDROID_PUBKEY_STRUCT_BYTES);
        assert_eq!(u32::from_le_bytes(decoded[0..4].try_into().unwrap()), 64);

        let reloaded = AdbClientIdentity::from_pkcs8_pem(id.pkcs8_pem()).expect("reload PEM");
        assert_eq!(id.android_public_key(), reloaded.android_public_key());
    }

    #[test]
    fn montgomery_n0inv_satisfies_identity() {
        let id = AdbClientIdentity::generate().unwrap();
        let b64 = id.android_public_key().split(' ').next().unwrap();
        let raw = BASE64.decode(b64).unwrap();
        let n0inv = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let n0 = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        // n0 * (-n0inv) == 1 (mod 2^32)  <=>  n0 * n0inv == -1 (mod 2^32)
        assert_eq!(n0.wrapping_mul(n0inv), u32::MAX);
    }
}
