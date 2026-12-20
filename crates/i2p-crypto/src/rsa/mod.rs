//! This module verifies RSA signatures (PKCS#1 v1.5) and parses X.509
//! certificates.
//!
//! Two kinds of input rely on it:
//!
//! - reseed SU3 files, signed under `SIGNING_KEY_TYPE_RSA_SHA512_4096`;
//! - router identities whose RSA signature types are 4, 5 or 6
//!   (`RSA_SHA256_2048`, `RSA_SHA384_3072` and `RSA_SHA512_4096`).
//!
//! An I2P RSA public key is the raw big-endian modulus `n` paired with
//! the fixed exponent `e = 65537`, and a signature is the raw integer
//! `s` with no ASN.1 wrapper.

use num_bigint::BigUint;
use num_traits::One;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// This is the fixed RSA public exponent, 65537, used throughout I2P.
pub const RSA_E: u64 = 65537;

/// This enum names the hash algorithms that may appear in a PKCS#1 v1.5
/// DigestInfo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaHash {
    Sha256,
    Sha384,
    Sha512,
}

impl RsaHash {
    /// The ASN.1 DigestInfo prefix, an algorithm identifier and the hash
    /// length, as RFC 8017 section 9.2 gives it for each hash.
    fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            // A DER SEQUENCE wraps the algorithm SEQUENCE with OID
            // 2.16.840.1.101.3.4.2.1 and NULL parameters, then an OCTET STRING
            // of 32 bytes.
            RsaHash::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            // The SHA-384 DigestInfo carries OID 2.16.840.1.101.3.4.2.2 and a
            // 48-byte OCTET STRING.
            RsaHash::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            // The SHA-512 DigestInfo carries OID 2.16.840.1.101.3.4.2.3 and a
            // 64-byte OCTET STRING.
            RsaHash::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            RsaHash::Sha256 => Sha256::digest(data).to_vec(),
            RsaHash::Sha384 => Sha384::digest(data).to_vec(),
            RsaHash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// This represents an RSA public key, the raw modulus together with its
/// exponent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    /// This holds the modulus `n`.
    pub n: BigUint,
    /// This holds the public exponent `e`, ordinarily 65537.
    pub e: BigUint,
}

impl RsaPublicKey {
    /// Builds a key from a raw big-endian modulus paired with
    /// `e = 65537`.
    pub fn from_modulus_bytes(n: &[u8]) -> Option<Self> {
        let n = BigUint::from_bytes_be(n);
        if n <= BigUint::one() {
            return None;
        }
        Some(Self {
            n,
            e: BigUint::from(RSA_E),
        })
    }

    /// Returns the size of the modulus in bytes.
    pub fn size_bytes(&self) -> usize {
        (self.n.bits() as usize).div_ceil(8)
    }

    /// Verifies a PKCS#1 v1.5 signature over `message`, hashing it
    /// internally with `hash`.
    pub fn verify(&self, message: &[u8], signature: &[u8], hash: RsaHash) -> bool {
        let digest = hash.digest(message);
        self.verify_digest(&digest, signature, hash)
    }

    /// Verifies a PKCS#1 v1.5 signature over a digest that has already
    /// been computed.
    pub fn verify_digest(&self, digest: &[u8], signature: &[u8], hash: RsaHash) -> bool {
        let k = self.size_bytes();
        if signature.len() != k || digest.len() != hash.digest(&[]).len() {
            return false;
        }
        let s = BigUint::from_bytes_be(signature);
        if s >= self.n {
            return false;
        }
        // Raising the signature to the public exponent modulo `n` recovers
        // m = s^e mod n.
        let m = s.modpow(&self.e, &self.n);
        // The big-endian integer is left-padded with zeros to the modulus
        // width, EM = I2OSP(m, k).
        let mut em = m.to_bytes_be();
        if em.len() > k {
            return false;
        }
        if em.len() < k {
            let mut padded = vec![0u8; k - em.len()];
            padded.extend_from_slice(&em);
            em = padded;
        }
        // A conforming EM starts `0x00 || 0x01`, then at least eight `0xFF`
        // padding bytes, a `0x00` separator and the DigestInfo `T`.
        if em[0] != 0x00 || em[1] != 0x01 {
            return false;
        }
        let mut i = 2;
        while i < em.len() && em[i] == 0xFF {
            i += 1;
        }
        if i - 2 < 8 {
            return false;
        }
        if i >= em.len() || em[i] != 0x00 {
            return false;
        }
        let t = &em[i + 1..];
        let prefix = hash.digest_info_prefix();
        if t.len() != prefix.len() + digest.len() {
            return false;
        }
        t[..prefix.len()] == *prefix && t[prefix.len()..] == *digest
    }

    /// Verifies an "SU3-style" RSA signature over `message`, following
    /// the reseed convention.
    ///
    /// An SU3 file signs a PKCS#1 v1.5 **type 1** block whose trailer is the raw
    /// hash rather than an ASN.1 DigestInfo, so that
    /// `EM = 0x00 || 0x01 || 0xFF..0xFF (>= 8) || 0x00 || digest`. The reference
    /// verifier compares only the trailing `hash_len` bytes of `s^e mod n`, which
    /// would accept any forged block that merely ends with the digest; here the
    /// whole block structure is checked.
    pub fn verify_right_aligned(&self, message: &[u8], signature: &[u8], hash: RsaHash) -> bool {
        let digest = hash.digest(message);
        self.verify_digest_right_aligned(&digest, signature)
    }

    /// Verifies an SU3-style signature over a digest already in hand; see
    /// [`Self::verify_right_aligned`] for the block format.
    pub fn verify_digest_right_aligned(&self, digest: &[u8], signature: &[u8]) -> bool {
        let k = self.size_bytes();
        // Three header bytes, at least eight padding bytes and the digest
        // itself must fit inside the modulus width.
        if signature.len() != k || k < digest.len() + 11 {
            return false;
        }
        let s = BigUint::from_bytes_be(signature);
        if s >= self.n {
            return false;
        }
        // EM = I2OSP(s^e mod n, k). A valid block starts with 0x00, so
        // `to_bytes_be` drops that leading zero and the value is padded back
        // to the full modulus width.
        let m = s.modpow(&self.e, &self.n);
        let em_raw = m.to_bytes_be();
        if em_raw.len() > k {
            return false;
        }
        let mut em = vec![0u8; k];
        em[k - em_raw.len()..].copy_from_slice(&em_raw);
        // The expected layout is EM = 0x00 || 0x01 || PS || 0x00 || digest,
        // with PS made of (k - 3 - digest.len()) bytes of 0xFF.
        let sep_idx = k - 1 - digest.len();
        if em[0] != 0x00 || em[1] != 0x01 || em[sep_idx] != 0x00 {
            return false;
        }
        let mut diff = 0u8;
        for &byte in &em[2..sep_idx] {
            diff |= byte ^ 0xFF;
        }
        for (&got, &want) in em[sep_idx + 1..].iter().zip(digest.iter()) {
            diff |= got ^ want;
        }
        diff == 0
    }
}

// This section holds minimal DER and PEM parsing, turning an X.509
// SubjectPublicKeyInfo into an RSA key.

struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn at_end(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// Reads one tag-length-value triple and returns its tag together
    /// with the value bytes.
    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        if self.pos + 2 > self.data.len() {
            return None;
        }
        let tag = self.data[self.pos];
        let first = self.data[self.pos + 1] as usize;
        let (len, hdr) = if first & 0x80 == 0 {
            (first, 2)
        } else {
            let n = first & 0x7F;
            if n == 0 || n > 4 || self.pos + 2 + n > self.data.len() {
                return None;
            }
            let mut l = 0usize;
            for i in 0..n {
                l = (l << 8) | self.data[self.pos + 2 + i] as usize;
            }
            (l, 2 + n)
        };
        let start = self.pos + hdr;
        if start + len > self.data.len() {
            return None;
        }
        let value = &self.data[start..start + len];
        self.pos = start + len;
        Some((tag, value))
    }
}

/// Strips the leading zero byte that DER INTEGER encoding uses to mark
/// a positive value.
fn der_integer(value: &[u8]) -> &[u8] {
    if value.len() > 1 && value[0] == 0x00 {
        &value[1..]
    } else {
        value
    }
}

/// Parses a PEM-encoded X.509 certificate and extracts the RSA public
/// key from its `SubjectPublicKeyInfo`.
pub fn parse_pem_rsa_public_key(pem: &str) -> Option<RsaPublicKey> {
    let der = pem_to_der(pem)?;
    parse_der_rsa_public_key(&der)
}

/// Parses a DER-encoded X.509 certificate and returns its RSA public
/// key.
pub fn parse_der_rsa_public_key(der: &[u8]) -> Option<RsaPublicKey> {
    // The outer certificate follows `Certificate ::= SEQUENCE {
    // tbsCertificate, signatureAlgorithm, signature }`.
    let mut cert = DerReader::new(der);
    let (tag, cert_body) = cert.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut cert_seq = DerReader::new(cert_body);
    let (tag, tbs) = cert_seq.read_tlv()?; // The first element of the certificate is the tbsCertificate.
    if tag != 0x30 {
        return None;
    }
    // The TBSCertificate is a SEQUENCE whose fields are `[0] version?,
    // serialNumber, signature, issuer, validity, subject,
    // subjectPublicKeyInfo, ...`, and they are read in that order.
    let mut tbs_iter = DerReader::new(tbs);
    let mut fields: Vec<(u8, &[u8])> = Vec::new();
    while !tbs_iter.at_end() {
        let Some(tlv) = tbs_iter.read_tlv() else {
            break;
        };
        fields.push(tlv);
    }
    let mut idx = 0usize;
    if fields.first().map(|(t, _)| *t) == Some(0xA0) {
        idx = 1; // The optional version is wrapped in an explicit [0] context tag.
    }
    let spki = fields.get(idx + 5).map(|(t, v)| (*t, *v))?;
    if spki.0 != 0x30 {
        return None;
    }
    // The SubjectPublicKeyInfo is a SEQUENCE of the algorithm identifier
    // and the subjectPublicKey BIT STRING.
    let mut spki_iter = DerReader::new(spki.1);
    let (alg_tag, _alg) = spki_iter.read_tlv()?;
    if alg_tag != 0x30 {
        return None;
    }
    let (bits_tag, bits) = spki_iter.read_tlv()?;
    if bits_tag != 0x03 || bits.is_empty() || bits[0] != 0x00 {
        return None;
    }
    // The key itself is an `RSAPublicKey ::= SEQUENCE { modulus INTEGER,
    // publicExponent INTEGER }`.
    let mut rsa = DerReader::new(&bits[1..]);
    let (rsa_tag, rsa_body) = rsa.read_tlv()?;
    if rsa_tag != 0x30 {
        return None;
    }
    let mut rsa_iter = DerReader::new(rsa_body);
    let (n_tag, n) = rsa_iter.read_tlv()?;
    let (e_tag, e) = rsa_iter.read_tlv()?;
    if n_tag != 0x02 || e_tag != 0x02 {
        return None;
    }
    let n = BigUint::from_bytes_be(der_integer(n));
    let e = BigUint::from_bytes_be(der_integer(e));
    if n <= BigUint::one() || e <= BigUint::one() {
        return None;
    }
    Some(RsaPublicKey { n, e })
}

/// Loads a certificate file, PEM or DER, and returns the RSA public
/// key it carries.
pub fn load_certificate_file(path: &std::path::Path) -> Option<RsaPublicKey> {
    let bytes = std::fs::read(path).ok()?;
    if let Ok(text) = std::str::from_utf8(&bytes) {
        if text.contains("BEGIN CERTIFICATE") {
            return parse_pem_rsa_public_key(text);
        }
    }
    parse_der_rsa_public_key(&bytes)
}

/// Extracts the `CN=` component of an X.509 `Name`, descending from
/// the RDNSequence through a SEQUENCE OF RDN and a SET OF
/// AttributeTypeAndValue to the attribute with OID 2.5.4.3.
fn parse_name_cn(rdn_sequence: &[u8]) -> Option<String> {
    let mut rdns = DerReader::new(rdn_sequence);
    while !rdns.at_end() {
        let (set_tag, set) = rdns.read_tlv()?;
        if set_tag != 0x31 {
            continue; // Each relative distinguished name is encoded as a SET.
        }
        let mut attrs = DerReader::new(set);
        while !attrs.at_end() {
            let (attr_tag, attr) = attrs.read_tlv()?;
            if attr_tag != 0x30 {
                continue;
            }
            let mut seq = DerReader::new(attr);
            let (oid_tag, oid) = seq.read_tlv()?;
            // OID 2.5.4.3 is the commonName attribute.
            if oid_tag != 0x06 || oid != [0x55, 0x04, 0x03] {
                continue;
            }
            let (val_tag, val) = seq.read_tlv()?;
            return match val_tag {
                0x0C | 0x13 | 0x16 => String::from_utf8(val.to_vec()).ok(), // UTF8String, PrintableString and IA5String all hold the name as plain bytes.
                _ => None,
            };
        }
    }
    None
}

/// Reseed signers are keyed by the X.509 **issuer** common name, so
/// this extracts that name from a DER certificate.
pub fn parse_der_issuer_cn(der: &[u8]) -> Option<String> {
    // The outer certificate is a SEQUENCE containing tbsCertificate,
    // signatureAlgorithm and signature.
    let mut cert = DerReader::new(der);
    let (tag, cert_body) = cert.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut cert_seq = DerReader::new(cert_body);
    let (tag, tbs) = cert_seq.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    // The TBSCertificate fields run in the order [0] version?, serial,
    // signature, **issuer**, validity, subject, spki, ...; the issuer is
    // the element this function keeps.
    let mut tbs_iter = DerReader::new(tbs);
    let mut fields: Vec<(u8, &[u8])> = Vec::new();
    while !tbs_iter.at_end() {
        let Some(tlv) = tbs_iter.read_tlv() else {
            break;
        };
        fields.push(tlv);
    }
    let idx = if fields.first().map(|(t, _)| *t) == Some(0xA0) {
        1
    } else {
        0
    };
    let issuer = fields.get(idx + 2).map(|(_, v)| *v)?;
    parse_name_cn(issuer)
}

/// Loads a certificate file, PEM or DER, and extracts the common name
/// of its issuer.
pub fn load_certificate_issuer_cn(path: &std::path::Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let der = if let Ok(text) = std::str::from_utf8(&bytes) {
        if text.contains("BEGIN CERTIFICATE") {
            pem_to_der(text)?
        } else {
            bytes
        }
    } else {
        bytes
    };
    parse_der_issuer_cn(&der)
}

/// This is a public verification key extracted from an I2P router family X.509
/// certificate (`certificates/family/*.crt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FamilyCertKey {
    /// This variant holds an uncompressed NIST P-256 public key, `x || y` in
    /// 64 bytes, used with `ECDSA-SHA256-P256`.
    EcdsaP256([u8; 64]),
    /// This variant holds a raw 32-byte Ed25519 verifying key.
    Ed25519([u8; 32]),
}

/// Parses a DER-encoded X.509 certificate and extracts `(issuer_cn, key)` for a
/// router family certificate, accepting `ECDSA-P256` (the algorithm
/// `id-ecPublicKey` with curve `prime256v1`) or `Ed25519` (`id-Ed25519`).
pub fn parse_der_family_cert(der: &[u8]) -> Option<(Option<String>, FamilyCertKey)> {
    // The OID 1.2.840.10045.2.1 identifies the id-ecPublicKey algorithm.
    const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    // The OID 1.2.840.10045.3.1.7 identifies the prime256v1 curve, also
    // called secp256r1.
    const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    // The OID 1.3.101.112 identifies the id-Ed25519 signature algorithm.
    const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];

    let mut cert = DerReader::new(der);
    let (tag, cert_body) = cert.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut cert_seq = DerReader::new(cert_body);
    let (tag, tbs) = cert_seq.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut tbs_iter = DerReader::new(tbs);
    let mut fields: Vec<(u8, &[u8])> = Vec::new();
    while !tbs_iter.at_end() {
        let Some(tlv) = tbs_iter.read_tlv() else {
            break;
        };
        fields.push(tlv);
    }
    let idx = if fields.first().map(|(t, _)| *t) == Some(0xA0) {
        1
    } else {
        0
    };
    let issuer_cn = fields
        .get(idx + 2)
        .filter(|(t, _)| *t == 0x30)
        .and_then(|(_, body)| parse_name_cn(body));
    let spki = fields.get(idx + 5).copied()?;
    if spki.0 != 0x30 {
        return None;
    }
    let mut spki_iter = DerReader::new(spki.1);
    let (alg_tag, alg_body) = spki_iter.read_tlv()?;
    if alg_tag != 0x30 {
        return None;
    }
    let (bits_tag, bits) = spki_iter.read_tlv()?;
    if bits_tag != 0x03 || bits.is_empty() || bits[0] != 0x00 {
        return None;
    }
    let key_bytes = &bits[1..];

    let mut alg_iter = DerReader::new(alg_body);
    let (oid_tag, alg_oid) = alg_iter.read_tlv()?;
    if oid_tag != 0x06 {
        return None;
    }
    let key = if alg_oid == OID_EC_PUBLIC_KEY {
        let (param_tag, param_oid) = alg_iter.read_tlv()?;
        if param_tag != 0x06 || param_oid != OID_PRIME256V1 {
            return None;
        }
        if key_bytes.len() != 65 || key_bytes[0] != 0x04 {
            return None;
        }
        let mut xy = [0u8; 64];
        xy.copy_from_slice(&key_bytes[1..65]);
        FamilyCertKey::EcdsaP256(xy)
    } else if alg_oid == OID_ED25519 {
        if key_bytes.len() != 32 {
            return None;
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(key_bytes);
        FamilyCertKey::Ed25519(pk)
    } else {
        return None;
    };
    Some((issuer_cn, key))
}

/// Parses a PEM-encoded X.509 router family certificate.
pub fn parse_pem_family_cert(pem: &str) -> Option<(Option<String>, FamilyCertKey)> {
    let der = pem_to_der(pem)?;
    parse_der_family_cert(&der)
}

/// Loads a router family certificate file in PEM or DER form.
pub fn load_family_certificate_file(
    path: &std::path::Path,
) -> Option<(Option<String>, FamilyCertKey)> {
    let bytes = std::fs::read(path).ok()?;
    if let Ok(text) = std::str::from_utf8(&bytes) {
        if text.contains("BEGIN CERTIFICATE") {
            return parse_pem_family_cert(text);
        }
    }
    parse_der_family_cert(&bytes)
}

/// Decodes the base64 body of a PEM `CERTIFICATE` block into DER
/// bytes.
fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let b64: String = pem
        .lines()
        .skip_while(|l| !l.contains("BEGIN CERTIFICATE"))
        .skip(1)
        .take_while(|l| !l.contains("END CERTIFICATE"))
        .map(|l| l.trim())
        .collect();
    if b64.is_empty() {
        return None;
    }
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .ok()
}

#[cfg(test)]
mod tests;
