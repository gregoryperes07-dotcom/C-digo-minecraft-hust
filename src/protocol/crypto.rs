//! X25519 key agreement and AES-128-CFB8 streaming transform for Minecraft connections.
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::OsRng;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CryptoError {
    InvalidAesKey,
    InvalidSharedSecret,
    InvalidX509PublicKey,
    KeyDerivationFailed,
    InvalidKeyExchangeParameters,
}
impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for CryptoError {}

/// Ephemeral X25519 key pair. Use one per online-mode connection.
pub struct X25519KeyPair {
    secret: StaticSecret,
    public: PublicKey,
}
impl X25519KeyPair {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    /// Returns the standard X.509 SubjectPublicKeyInfo encoding used by Minestom 26.4 packets.
    pub fn public_key_x509(&self) -> Vec<u8> {
        const PREFIX: [u8; 12] = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
        ];
        let mut encoded = Vec::with_capacity(44);
        encoded.extend_from_slice(&PREFIX);
        encoded.extend_from_slice(&self.public.to_bytes());
        encoded
    }

    /// Parses an X.509 X25519 public key and derives the shared secret.
    pub fn derive_shared_secret_x509(&self, encoded: &[u8]) -> Result<[u8; 32], CryptoError> {
        let peer = x25519_public_key_from_x509(encoded)?;
        self.derive_shared_secret(peer)
    }
    pub fn derive_shared_secret(&self, peer_public: [u8; 32]) -> Result<[u8; 32], CryptoError> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer_public));
        if shared.as_bytes().iter().all(|b| *b == 0) {
            return Err(CryptoError::InvalidSharedSecret);
        }
        Ok(*shared.as_bytes())
    }
}

/// Stateful AES-128-CFB8. Keep the instance alive across all socket reads/writes.
pub struct Aes128Cfb8 {
    cipher: Aes128,
    feedback: [u8; 16],
    decrypt: bool,
}
impl Aes128Cfb8 {
    pub fn new(key: &[u8], iv: [u8; 16], decrypt: bool) -> Result<Self, CryptoError> {
        let cipher = Aes128::new_from_slice(key).map_err(|_| CryptoError::InvalidAesKey)?;
        Ok(Self {
            cipher,
            feedback: iv,
            decrypt,
        })
    }
    pub fn apply(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            let mut block = aes::cipher::Block::<Aes128>::default();
            block.copy_from_slice(&self.feedback);
            self.cipher.encrypt_block(&mut block);
            let input = *byte;
            let output = input ^ block[0];
            *byte = output;
            self.feedback.copy_within(1.., 0);
            self.feedback[15] = if self.decrypt { input } else { output };
        }
    }
}

/// Derived session material for one Minecraft 26.4 online-mode connection.
pub struct SessionKeys {
    /// Expected 32-byte integrity signature sent by the client.
    pub signature: [u8; 32],
    /// Base32-hex digest sent to Mojang's session authentication endpoint.
    pub authentication_digest: String,
    /// Stateful server-to-client AES-128-CFB8 stream.
    pub encrypt: Aes128Cfb8,
    /// Stateful client-to-server AES-128-CFB8 stream.
    pub decrypt: Aes128Cfb8,
}
impl SessionKeys {
    /// Compares the client response signature in constant time.
    pub fn verify_client_signature(&self, received: &[u8]) -> bool {
        if received.len() != self.signature.len() {
            return false;
        }
        bool::from(self.signature.as_slice().ct_eq(received))
    }
}

/// Derives the 26.4 X25519/HKDF/HMAC/AES connection keys from the pinned Minestom algorithm.
pub fn derive_session_keys(
    server_key_pair: &X25519KeyPair,
    server_name: &str,
    client_name: &str,
    encoded_client_key: &[u8],
    protocol_version: i32,
    salt: i64,
    authenticate: bool,
) -> Result<SessionKeys, CryptoError> {
    if server_name.len() > 20
        || client_name.is_empty()
        || client_name.len() > 16
        || protocol_version < 0
    {
        return Err(CryptoError::InvalidKeyExchangeParameters);
    }

    // Big-endian bytes of the three signed Java long constants in upstream SessionKeyExchange.
    let hkdf_salt: [u8; 24] = [
        0x2c, 0x57, 0xd3, 0x11, 0xd9, 0xda, 0xf2, 0x87, 0x73, 0x38, 0x2f, 0x89, 0x2c, 0x0a, 0x48,
        0xfc, 0x5e, 0x4a, 0xc3, 0x55, 0x53, 0x3c, 0x9a, 0x90,
    ];

    let client_public = x25519_public_key_from_x509(encoded_client_key)?;
    let shared_secret = server_key_pair.derive_shared_secret(client_public)?;
    let server_public = server_key_pair.public_key_x509();
    let peers = format!("a={server_name};b={client_name}");
    let connection_params = format!("{peers};protocol={protocol_version}");

    let mut salt_material = Vec::with_capacity(32);
    salt_material.extend_from_slice(&salt.to_be_bytes());
    salt_material.extend_from_slice(&hkdf_salt);
    let hkdf = Hkdf::<Sha256>::new(Some(&salt_material), &shared_secret);

    let mut server_to_client = [0_u8; 16];
    let mut client_to_server = [0_u8; 16];
    let mut authentication_key = [0_u8; 32];
    let mut integrity_key = [0_u8; 32];
    hkdf.expand(
        format!("a_to_b;{connection_params}").as_bytes(),
        &mut server_to_client,
    )
    .map_err(|_| CryptoError::KeyDerivationFailed)?;
    hkdf.expand(
        format!("b_to_a;{connection_params}").as_bytes(),
        &mut client_to_server,
    )
    .map_err(|_| CryptoError::KeyDerivationFailed)?;
    hkdf.expand(
        format!("authenticate;{peers}").as_bytes(),
        &mut authentication_key,
    )
    .map_err(|_| CryptoError::KeyDerivationFailed)?;
    hkdf.expand(format!("verify;{peers}").as_bytes(), &mut integrity_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut integrity = <Hmac<Sha256> as Mac>::new_from_slice(&integrity_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    integrity.update(&protocol_version.to_be_bytes());
    integrity.update(b"+");
    integrity.update(&salt.to_be_bytes());
    integrity.update(b"+");
    integrity.update(&[if authenticate { 1 } else { 2 }]);
    integrity.update(b"+");
    integrity.update(server_name.as_bytes());
    integrity.update(b"+");
    integrity.update(&server_public);
    integrity.update(b"+");
    integrity.update(client_name.as_bytes());
    integrity.update(b"+");
    integrity.update(encoded_client_key);
    let signature_bytes = integrity.finalize().into_bytes();
    let mut signature = [0_u8; 32];
    signature.copy_from_slice(&signature_bytes);

    let mut authentication = <Hmac<Sha256> as Mac>::new_from_slice(&authentication_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    authentication.update(&server_public);
    authentication.update(b"+");
    authentication.update(encoded_client_key);
    let digest = authentication.finalize().into_bytes();
    let authentication_digest = base32_hex_25(&digest[..25]);

    let java_seed = java_byte_array_hash(&signature);
    let mut java_random = JavaRandom::new(java_seed);
    let mut server_to_client_iv = [0_u8; 16];
    let mut client_to_server_iv = [0_u8; 16];
    java_random.next_bytes(&mut server_to_client_iv);
    java_random.next_bytes(&mut client_to_server_iv);

    Ok(SessionKeys {
        signature,
        authentication_digest,
        encrypt: Aes128Cfb8::new(&server_to_client, server_to_client_iv, false)?,
        decrypt: Aes128Cfb8::new(&client_to_server, client_to_server_iv, true)?,
    })
}

fn base32_hex_25(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut result = String::with_capacity(40);
    let (chunks, remainder) = bytes.as_chunks::<5>();
    debug_assert!(remainder.is_empty());
    for chunk in chunks {
        let mut group = 0_u64;
        for byte in chunk {
            group = (group << 8) | (*byte as u64);
        }
        for shift in (0..=35).rev().step_by(5) {
            result.push(ALPHABET[((group >> shift) & 31) as usize] as char);
        }
    }
    result
}

fn java_byte_array_hash(bytes: &[u8]) -> i32 {
    bytes.iter().fold(1_i32, |hash, byte| {
        hash.wrapping_mul(31).wrapping_add(*byte as i8 as i32)
    })
}

/// Java's java.util.Random, including its nextBytes byte order, for protocol-compatible IV derivation.
struct JavaRandom {
    seed: u64,
}
impl JavaRandom {
    fn new(seed: i32) -> Self {
        Self {
            seed: ((seed as i64 as u64) ^ 0x5deece66d) & ((1_u64 << 48) - 1),
        }
    }
    fn next(&mut self, bits: u32) -> u32 {
        self.seed = self.seed.wrapping_mul(0x5deece66d).wrapping_add(0xb) & ((1_u64 << 48) - 1);
        (self.seed >> (48 - bits)) as u32
    }
    fn next_bytes(&mut self, bytes: &mut [u8]) {
        let mut offset = 0;
        while offset < bytes.len() {
            let mut value = self.next(32);
            for _ in 0..4 {
                if offset == bytes.len() {
                    break;
                }
                bytes[offset] = value as u8;
                value >>= 8;
                offset += 1;
            }
        }
    }
}

/// Parses the exact X.509 SubjectPublicKeyInfo representation used for X25519.
pub fn x25519_public_key_from_x509(encoded: &[u8]) -> Result<[u8; 32], CryptoError> {
    const PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
    ];
    if encoded.len() != 44 || encoded[..12] != PREFIX {
        return Err(CryptoError::InvalidX509PublicKey);
    }
    let mut raw = [0_u8; 32];
    raw.copy_from_slice(&encoded[12..]);
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn x25519_peers_derive_same_secret() {
        let a = X25519KeyPair::generate();
        let b = X25519KeyPair::generate();
        assert_eq!(
            a.derive_shared_secret(b.public_key()).unwrap(),
            b.derive_shared_secret(a.public_key()).unwrap()
        );
    }
    #[test]
    fn x25519_x509_encoding_round_trips_and_rejects_malformed_der() {
        let alice = X25519KeyPair::generate();
        let bob = X25519KeyPair::generate();
        let encoded = bob.public_key_x509();
        assert_eq!(
            x25519_public_key_from_x509(&encoded).unwrap(),
            bob.public_key()
        );
        assert_eq!(
            alice.derive_shared_secret_x509(&encoded).unwrap(),
            bob.derive_shared_secret(alice.public_key()).unwrap()
        );
        assert_eq!(
            x25519_public_key_from_x509(&encoded[..43]),
            Err(CryptoError::InvalidX509PublicKey)
        );
    }

    #[test]
    fn rejects_low_order_peer_key() {
        assert_eq!(
            X25519KeyPair::generate().derive_shared_secret([0; 32]),
            Err(CryptoError::InvalidSharedSecret)
        );
    }
    #[test]
    fn session_key_exchange_derives_repeatable_signature_and_auth_digest() {
        let server = X25519KeyPair::generate();
        let client = X25519KeyPair::generate();
        let client_public = client.public_key_x509();
        let first = derive_session_keys(
            &server,
            "",
            "Player",
            &client_public,
            779,
            0x0102030405060708,
            true,
        )
        .unwrap();
        let second = derive_session_keys(
            &server,
            "",
            "Player",
            &client_public,
            779,
            0x0102030405060708,
            true,
        )
        .unwrap();
        assert_eq!(first.signature, second.signature);
        assert_eq!(first.authentication_digest, second.authentication_digest);
        assert_eq!(first.authentication_digest.len(), 40);
        assert!(first.verify_client_signature(&first.signature));
        let mut wrong_signature = first.signature;
        wrong_signature[0] ^= 1;
        assert!(!first.verify_client_signature(&wrong_signature));
        assert!(first
            .authentication_digest
            .chars()
            .all(|c| c.is_ascii_digit() || ('A'..='V').contains(&c)));
    }

    #[test]
    fn session_key_exchange_binds_protocol_salt_identity_and_auth_mode() {
        let server = X25519KeyPair::generate();
        let client = X25519KeyPair::generate();
        let key = client.public_key_x509();
        let base = derive_session_keys(&server, "", "Player", &key, 779, 1, true).unwrap();
        let changed = derive_session_keys(&server, "", "Player", &key, 779, 2, true).unwrap();
        assert_ne!(base.signature, changed.signature);
    }

    #[test]
    fn cfb8_round_trips_across_chunk_boundaries() {
        let key = [0x42; 16];
        let iv = [0x24; 16];
        let original = b"Minecraft packet bytes split between TCP reads";
        let mut bytes = original.to_vec();
        let mut enc = Aes128Cfb8::new(&key, iv, false).unwrap();
        enc.apply(&mut bytes[..13]);
        enc.apply(&mut bytes[13..]);
        let mut dec = Aes128Cfb8::new(&key, iv, true).unwrap();
        dec.apply(&mut bytes[..7]);
        dec.apply(&mut bytes[7..]);
        assert_eq!(bytes, original);
    }
    #[test]
    fn cfb8_matches_nist_known_vector() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let iv = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let plain = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let expected = [
            0x3b, 0x79, 0x42, 0x4c, 0x9c, 0x0d, 0xd4, 0x36, 0xba, 0xce, 0x9e, 0x0e, 0xd4, 0x58,
            0x6a, 0x4f,
        ];
        let mut actual = plain;
        Aes128Cfb8::new(&key, iv, false).unwrap().apply(&mut actual);
        assert_eq!(actual, expected);
    }
}
