//! X25519 key agreement and AES-128-CFB8 streaming transform for Minecraft connections.
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use rand_core::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CryptoError {
    InvalidAesKey,
    InvalidSharedSecret,
    InvalidX509PublicKey,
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
