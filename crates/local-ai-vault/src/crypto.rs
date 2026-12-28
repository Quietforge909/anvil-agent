use crate::{SecretValue, VaultError};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fmt;
use zeroize::Zeroizing;

pub(crate) const KEY_BYTES: usize = 32;
pub(crate) const NONCE_BYTES: usize = 24;
const SALT_BYTES: usize = 16;

pub struct VaultMasterKey(Zeroizing<[u8; KEY_BYTES]>);

impl VaultMasterKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn generate() -> Result<Self, VaultError> {
        let mut key = [0_u8; KEY_BYTES];
        getrandom::fill(&mut key).map_err(|_| VaultError::Cryptography("operating-system RNG"))?;
        Ok(Self::from_bytes(key))
    }

    pub(crate) fn expose(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for VaultMasterKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VaultMasterKey([REDACTED])")
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PassphraseKdf {
    pub algorithm: String,
    pub version: u32,
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
    pub salt: [u8; SALT_BYTES],
}

impl PassphraseKdf {
    pub fn rfc_9106_low_memory() -> Result<Self, VaultError> {
        let mut salt = [0_u8; SALT_BYTES];
        getrandom::fill(&mut salt).map_err(|_| VaultError::Cryptography("operating-system RNG"))?;
        Ok(Self {
            algorithm: "argon2id".into(),
            version: 19,
            memory_kib: 65_536,
            iterations: 3,
            lanes: 4,
            salt,
        })
    }

    pub(crate) fn validate(&self) -> Result<(), VaultError> {
        if self.algorithm != "argon2id"
            || self.version != 19
            || self.memory_kib < 65_536
            || self.memory_kib > 2 * 1024 * 1024
            || self.iterations == 0
            || self.iterations > 32
            || self.lanes == 0
            || self.lanes > 64
            || self.salt.iter().all(|byte| *byte == 0)
        {
            return Err(VaultError::Cryptography("Argon2id parameters"));
        }
        Ok(())
    }
}

pub fn derive_master_key(
    passphrase: &SecretValue,
    parameters: &PassphraseKdf,
) -> Result<VaultMasterKey, VaultError> {
    parameters.validate()?;
    let params = Params::new(
        parameters.memory_kib,
        parameters.iterations,
        parameters.lanes,
        Some(KEY_BYTES),
    )
    .map_err(|_| VaultError::Cryptography("Argon2id parameters"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = [0_u8; KEY_BYTES];
    argon2
        .hash_password_into(passphrase.expose(), &parameters.salt, &mut output)
        .map_err(|_| VaultError::Cryptography("Argon2id derivation"))?;
    Ok(VaultMasterKey::from_bytes(output))
}

pub(crate) struct EncryptedPayload {
    pub nonce: [u8; NONCE_BYTES],
    pub ciphertext: Vec<u8>,
}

pub(crate) fn encrypt(
    key: &VaultMasterKey,
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<EncryptedPayload, VaultError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.expose())
        .map_err(|_| VaultError::Cryptography("XChaCha20 key"))?;
    let mut nonce = [0_u8; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::Cryptography("operating-system RNG"))?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map_err(|_| VaultError::Cryptography("XChaCha20 encryption"))?;
    Ok(EncryptedPayload { nonce, ciphertext })
}

pub(crate) fn decrypt(
    key: &VaultMasterKey,
    nonce: &[u8],
    ciphertext: &[u8],
    associated_data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let nonce: [u8; NONCE_BYTES] = nonce
        .try_into()
        .map_err(|_| VaultError::InvalidCiphertext)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.expose())
        .map_err(|_| VaultError::Cryptography("XChaCha20 key"))?;
    let plaintext = cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad: associated_data,
            },
        )
        .map_err(|_| VaultError::InvalidCiphertext)?;
    Ok(Zeroizing::new(plaintext))
}

pub(crate) fn keyed_fingerprint(key: &VaultMasterKey, domain: &[u8], value: &[u8]) -> [u8; 32] {
    const BLOCK_BYTES: usize = 64;
    let mut inner_pad = Zeroizing::new([0x36_u8; BLOCK_BYTES]);
    let mut outer_pad = Zeroizing::new([0x5c_u8; BLOCK_BYTES]);
    for (index, byte) in key.expose().iter().enumerate() {
        inner_pad[index] ^= byte;
        outer_pad[index] ^= byte;
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad.as_slice());
    inner.update(domain);
    inner.update([0]);
    inner.update(value);
    let inner_digest = Zeroizing::new(<[u8; 32]>::from(inner.finalize()));
    let mut outer = Sha256::new();
    outer.update(outer_pad.as_slice());
    outer.update(inner_digest.as_slice());
    outer.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyed_fingerprint_matches_an_independent_hmac_sha256_vector() {
        let key = VaultMasterKey::from_bytes([0x0B; KEY_BYTES]);
        let fingerprint = keyed_fingerprint(&key, b"local-ai:test-domain", b"fixture-value");
        assert_eq!(
            fingerprint,
            [
                0x0f, 0xb1, 0x93, 0xca, 0x14, 0x75, 0x56, 0x7f, 0x49, 0x45, 0xe9, 0x92, 0x8d, 0x8c,
                0x61, 0x69, 0xdc, 0x10, 0x28, 0x31, 0xc4, 0x89, 0xf7, 0x02, 0xb5, 0x29, 0x30, 0xda,
                0x5d, 0xa4, 0xa5, 0x24,
            ]
        );
    }

    #[test]
    fn authenticated_encryption_rejects_ciphertext_nonce_and_aad_changes() {
        let key = VaultMasterKey::from_bytes([0x51; KEY_BYTES]);
        let encrypted = encrypt(&key, b"owner-secret", b"credential:v1").unwrap();

        assert_eq!(
            decrypt(
                &key,
                &encrypted.nonce,
                &encrypted.ciphertext,
                b"credential:v1"
            )
            .unwrap()
            .as_slice(),
            b"owner-secret"
        );

        let mut changed_ciphertext = encrypted.ciphertext.clone();
        changed_ciphertext[0] ^= 1;
        assert!(matches!(
            decrypt(
                &key,
                &encrypted.nonce,
                &changed_ciphertext,
                b"credential:v1"
            ),
            Err(VaultError::InvalidCiphertext)
        ));

        let mut changed_nonce = encrypted.nonce;
        changed_nonce[0] ^= 1;
        assert!(matches!(
            decrypt(
                &key,
                &changed_nonce,
                &encrypted.ciphertext,
                b"credential:v1"
            ),
            Err(VaultError::InvalidCiphertext)
        ));
        assert!(matches!(
            decrypt(
                &key,
                &encrypted.nonce,
                &encrypted.ciphertext,
                b"credential:v2"
            ),
            Err(VaultError::InvalidCiphertext)
        ));
    }

    #[test]
    fn ten_thousand_authenticated_round_trips_are_stable() {
        let key = VaultMasterKey::from_bytes([0xA7; KEY_BYTES]);
        for sequence in 0_u32..10_000 {
            let plaintext = sequence.to_be_bytes();
            let aad = (sequence ^ 0x5A5A_5A5A).to_be_bytes();
            let encrypted = encrypt(&key, &plaintext, &aad).unwrap();
            let decrypted = decrypt(&key, &encrypted.nonce, &encrypted.ciphertext, &aad).unwrap();
            assert_eq!(decrypted.as_slice(), plaintext);
        }
    }
}
