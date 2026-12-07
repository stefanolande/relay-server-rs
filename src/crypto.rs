//! Ping decryption: AES-256-CBC, PKCS#7 padding, zero IV, key = PBKDF2-HMAC-SHA256(key, salt, 65 536, 256 bit).
//! Wire-compatible with the original Java `CryptoService`.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

pub const PBKDF2_ROUNDS: u32 = 65_536;

pub struct Crypto {
    key: [u8; 32],
}

impl Crypto {
    /// Derives the AES key once. (The Scala version re-derived it for every packet.)
    pub fn new(password: &str, salt: &str) -> Self {
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(
            password.as_bytes(),
            salt.as_bytes(),
            PBKDF2_ROUNDS,
            &mut key,
        );
        Self { key }
    }

    /// Decrypts `buf` in place and returns the plaintext slice, or `None` if the padding is invalid.
    pub fn decrypt<'a>(&self, buf: &'a mut [u8]) -> Option<&'a [u8]> {
        Aes256CbcDec::new(&self.key.into(), &[0u8; 16].into())
            .decrypt_padded_mut::<Pkcs7>(buf)
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Same vectors as the Scala CryptoServiceTest.
    const GOOD: [i8; 64] = [
        -76, -76, -11, 87, -114, -93, -114, -40, 114, -15, -40, 127, 113, -120, 91, -45, -45, -40,
        -114, 5, -66, 41, -48, 85, -125, -69, -64, 82, 39, 11, 8, 74, -71, 80, 74, -97, -108, 110,
        114, -21, -86, 20, -37, 118, 28, -120, -44, 99, -66, 21, 21, -37, 103, -110, -78, -1, -114,
        110, 22, 8, 98, -13, -83, -54,
    ];

    fn bytes(v: &[i8]) -> Vec<u8> {
        v.iter().map(|&b| b as u8).collect()
    }

    #[test]
    fn decrypts_reference_message() {
        let crypto = Crypto::new("43g5szJ8", "2GHh5T3v");
        let mut buf = bytes(&GOOD);
        let plain = crypto.decrypt(&mut buf).expect("decrypts");
        assert_eq!(
            plain,
            b"test|51ba91bf-6b44-470f-9639-afb6687e34a5|1650029970"
        );
    }

    #[test]
    fn rejects_corrupted_message() {
        let crypto = Crypto::new("43g5szJ8", "2GHh5T3v");
        let mut bad = GOOD;
        bad[0] = -86;
        bad[58] = -14;
        assert!(crypto.decrypt(&mut bytes(&bad)).is_none());
    }

    #[test]
    fn rejects_non_block_sized_input() {
        let crypto = Crypto::new("k", "s");
        assert!(crypto.decrypt(&mut [1, 2, 3]).is_none());
        assert!(crypto.decrypt(&mut []).is_none());
    }
}
