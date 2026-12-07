//! Ping decryption.
//!
//! Both formats share the PBKDF2-HMAC-SHA256 master key (`ENCRYPTION_KEY`, `ENCRYPTION_SALT`,
//! 65 536 rounds, 256 bit).
//!
//! * **v2** (current): `0x02 | nonce (12) | AES-256-GCM ciphertext | tag (16)`, random nonce per
//!   ping, AAD `radioware-ping-v2`. The GCM key is `HMAC-SHA256(master, "radioware-ping-v2 aes-gcm key")`
//!   so the two formats never use the same key. The tag rejects any tampered or forged ping.
//! * **legacy**: AES-256-CBC, PKCS#7, all-zero IV, no IV on the wire and no integrity check.
//!   Wire-compatible with the original Java `CryptoService`. Accepted only while
//!   `ACCEPT_LEGACY_PINGS` is on, so already-installed apps keep working during the rollout.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use hmac::{Hmac, Mac};

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

pub const PBKDF2_ROUNDS: u32 = 65_536;
pub const V2_VERSION: u8 = 0x02;
pub const V2_NONCE_LEN: usize = 12;
pub const V2_TAG_LEN: usize = 16;
pub const V2_AAD: &[u8] = b"radioware-ping-v2";
pub const V2_KEY_INFO: &[u8] = b"radioware-ping-v2 aes-gcm key";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    V2 { nonce: [u8; V2_NONCE_LEN] },
    Legacy,
}

pub struct Crypto {
    legacy_key: [u8; 32],
    gcm: Aes256Gcm,
    accept_legacy: bool,
}

impl Crypto {
    /// Derives the keys once. (The Scala version re-derived the key for every packet.)
    pub fn new(password: &str, salt: &str, accept_legacy: bool) -> Self {
        let master = master_key(password, salt);
        Self {
            legacy_key: master,
            gcm: Aes256Gcm::new(&v2_key(&master).into()),
            accept_legacy,
        }
    }

    /// Decrypts a ping in place. Returns the plaintext and the format it arrived in,
    /// or `None` if it is neither a valid v2 ping nor (when allowed) a legacy one.
    pub fn decrypt<'a>(&self, buf: &'a mut [u8]) -> Option<(&'a [u8], Format)> {
        if buf.len() >= 1 + V2_NONCE_LEN + V2_TAG_LEN && buf[0] == V2_VERSION {
            // GCM decrypts before it checks the tag, so work on a copy: a legacy ping that
            // happens to start with 0x02 fails the tag and must reach the legacy path intact.
            let mut copy = buf.to_vec();
            if let Some((len, nonce)) = self.decrypt_v2(&mut copy) {
                let start = 1 + V2_NONCE_LEN;
                buf[start..start + len].copy_from_slice(&copy[start..start + len]);
                return Some((&buf[start..start + len], Format::V2 { nonce }));
            }
        }
        if !self.accept_legacy {
            return None;
        }
        Aes256CbcDec::new(&self.legacy_key.into(), &[0u8; 16].into())
            .decrypt_padded_mut::<Pkcs7>(buf)
            .ok()
            .map(|plain| (plain as &[u8], Format::Legacy))
    }

    /// Decrypts the body of a v2 ping in place; returns the plaintext length and the nonce.
    fn decrypt_v2(&self, buf: &mut [u8]) -> Option<(usize, [u8; V2_NONCE_LEN])> {
        let (head, rest) = buf.split_at_mut(1 + V2_NONCE_LEN);
        let nonce: [u8; V2_NONCE_LEN] = head[1..].try_into().ok()?;
        let (body, tag) = rest.split_at_mut(rest.len() - V2_TAG_LEN);
        self.gcm
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                V2_AAD,
                body,
                Tag::from_slice(tag),
            )
            .ok()?;
        Some((body.len(), nonce))
    }
}

pub fn master_key(password: &str, salt: &str) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(
        password.as_bytes(),
        salt.as_bytes(),
        PBKDF2_ROUNDS,
        &mut key,
    );
    key
}

pub fn v2_key(master: &[u8; 32]) -> [u8; 32] {
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(master).expect("any key length");
    mac.update(V2_KEY_INFO);
    mac.finalize().into_bytes().into()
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
    const PLAIN: &[u8] = b"test|51ba91bf-6b44-470f-9639-afb6687e34a5|1650029970";

    /// Cross-language vector: the iOS PingCryptoTests encrypts PLAIN with this nonce and must
    /// produce exactly these bytes (key "43g5szJ8", salt "2GHh5T3v").
    pub const V2_NONCE: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    pub const V2_VECTOR_HEX: &str = "02000102030405060708090a0bf6867dc34a355a11821be0bf0e6d0ce3be0b63ddc3144bf7db0dc31bd2bcbcdb4927637aa7ef6e64dafdced473409166c6de89c044c1373dca7e15fd3bc58c959a708a24";

    fn bytes(v: &[i8]) -> Vec<u8> {
        v.iter().map(|&b| b as u8).collect()
    }

    fn hex(s: &str) -> Vec<u8> {
        let s = s.trim();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn decrypts_reference_legacy_message() {
        let crypto = Crypto::new("43g5szJ8", "2GHh5T3v", true);
        let mut buf = bytes(&GOOD);
        let (plain, format) = crypto.decrypt(&mut buf).expect("decrypts");
        assert_eq!(plain, PLAIN);
        assert_eq!(format, Format::Legacy);
    }

    #[test]
    fn legacy_refused_when_disabled() {
        let crypto = Crypto::new("43g5szJ8", "2GHh5T3v", false);
        assert!(crypto.decrypt(&mut bytes(&GOOD)).is_none());
    }

    #[test]
    fn decrypts_reference_v2_message() {
        let crypto = Crypto::new("43g5szJ8", "2GHh5T3v", false);
        let mut buf = hex(V2_VECTOR_HEX);
        assert_eq!(&buf[1..13], &V2_NONCE);
        let (plain, format) = crypto.decrypt(&mut buf).expect("decrypts");
        assert_eq!(plain, PLAIN);
        assert_eq!(format, Format::V2 { nonce: V2_NONCE });
    }

    #[test]
    fn v2_vector_matches_encryption() {
        // Regenerates the shared vector, so a change on either side is caught here too.
        let gcm = Aes256Gcm::new(&v2_key(&master_key("43g5szJ8", "2GHh5T3v")).into());
        let mut body = PLAIN.to_vec();
        let tag = gcm
            .encrypt_in_place_detached(Nonce::from_slice(&V2_NONCE), V2_AAD, &mut body)
            .unwrap();
        let mut wire = vec![V2_VERSION];
        wire.extend_from_slice(&V2_NONCE);
        wire.extend_from_slice(&body);
        wire.extend_from_slice(&tag);
        let got: String = wire.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, V2_VECTOR_HEX.trim());
    }

    #[test]
    fn rejects_tampered_v2_message() {
        let crypto = Crypto::new("43g5szJ8", "2GHh5T3v", true);
        let good = hex(V2_VECTOR_HEX);
        for i in [1, 13, good.len() - 1] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(crypto.decrypt(&mut bad).is_none(), "byte {i} flipped");
        }
        let wrong_key = Crypto::new("other", "2GHh5T3v", true);
        assert!(wrong_key.decrypt(&mut good.clone()).is_none());
    }

    #[test]
    fn rejects_corrupted_legacy_message() {
        let crypto = Crypto::new("43g5szJ8", "2GHh5T3v", true);
        let mut bad = GOOD;
        bad[0] = -86;
        bad[58] = -14;
        assert!(crypto.decrypt(&mut bytes(&bad)).is_none());
    }

    #[test]
    fn rejects_non_block_sized_input() {
        let crypto = Crypto::new("k", "s", true);
        assert!(crypto.decrypt(&mut [1, 2, 3]).is_none());
        assert!(crypto.decrypt(&mut []).is_none());
    }
}
