// SPDX-License-Identifier: GPL-3.0-only
//! The ciphers the protocol uses, all keyed with the 16-byte remote-input key:
//! AES-128-GCM with a 12- or 16-byte IV and a detached 16-byte tag (RTSP,
//! control, video, and older input), and AES-128-CBC with PKCS#7 (audio).

use aes::Aes128;
use aes_gcm::AesGcm;
use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::aead::{AeadInOut, KeyInit};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};

type Gcm12 = AesGcm<Aes128, U12>;
type Gcm16 = AesGcm<Aes128, U16>;

/// The GCM tag length every message uses.
pub(crate) const TAG_LEN: usize = 16;

/// AES-128-GCM keyed once, for both IV sizes.
pub(crate) struct Gcm {
    iv12: Gcm12,
    iv16: Gcm16,
}

impl Gcm {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        Gcm {
            iv12: Gcm12::new(key.into()),
            iv16: Gcm16::new(key.into()),
        }
    }

    /// Encrypts `buf` in place and returns the tag. The IV is 12 or 16 bytes.
    pub(crate) fn seal(&self, iv: &[u8], buf: &mut [u8]) -> Option<[u8; TAG_LEN]> {
        let tag = match iv.len() {
            12 => {
                let nonce: [u8; 12] = iv.try_into().ok()?;
                self.iv12
                    .encrypt_inout_detached(&nonce.into(), &[], buf.into())
                    .ok()?
            }
            16 => {
                let nonce: [u8; 16] = iv.try_into().ok()?;
                self.iv16
                    .encrypt_inout_detached(&nonce.into(), &[], buf.into())
                    .ok()?
            }
            _ => return None,
        };
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(&tag);
        Some(out)
    }

    /// Decrypts `buf` in place, checking `tag`. False when it doesn't check out.
    pub(crate) fn open(&self, iv: &[u8], tag: &[u8], buf: &mut [u8]) -> bool {
        let Ok(tag) = <[u8; TAG_LEN]>::try_from(tag) else {
            return false;
        };
        match iv.len() {
            12 => {
                let Ok(nonce) = <[u8; 12]>::try_from(iv) else {
                    return false;
                };
                self.iv12
                    .decrypt_inout_detached(&nonce.into(), &[], buf.into(), &tag.into())
                    .is_ok()
            }
            16 => {
                let Ok(nonce) = <[u8; 16]>::try_from(iv) else {
                    return false;
                };
                self.iv16
                    .decrypt_inout_detached(&nonce.into(), &[], buf.into(), &tag.into())
                    .is_ok()
            }
            _ => false,
        }
    }
}

/// Decrypts AES-128-CBC with PKCS#7 padding in place; returns the plaintext
/// length.
pub(crate) fn cbc_decrypt(key: &[u8; 16], iv: &[u8; 16], buf: &mut [u8]) -> Option<usize> {
    let dec = cbc::Decryptor::<Aes128>::new(key.into(), iv.into());
    dec.decrypt_padded::<Pkcs7>(buf).ok().map(|p| p.len())
}

/// Encrypts AES-128-CBC with PKCS#7 padding; for tests and the test host.
#[doc(hidden)]
pub fn cbc_encrypt(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    use cbc::cipher::BlockModeEncrypt;
    let enc = cbc::Encryptor::<Aes128>::new(key.into(), iv.into());
    let mut buf = vec![0u8; data.len() / 16 * 16 + 16];
    buf[..data.len()].copy_from_slice(data);
    let n = enc
        .encrypt_padded::<Pkcs7>(&mut buf, data.len())
        .expect("room for the padding")
        .len();
    buf.truncate(n);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gcm_known_answer() {
        // NIST GCM test case 2: zero key, zero 12-byte IV, one zero block.
        let gcm = Gcm::new(&[0u8; 16]);
        let mut buf = [0u8; 16];
        let tag = gcm.seal(&[0u8; 12], &mut buf).unwrap();
        assert_eq!(
            buf,
            [
                0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
                0xfe, 0x78
            ]
        );
        assert_eq!(
            tag,
            [
                0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57,
                0xbd, 0xdf
            ]
        );
        assert!(gcm.open(&[0u8; 12], &tag, &mut buf));
        assert_eq!(buf, [0u8; 16]);
    }

    #[test]
    fn gcm_16_byte_iv_round_trips_and_rejects_tampering() {
        let gcm = Gcm::new(&[7u8; 16]);
        let iv = [3u8; 16];
        let mut buf = *b"hello, input!!!!";
        let tag = gcm.seal(&iv, &mut buf).unwrap();
        let mut bad = buf;
        bad[0] ^= 1;
        assert!(!gcm.open(&iv, &tag, &mut bad));
        assert!(gcm.open(&iv, &tag, &mut buf));
        assert_eq!(&buf, b"hello, input!!!!");
    }

    #[test]
    fn cbc_round_trip() {
        let key = [1u8; 16];
        let iv = [2u8; 16];
        let mut ct = cbc_encrypt(&key, &iv, b"opus packet bytes");
        assert_eq!(ct.len(), 32);
        let n = cbc_decrypt(&key, &iv, &mut ct).unwrap();
        assert_eq!(&ct[..n], b"opus packet bytes");
    }
}
