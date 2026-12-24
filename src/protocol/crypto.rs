//! Cached packet AEAD + HKDF-SHA256 key derivation.
use crate::config::{AEAD_KEY_LEN, AEAD_NONCE_LEN};
use crate::error::Error;
#[cfg(not(feature = "chacha"))]
use aes_gcm::Aes256Gcm as PacketCipher;
#[cfg(not(feature = "chacha"))]
use aes_gcm::aead::{AeadInPlace, KeyInit};
use hkdf::Hkdf;
#[cfg(feature = "chacha")]
use ring::aead::{self, LessSafeKey as PacketCipher};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, ZeroizeOnDrop)]
pub struct Nonce(pub [u8; AEAD_NONCE_LEN]);
impl Nonce {
    pub fn from_salt_and_pn(salt: &[u8; AEAD_NONCE_LEN], pn: u64) -> Self {
        let mut buf = [0u8; AEAD_NONCE_LEN];
        buf.copy_from_slice(salt);
        let pn_bytes = pn.to_le_bytes();
        for i in 0..8 {
            buf[i] ^= pn_bytes[i];
        }
        Self(buf)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}
impl Direction {
    pub fn opposite(self) -> Self {
        match self {
            Self::ClientToServer => Self::ServerToClient,
            Self::ServerToClient => Self::ClientToServer,
        }
    }
}
/// A direction's traffic key: raw key + nonce salt + the cached AEAD
/// cipher (key schedule expanded once at construction).
pub struct TrafficKey {
    key: [u8; AEAD_KEY_LEN],
    salt: [u8; AEAD_NONCE_LEN],
    cipher: PacketCipher,
}
impl TrafficKey {
    pub fn from_bytes(key: [u8; AEAD_KEY_LEN], salt: [u8; AEAD_NONCE_LEN]) -> Self {
        #[cfg(not(feature = "chacha"))]
        let cipher = PacketCipher::new((&key).into());
        #[cfg(feature = "chacha")]
        let cipher = PacketCipher::new(
            aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key).expect("32-byte key"),
        );
        Self { key, salt, cipher }
    }
    pub fn key(&self) -> &[u8; AEAD_KEY_LEN] {
        &self.key
    }
    pub fn salt(&self) -> &[u8; AEAD_NONCE_LEN] {
        &self.salt
    }
    pub fn cipher(&self) -> &PacketCipher {
        &self.cipher
    }
}
impl Drop for TrafficKey {
    fn drop(&mut self) {
        self.key.zeroize();
        self.salt.zeroize();
    }
}
impl std::fmt::Debug for TrafficKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficKey")
            .field("key", &"[redacted]")
            .field("salt", &"[redacted]")
            .finish()
    }
}
pub struct TrafficKeySet {
    pub c2s: TrafficKey,
    pub s2c: TrafficKey,
}
impl TrafficKeySet {
    pub fn for_dir(&self, dir: Direction) -> &TrafficKey {
        match dir {
            Direction::ClientToServer => &self.c2s,
            Direction::ServerToClient => &self.s2c,
        }
    }
}
impl std::fmt::Debug for TrafficKeySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficKeySet")
            .field("c2s", &"<redacted>")
            .field("s2c", &"<redacted>")
            .finish()
    }
}

pub fn derive_keys(session_id: &[u8; 8], psk: &[u8; 32]) -> TrafficKeySet {
    let mut transcript = Vec::with_capacity(24);
    transcript.extend_from_slice(b"rawlink-v05");
    #[cfg(feature = "chacha")]
    transcript.extend_from_slice(b"/chacha20-poly1305");
    transcript.extend_from_slice(session_id);
    let prk = hmac_sha256(b"rawlink-hs-salt", &[psk]);
    let ck = expand_label(&prk, "c2s_key_0", &transcript);
    let cs = expand_label(&prk, "c2s_nonce_0", &transcript);
    let sk = expand_label(&prk, "s2c_key_0", &transcript);
    let ss = expand_label(&prk, "s2c_nonce_0", &transcript);
    TrafficKeySet {
        c2s: TrafficKey::from_bytes(ck, cs),
        s2c: TrafficKey::from_bytes(sk, ss),
    }
}
pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}
pub(crate) fn hkdf_expand<const N: usize>(prk: &[u8; 32], info: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    Hkdf::<Sha256>::from_prk(prk)
        .unwrap()
        .expand(info, &mut out)
        .unwrap();
    out
}
fn expand_label<const N: usize>(prk: &[u8; 32], label: &str, context: &[u8]) -> [u8; N] {
    let mut full_label = Vec::with_capacity(6 + label.len());
    full_label.extend_from_slice(b"rl-05");
    full_label.extend_from_slice(label.as_bytes());
    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
    info.extend_from_slice(&(N as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(&full_label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(prk, &info)
}
// The packet header is already in the output buffer and must stay plaintext.
pub(crate) fn encrypt_in_place(
    tk: &TrafficKey,
    pn: u64,
    buf: &mut Vec<u8>,
    start: usize,
    aad: &[u8],
) -> Result<(), Error> {
    let nonce = Nonce::from_salt_and_pn(tk.salt(), pn);
    #[cfg(not(feature = "chacha"))]
    let tag = tk
        .cipher()
        .encrypt_in_place_detached((&nonce.0).into(), aad, &mut buf[start..]);
    #[cfg(feature = "chacha")]
    let tag = {
        let n = aead::Nonce::assume_unique_for_key(nonce.0);
        let a = aead::Aad::from(aad);
        if start == 0 {
            return tk
                .cipher()
                .seal_in_place_append_tag(n, a, buf)
                .map_err(|_| Error::Crypto("seal failed".into()));
        }
        tk.cipher()
            .seal_in_place_separate_tag(n, a, &mut buf[start..])
    };
    buf.extend_from_slice(
        tag.map_err(|_| Error::Crypto("seal failed".into()))?
            .as_ref(),
    );
    Ok(())
}
pub(crate) fn decrypt_in_place<'a>(
    tk: &TrafficKey,
    pn: u64,
    buf: &'a mut [u8],
    aad: &[u8],
) -> Result<&'a [u8], Error> {
    let nonce = Nonce::from_salt_and_pn(tk.salt(), pn);
    let failed = || Error::Crypto("authentication failed".into());
    #[cfg(not(feature = "chacha"))]
    {
        let (data, tag) = buf.split_at_mut(
            buf.len()
                .checked_sub(crate::config::AEAD_TAG_LEN)
                .ok_or_else(failed)?,
        );
        tk.cipher()
            .decrypt_in_place_detached((&nonce.0).into(), aad, data, (&*tag).into())
            .map_err(|_| failed())?;
        Ok(data)
    }
    #[cfg(feature = "chacha")]
    {
        Ok(tk
            .cipher()
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce.0),
                aead::Aad::from(aad),
                buf,
            )
            .map_err(|_| failed())?)
    }
}
pub fn encrypt(tk: &TrafficKey, pn: u64, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::with_capacity(plaintext.len() + crate::config::AEAD_TAG_LEN);
    buf.extend_from_slice(plaintext);
    encrypt_in_place(tk, pn, &mut buf, 0, aad)?;
    Ok(buf)
}
pub fn decrypt(tk: &TrafficKey, pn: u64, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let mut buf = ciphertext.to_vec();
    let len = decrypt_in_place(tk, pn, &mut buf, aad)?.len();
    buf.truncate(len);
    Ok(buf)
}
