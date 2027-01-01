//! Noise IK handshake, the key schedule, and the AEAD wrapper used for both
//! control messages and data chunks.

use std::io::{Read, Write};

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use anyhow::{Context, Result, anyhow, bail, ensure};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::{
    Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, Kem, KeyExport, MlKem768,
    TryKeyInit,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::keys::{PrivateKey, PublicKey};

mod noise;

const NOISE_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"mjolnir v3";
const NOISE_MAX: usize = 65535;
/// An ML-KEM-768 encapsulation key, message 1's payload.
const KEM_EK_LEN: usize = 1184;
/// An ML-KEM-768 ciphertext, which opens message 2's payload.
const KEM_CT_LEN: usize = 1088;
/// IK message 1: `e` (32), encrypted `s` (32 + 16), and the encrypted
/// encapsulation key (1184 + 16).
const IK_MSG1_LEN: usize = 32 + 48 + KEM_EK_LEN + TAG_LEN;
/// IK message 1 of protocol version 2, whose payload was empty.
const V2_MSG1_LEN: usize = 96;

pub const TAG_LEN: usize = 16;
/// Bytes of BLAKE3 kept per chunk.
pub const DIGEST_LEN: usize = 16;

/// A chunk's digest: BLAKE3 of its plaintext, truncated to 16 bytes.
pub fn chunk_digest(plaintext: &[u8]) -> [u8; DIGEST_LEN] {
    blake3::hash(plaintext).as_bytes()[..DIGEST_LEN]
        .try_into()
        .unwrap()
}

/// Builds a file's `file_hash = BLAKE3(chunk_size u32 | chunk digests)`.
pub struct FileHasher(blake3::Hasher);

impl FileHasher {
    pub fn new(chunk_size: u32) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(&chunk_size.to_be_bytes());
        FileHasher(h)
    }

    /// Feeds digests in chunk order.
    pub fn update(&mut self, digests: &[u8]) {
        self.0.update(digests);
    }

    pub fn hex(&self) -> String {
        self.0.finalize().to_hex().to_string()
    }
}

/// The message the sender shows when the receiver closed during the handshake.
pub const REJECTED: &str = "the receiver rejected the handshake (this sender's key is not authorized, \
     --peer is not the receiver's public key, or the receiver runs mjolnir 0.4 or older)";

/// The AEAD that seals what a session carries. The initiator picks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[non_exhaustive]
pub enum Cipher {
    #[cfg_attr(feature = "cli", value(name = "aes256gcm"))]
    Aes256Gcm,
    #[cfg_attr(feature = "cli", value(name = "chacha20poly1305"))]
    ChaCha20Poly1305,
}

/// AES-256-GCM, unless this CPU cannot run it (see
/// [`Cipher::ensure_supported`]), or this is a build for 64-bit ARM without
/// the compiler flags that let AES-256-GCM use the CPU's instructions for it.
impl Default for Cipher {
    fn default() -> Self {
        if AES_INSTRUCTIONS_USED && aes_instructions_present() {
            Cipher::Aes256Gcm
        } else {
            Cipher::ChaCha20Poly1305
        }
    }
}

impl Cipher {
    /// Fails for AES-256-GCM where this build would run instructions the
    /// CPU lacks. Windows ARM64 builds use the ARMv8 Cryptography Extension
    /// without checking for it (see `.cargo/config.toml`).
    pub fn ensure_supported(self) -> Result<()> {
        ensure!(
            self != Cipher::Aes256Gcm || aes_instructions_present(),
            "this CPU lacks the ARMv8 Cryptography Extension, which AES-256-GCM needs in \
             Windows ARM64 builds; use --cipher chacha20poly1305"
        );
        Ok(())
    }
}

/// Whether the AES crates are built to use the CPU's instructions. On 64-bit
/// ARM that takes the flags in `.cargo/config.toml`, which Cargo does not
/// read for a dependency.
const AES_INSTRUCTIONS_USED: bool = cfg!(not(target_arch = "aarch64"))
    || cfg!(all(
        aes_armv8,
        polyval_armv8,
        any(not(windows), target_feature = "aes")
    ));

#[cfg(all(windows, target_arch = "aarch64", target_feature = "aes"))]
fn aes_instructions_present() -> bool {
    use windows_sys::Win32::System::Threading::{
        IsProcessorFeaturePresent, PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE,
    };
    unsafe { IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE) != 0 }
}

#[cfg(not(all(windows, target_arch = "aarch64", target_feature = "aes")))]
fn aes_instructions_present() -> bool {
    true
}

enum AnyAead {
    Aes(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

/// An AEAD key whose nonce for message `counter` is `0u32 | counter u64`.
/// It holds no state, so one key can seal or open many messages of a
/// stream at once, in any order, from many threads.
pub struct FrameKey(AnyAead);

fn nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

impl FrameKey {
    /// Panics if `cipher` is not supported here; callers check it with
    /// [`Cipher::ensure_supported`] where it is chosen or accepted.
    pub fn new(cipher: Cipher, key: &[u8; 32]) -> Self {
        if let Err(e) = cipher.ensure_supported() {
            panic!("{e}");
        }
        FrameKey(match cipher {
            Cipher::Aes256Gcm => AnyAead::Aes(Box::new(Aes256Gcm::new(key.into()))),
            Cipher::ChaCha20Poly1305 => {
                AnyAead::ChaCha(Box::new(ChaCha20Poly1305::new(key.into())))
            }
        })
    }

    /// `buf` is plaintext followed by `TAG_LEN` spare bytes. Encrypts in
    /// place as message `counter` and writes the tag into the spare bytes.
    pub fn seal(&self, counter: u64, aad: &[u8], buf: &mut [u8]) -> Result<()> {
        let nonce = nonce(counter);
        let (body, tag_out) = buf.split_at_mut(buf.len() - TAG_LEN);
        let tag = match &self.0 {
            AnyAead::Aes(a) => a.encrypt_in_place_detached(&nonce.into(), aad, body),
            AnyAead::ChaCha(a) => a.encrypt_in_place_detached(&nonce.into(), aad, body),
        }
        .map_err(|_| anyhow!("encryption failed"))?;
        tag_out.copy_from_slice(&tag);
        Ok(())
    }

    /// `buf` is ciphertext followed by the tag of message `counter`. On
    /// success the plaintext is `buf[..buf.len() - TAG_LEN]`.
    pub fn open(&self, counter: u64, aad: &[u8], buf: &mut [u8]) -> Result<()> {
        ensure!(buf.len() >= TAG_LEN, "ciphertext shorter than the tag");
        let nonce = nonce(counter);
        let (body, tag) = buf.split_at_mut(buf.len() - TAG_LEN);
        let tag = (&*tag).into();
        match &self.0 {
            AnyAead::Aes(a) => a.decrypt_in_place_detached(&nonce.into(), aad, body, tag),
            AnyAead::ChaCha(a) => a.decrypt_in_place_detached(&nonce.into(), aad, body, tag),
        }
        .map_err(|_| anyhow!("authentication failed"))
    }
}

/// One direction of an in-order AEAD stream: a key and a counter that starts
/// at 0 and increments per message.
pub struct CipherState {
    key: FrameKey,
    counter: u64,
}

impl CipherState {
    pub fn new(cipher: Cipher, key: &[u8; 32]) -> Self {
        CipherState {
            key: FrameKey::new(cipher, key),
            counter: 0,
        }
    }

    fn next(&mut self) -> u64 {
        let counter = self.counter;
        self.counter = counter.checked_add(1).expect("nonce counter exhausted");
        counter
    }

    pub fn seal(&mut self, aad: &[u8], buf: &mut [u8]) -> Result<()> {
        let counter = self.next();
        self.key.seal(counter, aad, buf)
    }

    pub fn open(&mut self, aad: &[u8], buf: &mut [u8]) -> Result<()> {
        let counter = self.next();
        self.key.open(counter, aad, buf)
    }
}

/// Everything both peers derive from the handshake hash and the input key
/// material, `master | ML-KEM shared secret`. The keys are zeroed when it is
/// dropped.
pub struct SessionKeys {
    pub ctrl_s2r: [u8; 32],
    pub ctrl_r2s: [u8; 32],
    pub hello: [u8; 32],
    pub session_id: [u8; 16],
    /// HKDF-Extract output, kept as bytes so it can be zeroed.
    prk: [u8; 32],
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.ctrl_s2r.zeroize();
        self.ctrl_r2s.zeroize();
        self.hello.zeroize();
        self.prk.zeroize();
    }
}

impl SessionKeys {
    pub fn derive(handshake_hash: &[u8], ikm: &[u8]) -> Self {
        let (mut prk, _) = Hkdf::<Sha256>::extract(Some(handshake_hash), ikm);
        let mut keys = SessionKeys {
            ctrl_s2r: [0; 32],
            ctrl_r2s: [0; 32],
            hello: [0; 32],
            session_id: [0; 16],
            prk: prk.into(),
        };
        prk.as_mut_slice().zeroize();
        keys.ctrl_s2r = *keys.expand(b"ctrl s2r");
        keys.ctrl_r2s = *keys.expand(b"ctrl r2s");
        keys.hello = *keys.expand(b"hello");
        let sid = keys.expand(b"session id");
        keys.session_id.copy_from_slice(&sid[..16]);
        keys
    }

    /// `E(info)`: 32 bytes of HKDF output for the label `info`.
    pub fn expand(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut okm = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::from_prk(&self.prk)
            .expect("the PRK is one hash long")
            .expand(info, &mut *okm)
            .expect("32 bytes is a valid HKDF length");
        okm
    }

    /// `k_data(round, conn) = E("data" | round u32 | conn u32)`.
    pub fn data_key(&self, round: u32, conn: u32) -> Zeroizing<[u8; 32]> {
        let mut info = [0u8; 12];
        info[..4].copy_from_slice(b"data");
        info[4..8].copy_from_slice(&round.to_be_bytes());
        info[8..].copy_from_slice(&conn.to_be_bytes());
        self.expand(&info)
    }

    fn hello_hmac(&self, challenge: &[u8; 32], round: u32, conn: u32) -> Hmac<Sha256> {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.hello).expect("any key length works");
        mac.update(challenge);
        mac.update(&round.to_be_bytes());
        mac.update(&conn.to_be_bytes());
        mac
    }

    pub fn hello_mac(&self, challenge: &[u8; 32], round: u32, conn: u32) -> [u8; 32] {
        self.hello_hmac(challenge, round, conn)
            .finalize()
            .into_bytes()
            .into()
    }

    /// Constant-time check of a data connection's hello MAC.
    pub fn verify_hello(&self, challenge: &[u8; 32], round: u32, conn: u32, mac: &[u8]) -> bool {
        self.hello_hmac(challenge, round, conn)
            .verify_slice(mac)
            .is_ok()
    }
}

fn builder() -> snow::Builder<'static> {
    snow::Builder::with_resolver(
        NOISE_PARAMS.parse().expect("valid Noise params"),
        Box::new(noise::Resolver),
    )
}

fn write_noise(w: &mut impl Write, msg: &[u8]) -> Result<()> {
    let len = u16::try_from(msg.len()).expect("Noise messages fit in u16");
    w.write_all(&len.to_be_bytes())?;
    w.write_all(msg)?;
    w.flush()?;
    Ok(())
}

fn read_noise(r: &mut impl Read, max: usize) -> Result<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len)?;
    let len = usize::from(u16::from_be_bytes(len));
    ensure!(len <= max, "Noise message of {len} bytes is too long");
    let mut msg = vec![0u8; len];
    r.read_exact(&mut msg)?;
    Ok(msg)
}

/// The input key material: the master secret, then the ML-KEM shared
/// secret, so the session keys stay secret while either X25519 or ML-KEM
/// holds.
fn hybrid_ikm(master: &[u8], kem_secret: &mut [u8]) -> Zeroizing<[u8; 64]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(master);
    ikm[32..].copy_from_slice(kem_secret);
    kem_secret.zeroize();
    ikm
}

/// The initiator's half-finished handshake, for callers that do their own
/// I/O (the tunnel runs over async sockets). The ML-KEM decapsulation key
/// wipes itself when dropped.
pub struct Initiator {
    hs: snow::HandshakeState,
    kem: DecapsulationKey768,
}

impl Initiator {
    /// Builds Noise message 1 (without its length prefix).
    pub fn start(
        local: &PrivateKey,
        remote: &PublicKey,
        prologue: &[u8],
    ) -> Result<(Self, Vec<u8>)> {
        let mut hs = builder()
            .local_private_key(local.as_bytes())?
            .remote_public_key(&remote.0)?
            .prologue(prologue)?
            .build_initiator()?;
        let (kem, ek) = MlKem768::generate_keypair();
        let mut buf = vec![0u8; NOISE_MAX];
        let n = hs.write_message(&ek.to_bytes(), &mut buf)?;
        buf.truncate(n);
        Ok((Initiator { hs, kem }, buf))
    }

    /// Reads Noise message 2 and derives the session keys.
    pub fn finish(mut self, msg2: &[u8]) -> Result<SessionKeys> {
        // Message 2's payload, the ML-KEM ciphertext and the master secret,
        // is decrypted into `buf`.
        let mut buf = Zeroizing::new(vec![0u8; NOISE_MAX]);
        let n = self
            .hs
            .read_message(msg2, &mut buf)
            .context("Noise message 2 did not authenticate")?;
        ensure!(
            n == KEM_CT_LEN + 32,
            "Noise message 2 payload is {n} bytes, expected {}",
            KEM_CT_LEN + 32
        );
        let (ct, master) = buf[..n].split_at(KEM_CT_LEN);
        let mut kem_secret = self
            .kem
            .decapsulate_slice(ct)
            .expect("the ciphertext has ML-KEM-768's length");
        let ikm = hybrid_ikm(master, &mut kem_secret);
        Ok(SessionKeys::derive(self.hs.get_handshake_hash(), &*ikm))
    }
}

/// Responder side without I/O, between Noise message 1 and the answer to
/// it. Nothing may be sent to the peer before its key has been checked.
pub struct Responder {
    hs: snow::HandshakeState,
    /// Message 1's payload, the peer's encapsulation key.
    ek: Vec<u8>,
    peer: PublicKey,
}

impl Responder {
    /// Reads message 1, which shows the sender's static key.
    pub fn read(msg1: &[u8], local: &PrivateKey, prologue: &[u8]) -> Result<Self> {
        let mut hs = builder()
            .local_private_key(local.as_bytes())?
            .prologue(prologue)?
            .build_responder()?;
        ensure!(
            msg1.len() != V2_MSG1_LEN,
            "the sender runs mjolnir 0.4 or older, which this version cannot talk to"
        );
        let mut ek = vec![0u8; NOISE_MAX];
        let n = hs.read_message(msg1, &mut ek).map_err(|_| {
            anyhow!(
                "Noise message 1 did not decrypt: the sender did not pin this receiver's public key"
            )
        })?;
        ek.truncate(n);
        let remote = hs
            .get_remote_static()
            .context("Noise message 1 carried no static key")?;
        let peer = PublicKey(remote.try_into()?);
        Ok(Responder { hs, ek, peer })
    }

    pub fn peer(&self) -> PublicKey {
        self.peer
    }

    /// Builds message 2 (without its length prefix) and the keys, for a
    /// peer that may come in.
    pub fn accept(mut self) -> Result<(Vec<u8>, SessionKeys)> {
        let ek = EncapsulationKey768::new_from_slice(&self.ek).map_err(|_| {
            anyhow!("Noise message 1 carried no valid ML-KEM-768 encapsulation key")
        })?;
        let (ct, mut kem_secret) = ek.encapsulate();
        let mut payload = Zeroizing::new([0u8; KEM_CT_LEN + 32]);
        payload[..KEM_CT_LEN].copy_from_slice(&ct);
        let master = &mut payload[KEM_CT_LEN..];
        getrandom::fill(master).map_err(|e| anyhow!("OS random number generator: {e}"))?;
        let ikm = hybrid_ikm(master, &mut kem_secret);
        let mut buf = vec![0u8; NOISE_MAX];
        let n = self.hs.write_message(&*payload, &mut buf)?;
        buf.truncate(n);
        Ok((
            buf,
            SessionKeys::derive(self.hs.get_handshake_hash(), &*ikm),
        ))
    }
}

/// Responder side without I/O: reads Noise message 1, checks the sender's
/// static key against `authorized`, and only then builds message 2. Returns
/// message 2 (without its length prefix), the keys, and the peer's key.
pub fn respond(
    msg1: &[u8],
    local: &PrivateKey,
    authorized: &[PublicKey],
    prologue: &[u8],
) -> Result<(Vec<u8>, SessionKeys, PublicKey)> {
    let responder = Responder::read(msg1, local, prologue)?;
    let peer = responder.peer();
    if !authorized.contains(&peer) {
        bail!("sender key {peer} is not authorized");
    }
    let (msg2, keys) = responder.accept()?;
    Ok((msg2, keys, peer))
}

/// The longest Noise message 1 a responder reads.
pub const NOISE_MSG1_MAX: usize = IK_MSG1_LEN;
/// The longest Noise message an initiator reads.
pub const NOISE_MSG_MAX: usize = NOISE_MAX;

/// Sender side. Returns the session keys once the receiver has proven it
/// holds `remote`'s private key.
pub fn handshake_initiator(
    stream: &mut (impl Read + Write),
    local: &PrivateKey,
    remote: &PublicKey,
) -> Result<SessionKeys> {
    let (hs, msg1) = Initiator::start(local, remote, PROLOGUE)?;
    write_noise(stream, &msg1).context("sending Noise message 1")?;
    let msg2 = read_noise(stream, NOISE_MAX).map_err(|_| anyhow!(REJECTED))?;
    hs.finish(&msg2)
}

/// Receiver side. Reads message 1, checks the sender's static key against
/// `authorized`, and only then replies. On rejection nothing is sent.
pub fn handshake_responder(
    stream: &mut (impl Read + Write),
    local: &PrivateKey,
    authorized: &[PublicKey],
) -> Result<(SessionKeys, PublicKey)> {
    let msg1 = read_noise(stream, IK_MSG1_LEN).context("reading Noise message 1")?;
    let (msg2, keys, peer) = respond(&msg1, local, authorized, PROLOGUE)?;
    write_noise(stream, &msg2).context("sending Noise message 2")?;
    Ok((keys, peer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    type Responder = Result<(SessionKeys, PublicKey)>;

    fn run_handshake(
        sender: PrivateKey,
        pinned: PublicKey,
        receiver: PrivateKey,
        authorized: Vec<PublicKey>,
    ) -> (Result<SessionKeys>, Responder) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            handshake_responder(&mut s, &receiver, &authorized)
        });
        let mut c = TcpStream::connect(addr).unwrap();
        let client = handshake_initiator(&mut c, &sender, &pinned);
        (client, server.join().unwrap())
    }

    #[test]
    fn handshake_agrees_on_keys() {
        let (s, r) = (PrivateKey::generate(), PrivateKey::generate());
        let (spub, rpub) = (s.public_key(), r.public_key());
        let (client, server) = run_handshake(s, rpub, r, vec![spub]);
        let (client, (server, peer)) = (client.unwrap(), server.unwrap());
        assert_eq!(peer, spub);
        assert_eq!(client.ctrl_s2r, server.ctrl_s2r);
        assert_eq!(client.ctrl_r2s, server.ctrl_r2s);
        assert_eq!(client.hello, server.hello);
        assert_eq!(client.session_id, server.session_id);
        assert_eq!(client.data_key(3, 7), server.data_key(3, 7));
        assert_ne!(client.ctrl_s2r, client.ctrl_r2s);
        assert_ne!(client.data_key(0, 1), client.data_key(1, 0));
    }

    #[test]
    fn unauthorized_sender_is_named() {
        let (s, r) = (PrivateKey::generate(), PrivateKey::generate());
        let spub = s.public_key();
        let rpub = r.public_key();
        let other = PrivateKey::generate().public_key();
        let (client, server) = run_handshake(s, rpub, r, vec![other]);
        assert_eq!(client.err().unwrap().to_string(), REJECTED);
        let err = server.err().unwrap().to_string();
        assert!(err.contains(&spub.to_string()), "{err}");
    }

    #[test]
    fn wrong_pinned_key_fails_to_decrypt() {
        let (s, r) = (PrivateKey::generate(), PrivateKey::generate());
        let spub = s.public_key();
        let wrong = PrivateKey::generate().public_key();
        let (client, server) = run_handshake(s, wrong, r, vec![spub]);
        assert_eq!(client.err().unwrap().to_string(), REJECTED);
        assert!(
            server
                .err()
                .unwrap()
                .to_string()
                .contains("did not decrypt")
        );
    }

    #[test]
    fn version_2_sender_is_named() {
        let r = PrivateKey::generate();
        let err = respond(&[0u8; V2_MSG1_LEN], &r, &[], PROLOGUE)
            .err()
            .unwrap();
        assert!(err.to_string().contains("0.4 or older"), "{err}");
    }

    /// FIPS 203 rejects an encapsulation key whose coefficients are not
    /// reduced mod q; all 0xFF bytes encode 4095 > 3329.
    #[test]
    fn invalid_encapsulation_key_is_an_error() {
        let (s, r) = (PrivateKey::generate(), PrivateKey::generate());
        let mut hs = builder()
            .local_private_key(s.as_bytes())
            .unwrap()
            .remote_public_key(&r.public_key().0)
            .unwrap()
            .prologue(PROLOGUE)
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut msg1 = vec![0u8; NOISE_MAX];
        let n = hs.write_message(&[0xFF; KEM_EK_LEN], &mut msg1).unwrap();
        let err = respond(&msg1[..n], &r, &[s.public_key()], PROLOGUE)
            .err()
            .unwrap();
        assert!(err.to_string().contains("ML-KEM"), "{err}");
    }

    /// The input key material must stay `master | kem_ss`, in that order.
    #[test]
    fn hybrid_ikm_puts_master_first_and_wipes_the_kem_secret() {
        let mut kem_secret = [7u8; 32];
        let ikm = hybrid_ikm(&[2u8; 32], &mut kem_secret);
        assert_eq!(ikm[..32], [2u8; 32]);
        assert_eq!(ikm[32..], [7u8; 32]);
        assert_eq!(kem_secret, [0u8; 32]);
        let other = hybrid_ikm(&[2u8; 32], &mut [8u8; 32]);
        let hh = [1u8; 32];
        let (a, b) = (
            SessionKeys::derive(&hh, &*ikm),
            SessionKeys::derive(&hh, &*other),
        );
        assert_ne!(a.ctrl_s2r, b.ctrl_s2r);
    }

    /// The schedule must stay `HKDF(salt = handshake hash, ikm)` expanded
    /// per label, or peers on different builds disagree.
    #[test]
    fn derive_matches_one_shot_hkdf() {
        let (hh, master) = ([1u8; 32], [2u8; 32]);
        let keys = SessionKeys::derive(&hh, &master);
        let hkdf = Hkdf::<Sha256>::new(Some(&hh), &master);
        let expand = |info: &[u8]| {
            let mut okm = [0u8; 32];
            hkdf.expand(info, &mut okm).unwrap();
            okm
        };
        assert_eq!(keys.ctrl_s2r, expand(b"ctrl s2r"));
        assert_eq!(keys.ctrl_r2s, expand(b"ctrl r2s"));
        assert_eq!(keys.hello, expand(b"hello"));
        assert_eq!(keys.session_id, expand(b"session id")[..16]);
        let mut info = *b"data\0\0\0\x03\0\0\0\x07";
        assert_eq!(*keys.data_key(3, 7), expand(&info));
        info[7] = 4;
        assert_ne!(*keys.data_key(3, 7), expand(&info));
    }

    #[test]
    fn hello_mac_binds_challenge_round_and_conn() {
        let keys = SessionKeys::derive(&[1u8; 32], &[2u8; 32]);
        let ch = [9u8; 32];
        let mac = keys.hello_mac(&ch, 1, 2);
        assert!(keys.verify_hello(&ch, 1, 2, &mac));
        assert!(!keys.verify_hello(&ch, 1, 3, &mac));
        assert!(!keys.verify_hello(&ch, 2, 2, &mac));
        assert!(!keys.verify_hello(&[8u8; 32], 1, 2, &mac));
    }

    #[test]
    fn seal_open_roundtrip_both_ciphers() {
        for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
            let key = [5u8; 32];
            let (mut tx, mut rx) = (
                CipherState::new(cipher, &key),
                CipherState::new(cipher, &key),
            );
            for msg in [&b"first"[..], b"", b"third message"] {
                let mut buf = msg.to_vec();
                buf.extend_from_slice(&[0; TAG_LEN]);
                tx.seal(b"aad", &mut buf).unwrap();
                rx.open(b"aad", &mut buf).unwrap();
                assert_eq!(&buf[..msg.len()], msg);
            }
        }
    }

    #[test]
    fn frame_k_does_not_open_as_k_plus_one() {
        for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
            let key = FrameKey::new(cipher, &[6u8; 32]);
            let mut buf = vec![3u8; 100 + TAG_LEN];
            key.seal(41, b"aad", &mut buf).unwrap();
            let mut wrong = buf.clone();
            assert!(key.open(42, b"aad", &mut wrong).is_err());
            assert!(key.open(40, b"aad", &mut buf.clone()).is_err());
            key.open(41, b"aad", &mut buf).unwrap();
            assert_eq!(&buf[..100], &[3u8; 100][..]);
        }
    }

    #[test]
    fn open_rejects_out_of_order_nonce() {
        let key = [5u8; 32];
        let mut tx = CipherState::new(Cipher::Aes256Gcm, &key);
        let mut rx = CipherState::new(Cipher::Aes256Gcm, &key);
        let mut a = vec![0u8; 4 + TAG_LEN];
        let mut b = vec![1u8; 4 + TAG_LEN];
        tx.seal(b"", &mut a).unwrap();
        tx.seal(b"", &mut b).unwrap();
        assert!(rx.open(b"", &mut b).is_err());
    }
}
