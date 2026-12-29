//! RFC 8881 §§2.10.9, 18.35, 18.47. SSV contexts have no INIT exchange.
//! Only the SHA-256 and AES-256-CBC combination is advertised.
#![cfg_attr(
    not(all(feature = "server", any(feature = "blocking", feature = "tokio"))),
    allow(dead_code)
)]
use super::{
    GssAcceptorContext, GssContext, GssService, GssSession, GssStep, MAX_TOKEN, SharedSession,
    protocol,
};
use crate::v4::proto::*;
use crate::xdr::{Decoder, Encoder};
use crate::{Error, Result};
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, Weak, atomic::AtomicU32};
use zeroize::Zeroizing;

// sec_oid4 contains the value octets of the ASN.1 object identifier.
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
const AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 42];
const OID: &[u8] = &[0x2b, 6, 1, 4, 1, 0x81, 0xe1, 0x52, 1, 1];
const WINDOW: u32 = 8;
const MIC_I2T: u32 = 1;
const MIC_T2I: u32 = 2;

type Key = Zeroizing<[u8; 32]>;
type Mac256 = Hmac<Sha256>;
fn mac(key: &Key, input: &[u8]) -> Mac256 {
    let mut h = Mac256::new_from_slice(key.as_ref()).expect("HMAC accepts 32-byte keys");
    h.update(input);
    h
}
fn subkey(secret: &Key, index: u32) -> Key {
    Zeroizing::new(
        mac(secret, &index.to_be_bytes())
            .finalize()
            .into_bytes()
            .into(),
    )
}
fn invalid() -> Error {
    protocol("invalid SSV credential or token")
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| protocol("SSV randomness unavailable"))?;
    Ok(bytes)
}

pub(crate) fn proposal() -> SsvParameters {
    SsvParameters {
        ops: StateProtectOps::machine_credentials(),
        hash_algorithms: vec![SecurityOid(SHA256.to_vec())],
        encryption_algorithms: vec![SecurityOid(AES256_CBC.to_vec())],
        window: WINDOW,
        handles: 1,
    }
}
pub(crate) fn negotiate(params: &SsvParameters) -> std::result::Result<SsvInfo, Status> {
    if params.window == 0
        || params.hash_algorithms.is_empty()
        || params.encryption_algorithms.is_empty()
    {
        return Err(Status::Inval);
    }
    let hash_algorithm = params
        .hash_algorithms
        .iter()
        .position(|oid| oid.0 == SHA256)
        .ok_or(Status::HashAlgUnsupported)?;
    let encryption_algorithm = params
        .encryption_algorithms
        .iter()
        .position(|oid| oid.0 == AES256_CBC)
        .ok_or(Status::EncrAlgUnsupported)?;
    Ok(SsvInfo {
        ops: StateProtectOps::machine_credentials(),
        hash_algorithm: hash_algorithm as u32,
        encryption_algorithm: encryption_algorithm as u32,
        length: 32,
        window: params.window.min(WINDOW),
        handles: Vec::new(),
    })
}

struct Keys {
    versions: VecDeque<(u32, Key)>,
    limit: usize,
}
#[derive(Clone)]
pub(crate) struct Secret(Arc<Mutex<Keys>>);
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SSV(redacted)")
    }
}
#[derive(Clone)]
pub(crate) struct WeakSecret(Weak<Mutex<Keys>>);
impl WeakSecret {
    pub(crate) fn pin(&self) -> Option<Secret> {
        self.0.upgrade().map(Secret)
    }
}
impl Secret {
    pub(crate) fn weak(&self) -> WeakSecret {
        WeakSecret(Arc::downgrade(&self.0))
    }
    pub(crate) fn new(window: u32) -> Self {
        Self(Arc::new(Mutex::new(Keys {
            versions: VecDeque::new(),
            limit: window.clamp(1, WINDOW) as usize,
        })))
    }
    pub(crate) fn window(&self) -> Result<u32> {
        Ok(self.0.lock().map_err(|_| invalid())?.limit as u32)
    }
    fn pending(&self, delta: &[u8]) -> Result<Update> {
        let keys = self.0.lock().map_err(|_| invalid())?;
        let (seq, previous) = keys
            .versions
            .front()
            .cloned()
            .unwrap_or((0, Zeroizing::new([0; 32])));
        let mut next = previous.clone();
        if delta.len() != 32 || delta.iter().all(|&b| b == 0) {
            return Err(invalid());
        }
        for (dst, b) in next.iter_mut().zip(delta) {
            *dst ^= *b;
        }
        if next.iter().all(|&b| b == 0) {
            return Err(invalid());
        }
        Ok(Update {
            secret: self.clone(),
            seq,
            previous,
            next,
        })
    }
    pub(crate) fn accept_update(
        &self,
        delta: &[u8],
        digest: &[u8],
        args: &[u8],
        response: &[u8],
    ) -> Result<Vec<u8>> {
        let update = self.pending(delta)?;
        update
            .request_mac(args)
            .verify_slice(digest)
            .map_err(|_| invalid())?;
        let result = update
            .response_mac(response)
            .finalize()
            .into_bytes()
            .to_vec();
        update.commit()?;
        Ok(result)
    }
    pub(crate) fn acceptor(&self, principal: String) -> Box<dyn GssAcceptorContext> {
        Box::new(Mechanism {
            keys: Arc::downgrade(&self.0),
            principal: Some(principal),
        })
    }
}

pub(crate) struct Update {
    secret: Secret,
    seq: u32,
    previous: Key,
    next: Key,
}
impl Update {
    fn request_mac(&self, input: &[u8]) -> Mac256 {
        mac(&subkey(&self.previous, MIC_I2T), input)
    }
    fn response_mac(&self, input: &[u8]) -> Mac256 {
        mac(&subkey(&self.next, MIC_T2I), input)
    }
    fn commit(self) -> Result<()> {
        let mut keys = self.secret.0.lock().map_err(|_| invalid())?;
        if keys.versions.front().map_or(0, |v| v.0) != self.seq {
            return Err(invalid());
        }
        let seq = self.seq.checked_add(1).ok_or_else(invalid)?;
        keys.versions.push_front((seq, self.next));
        let limit = keys.limit;
        keys.versions.truncate(limit);
        Ok(())
    }
    pub(crate) fn verify(
        self,
        result: &CompoundResponse,
        session: SessionId,
        seq: u32,
    ) -> Result<()> {
        result.ensure_ok()?;
        let [
            OperationResult::Sequence {
                result: Some(s), ..
            },
            OperationResult::SetSsv {
                result: Some(set), ..
            },
        ] = &result.results[..]
        else {
            return Err(invalid());
        };
        if s.session_id != session || s.sequence_id != seq || s.slot_id != 0 {
            return Err(invalid());
        }
        let mut e = Encoder::new();
        e.write_u32(0); // SEQUENCE4res includes its successful discriminant.
        e.write_fixed_opaque(&s.session_id);
        for value in [
            s.sequence_id,
            s.slot_id,
            s.highest_slot_id,
            s.target_highest_slot_id,
            s.status_flags,
        ] {
            e.write_u32(value);
        }
        self.response_mac(e.as_slice())
            .verify_slice(&set.digest)
            .map_err(|_| invalid())?;
        self.commit()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Initiator {
    secret: Secret,
    handle: Vec<u8>,
    next: Arc<AtomicU32>,
    pub(crate) id: u64,
}
impl Initiator {
    pub(crate) fn exchange(result: &ExchangeIdResult, old: Option<&Self>) -> Result<Self> {
        let StateProtection::SecretStateVerifier(info) = &result.state_protection else {
            return Err(invalid());
        };
        if !info.ops.protects_session()
            || info.ops.must_enforce != StateProtectOps::machine_credentials().must_enforce
            || info.hash_algorithm != 0
            || info.encryption_algorithm != 0
            || info.length != 32
            || !(1..=WINDOW).contains(&info.window)
            || info.handles.len() != 1
            || !(1..=380).contains(&info.handles[0].len())
        {
            return Err(invalid());
        }
        let id = result.client_id;
        let (secret, next) = if result.flags & EXCHGID4_FLAG_CONFIRMED_R != 0 {
            let old = old.filter(|o| o.id == id).ok_or_else(invalid)?;
            if old.secret.window()? != info.window {
                return Err(invalid());
            }
            (old.secret.clone(), old.next.clone())
        } else {
            (Secret::new(info.window), Arc::new(AtomicU32::new(0)))
        };
        Ok(Self {
            secret,
            next,
            id,
            handle: info.handles[0].clone(),
        })
    }
    pub(crate) fn session(&self) -> SharedSession {
        SharedSession::new(GssSession {
            context: Box::new(Mechanism {
                keys: Arc::downgrade(&self.secret.0),
                principal: None,
            }),
            handle: self.handle.clone(),
            service: GssService::Privacy,
            sequence: 0,
            program: NFS4_PROGRAM,
            version: NFS4_VERSION,
            ssv_sequence: Some(self.next.clone()),
        })
    }
    pub(crate) fn prepare(&self, session: SessionId, seq: u32) -> Result<(Update, Vec<Operation>)> {
        self.contribution(session, seq, random::<32>()?.to_vec(), None)
    }
    pub(crate) fn contribution(
        &self,
        session: SessionId,
        seq: u32,
        contribution: Vec<u8>,
        provided: Option<&[u8]>,
    ) -> Result<(Update, Vec<Operation>)> {
        let mut contribution = Zeroizing::new(contribution);
        let sequence = SequenceArgs {
            session_id: session,
            sequence_id: seq,
            slot_id: 0,
            highest_slot_id: 0,
            cache_this: true,
        };
        let update = self.secret.pending(&contribution)?;
        if let Some(supplied) = provided {
            update
                .request_mac(&crate::xdr::to_bytes(&sequence)?)
                .verify_slice(supplied)
                .map_err(|_| invalid())?;
        }
        let digest = update
            .request_mac(&crate::xdr::to_bytes(&sequence)?)
            .finalize()
            .into_bytes()
            .to_vec();
        Ok((
            update,
            vec![
                Operation::Sequence(sequence),
                Operation::SetSsv(SetSsvArgs {
                    ssv: std::mem::take(&mut *contribution),
                    digest,
                }),
            ],
        ))
    }
}

#[derive(Debug)]
struct Mechanism {
    keys: Weak<Mutex<Keys>>,
    principal: Option<String>,
}
impl Mechanism {
    fn version(&self, seq: Option<u32>) -> Result<(u32, Key)> {
        let keys = self.keys.upgrade().ok_or_else(invalid)?;
        let keys = keys.lock().map_err(|_| invalid())?;
        keys.versions
            .iter()
            .find(|(n, _)| seq.is_none_or(|s| s == *n))
            .cloned()
            .ok_or_else(invalid)
    }
    fn send(&self) -> u32 {
        if self.principal.is_some() {
            MIC_T2I
        } else {
            MIC_I2T
        }
    }
    fn receive(&self) -> u32 {
        if self.principal.is_some() {
            MIC_I2T
        } else {
            MIC_T2I
        }
    }
    fn mic(seq: u32, key: &Key, message: &[u8]) -> Result<Mac256> {
        let mut e = Encoder::new();
        e.write_u32(seq);
        e.write_opaque(message, MAX_TOKEN)?;
        Ok(mac(key, e.as_slice()))
    }
}
impl GssAcceptorContext for Mechanism {
    fn principal(&self) -> Option<&str> {
        self.principal.as_deref()
    }
    fn mechanism_oid(&self) -> Option<&[u8]> {
        Some(OID)
    }
}
impl GssContext for Mechanism {
    fn needs_refresh(&self) -> bool {
        self.keys.strong_count() == 0
    }
    fn step(&mut self, _: Option<&[u8]>) -> Result<GssStep> {
        Err(invalid())
    }
    fn get_mic(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let (seq, secret) = self.version(None)?;
        let digest = Self::mic(seq, &subkey(&secret, self.send()), message)?
            .finalize()
            .into_bytes();
        let mut e = Encoder::new();
        e.write_u32(seq);
        e.write_opaque(&digest, 32)?;
        Ok(e.into_bytes())
    }
    fn verify_mic(&mut self, message: &[u8], token: &[u8]) -> Result<()> {
        let mut d = Decoder::new(token);
        let seq = d.read_u32()?;
        let digest = d.read_opaque(32)?;
        d.finish()?;
        let (_, secret) = self.version(Some(seq))?;
        Self::mic(seq, &subkey(&secret, self.receive()), message)?
            .verify_slice(digest)
            .map_err(|_| invalid())
    }
    fn wrap(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let (seq, secret) = self.version(None)?;
        let mut plain = Encoder::new();
        plain.write_opaque(&random::<16>()?, 16)?;
        plain.write_u32(seq);
        plain.write_opaque(message, MAX_TOKEN)?;
        let pad = (16 - (plain.len() + 4) % 16) % 16;
        plain.write_opaque(&[0; 16][..pad], 16)?;
        let mut data = Zeroizing::new(plain.into_bytes());
        let digest = mac(&subkey(&secret, self.send()), &data)
            .finalize()
            .into_bytes();
        let iv = random::<16>()?;
        let key = subkey(&secret, self.send() + 2);
        let mut cipher = cbc::Encryptor::<aes::Aes256>::new_from_slices(key.as_ref(), &iv)
            .map_err(|_| invalid())?;
        for block in data.as_chunks_mut::<16>().0 {
            cipher.encrypt_block(block.into());
        }
        let mut e = Encoder::new();
        e.write_u32(seq);
        e.write_opaque(&iv, 16)?;
        e.write_opaque(&data, MAX_TOKEN)?;
        e.write_opaque(&digest, 32)?;
        Ok(e.into_bytes())
    }
    fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>> {
        let mut d = Decoder::new(token);
        let seq = d.read_u32()?;
        let iv = d.read_opaque(16)?;
        let mut data = Zeroizing::new(d.read_opaque_vec(MAX_TOKEN)?);
        let digest = d.read_opaque(32)?;
        d.finish()?;
        if iv.len() != 16 || data.is_empty() || !data.len().is_multiple_of(16) {
            return Err(invalid());
        }
        let (_, secret) = self.version(Some(seq))?;
        let key = subkey(&secret, self.receive() + 2);
        let mut cipher = cbc::Decryptor::<aes::Aes256>::new_from_slices(key.as_ref(), iv)
            .map_err(|_| invalid())?;
        for block in data.as_chunks_mut::<16>().0 {
            cipher.decrypt_block(block.into());
        }
        // Authenticate the entire decrypted representation before parsing any
        // inner XDR length, padding or sequence fields.
        mac(&subkey(&secret, self.receive()), &data)
            .verify_slice(digest)
            .map_err(|_| invalid())?;
        let mut d = Decoder::new(&data);
        d.read_opaque(MAX_TOKEN)?;
        if d.read_u32()? != seq {
            return Err(invalid());
        }
        let message = d.read_opaque_vec(MAX_TOKEN)?;
        if d.read_opaque(MAX_TOKEN)?.iter().any(|&b| b != 0) {
            return Err(invalid());
        }
        d.finish()?;
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation_checks_algorithms_and_never_downgrades() {
        let mut parameters = proposal();
        let mut info = negotiate(&parameters).unwrap();
        assert_eq!(
            (info.hash_algorithm, info.encryption_algorithm, info.length),
            (0, 0, 32)
        );
        parameters.hash_algorithms[0] = SecurityOid(vec![1]);
        assert_eq!(negotiate(&parameters), Err(Status::HashAlgUnsupported));
        parameters
            .hash_algorithms
            .insert(0, SecurityOid(SHA256.to_vec()));
        parameters.encryption_algorithms[0] = SecurityOid(vec![2]);
        assert_eq!(negotiate(&parameters), Err(Status::EncrAlgUnsupported));
        let reply = |state_protection| ExchangeIdResult {
            client_id: 1,
            sequence_id: 1,
            flags: 0,
            state_protection,
        };
        assert!(Initiator::exchange(&reply(StateProtection::None), None).is_err());
        assert!(
            Initiator::exchange(
                &reply(StateProtection::SecretStateVerifier(info.clone())),
                None
            )
            .is_err()
        );
        info.handles.push(vec![1]);
        assert!(
            Initiator::exchange(
                &reply(StateProtection::SecretStateVerifier(info.clone())),
                None
            )
            .is_ok()
        );
        info.window = 0;
        assert!(
            Initiator::exchange(&reply(StateProtection::SecretStateVerifier(info)), None).is_err()
        );
    }

    #[test]
    fn ssv_tokens_are_directional_versioned_and_authenticated() {
        let state = Secret::new(2);
        let mut client = Mechanism {
            keys: Arc::downgrade(&state.0),
            principal: None,
        };
        let mut server = state.acceptor("host@EXAMPLE".into());
        assert!(client.get_mic(b"abc").is_err());
        assert!(client.wrap(b"abc").is_err());
        let delta: Vec<u8> = (0..32).collect();
        let update = state.pending(&delta).unwrap();
        let digest = update.request_mac(b"sequence").finalize().into_bytes();
        assert!(
            state
                .accept_update(&delta, &digest, b"another slot", b"result")
                .is_err()
        );
        assert!(client.get_mic(b"abc").is_err());
        let result = state
            .accept_update(&delta, &digest, b"sequence", b"result")
            .unwrap();
        update
            .response_mac(b"result")
            .verify_slice(&result)
            .unwrap();
        assert!(
            state
                .accept_update(&delta, &digest, b"sequence", b"result")
                .is_err()
        );
        let mic = client.get_mic(b"abc").unwrap();
        // Independent HMAC-SHA256 vector for the I2T subkey, seq=1 and XDR opaque "abc".
        assert_eq!(
            mic,
            [
                0, 0, 0, 1, 0, 0, 0, 32, 0xb4, 0x73, 0x16, 0xf5, 0x4e, 0x8b, 0x24, 0x46, 0xba,
                0x0c, 0x01, 0x5d, 0xef, 0x64, 0x62, 0x2b, 0x08, 0x09, 0xbe, 0x72, 0xb4, 0x72, 0xd0,
                0xdd, 0x9f, 0x57, 0x7c, 0x08, 0xf5, 0xdc, 0x7b, 0xbd,
            ]
        );
        server.verify_mic(b"abc", &mic).unwrap();
        assert!(server.verify_mic(b"xyz", &mic).is_err());
        assert!(client.verify_mic(b"abc", &mic).is_err());
        for n in 0..33 {
            let msg = vec![1; n];
            let mut token = server.wrap(&msg).unwrap();
            assert_eq!(client.unwrap(&token).unwrap(), msg);
            assert!(server.unwrap(&token).is_err());
            token[9] ^= 1;
            assert!(client.unwrap(&token).is_err());
        }
        state.pending(&[5; 32]).unwrap().commit().unwrap();
        server.verify_mic(b"abc", &mic).unwrap();
        state.pending(&[8; 32]).unwrap().commit().unwrap();
        assert!(server.verify_mic(b"abc", &mic).is_err());
        drop(update);
        drop(state);
        assert!(client.get_mic(b"abc").is_err());
    }
}
