//! JJIR PATCH (2026-12-02): post-quantum hybrid key exchange X25519MLKEM768
//! (draft-ietf-tls-ecdhe-mlkem, IANA 0x11ec), offered FIRST by default.
//!
//! Why: this provider offered only X25519 / P-256 / P-384, so every TLS
//! connection made with it could be recorded today and decrypted once a large
//! quantum computer exists ("harvest now, decrypt later"; RSA/ECC break
//! estimates fell to < 1M qubits in 2025). Browsers, Cloudflare and Google's
//! front ends already negotiate X25519MLKEM768. The same construction already
//! lived in `oxitls-adapter-rustls-rustcrypto` (feature `post-quantum`), but
//! not in this provider, which is the one every app installs.
//!
//! Wire layout (PQ-first throughout):
//! - client share: ML-KEM-768 encapsulation key (1184 B) ‖ X25519 pub (32 B)
//! - server share: ML-KEM-768 ciphertext (1088 B) ‖ X25519 pub (32 B)
//! - shared secret: ML-KEM-768 ss (32 B) ‖ X25519 ss (32 B)
//!
//! TLS 1.3 only. The client also sends a plain X25519 share (hybrid_component),
//! so a server without ML-KEM still completes without a HelloRetryRequest.

#[cfg(feature = "alloc")]
use alloc::{boxed::Box, vec::Vec};

use ml_kem::{
    Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, Kem, KeyExport, MlKem768,
};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use x25519_dalek::{EphemeralSecret, PublicKey};

const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;
const X_LEN: usize = 32;
const CLIENT_SHARE_LEN: usize = EK_LEN + X_LEN;
const SERVER_SHARE_LEN: usize = CT_LEN + X_LEN;

fn bad_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

fn x25519_secret() -> EphemeralSecret {
    EphemeralSecret::random_from_rng(&mut rand_core::UnwrapErr(getrandom::SysRng))
}

fn peer_x25519(bytes: &[u8]) -> Result<PublicKey, Error> {
    let arr: [u8; X_LEN] = bytes.try_into().map_err(|_| bad_share())?;
    Ok(PublicKey::from(arr))
}

#[derive(Debug)]
pub struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (dk, ek): (DecapsulationKey768, EncapsulationKey768) = MlKem768::generate_keypair();
        let x_priv = x25519_secret();
        let x_pub = PublicKey::from(&x_priv);
        let mut share = Vec::with_capacity(CLIENT_SHARE_LEN);
        share.extend_from_slice(ek.to_bytes().as_ref());
        share.extend_from_slice(x_pub.as_bytes());
        Ok(Box::new(Active { dk, x_priv, share }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if peer.len() != CLIENT_SHARE_LEN {
            return Err(bad_share());
        }
        let (ek_bytes, x_bytes) = peer.split_at(EK_LEN);
        let ek_arr = ml_kem::array::Array::try_from(ek_bytes).map_err(|_| bad_share())?;
        let ek = EncapsulationKey768::new(&ek_arr).map_err(|_| bad_share())?;
        let (ct, kem_ss) = ek.encapsulate();
        let x_priv = x25519_secret();
        let x_pub = PublicKey::from(&x_priv);
        let x_ss = x_priv.diffie_hellman(&peer_x25519(x_bytes)?);
        let mut pub_key = Vec::with_capacity(SERVER_SHARE_LEN);
        pub_key.extend_from_slice(ct.as_ref());
        pub_key.extend_from_slice(x_pub.as_bytes());
        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(kem_ss.as_ref());
        secret.extend_from_slice(x_ss.as_bytes());
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    dk: DecapsulationKey768,
    x_priv: EphemeralSecret,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != SERVER_SHARE_LEN {
            return Err(bad_share());
        }
        let (ct, x_bytes) = peer.split_at(CT_LEN);
        let kem_ss = self.dk.decapsulate_slice(ct).map_err(|_| bad_share())?;
        let x_ss = self.x_priv.diffie_hellman(&peer_x25519(x_bytes)?);
        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(kem_ss.as_ref());
        secret.extend_from_slice(x_ss.as_bytes());
        Ok(SharedSecret::from(secret))
    }

    /// The plain X25519 share inside the hybrid one, so a server that only
    /// speaks X25519 can answer without a HelloRetryRequest.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.share[EK_LEN..]))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let ss = self.x_priv.diffie_hellman(&peer_x25519(peer)?);
        Ok(SharedSecret::from(ss.as_bytes() as &[u8]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}
