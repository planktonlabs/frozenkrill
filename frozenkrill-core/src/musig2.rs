//! MuSig2 (BIP 327) for keys derived from an aggregate key (BIP 328) and spent
//! by the Taproot key path (BIP 341), whether the output also has scripts or not.
//!
//! All operations on secrets are libsecp256k1's. This module only decides what
//! they are applied to, and makes a secret nonce impossible to use twice: two
//! signatures with the same nonce reveal the private key.

use std::collections::BTreeMap;

use anyhow::{Context, bail, ensure};
use bitcoin::{
    NetworkKind, ScriptBuf, TapNodeHash, TapTweakHash, XOnlyPublicKey,
    bip32::{ChainCode, ChildNumber, Fingerprint, Xpub},
    key::TweakedPublicKey,
    secp256k1::{Keypair, PublicKey, Secp256k1, Verification, schnorr},
};
use rand::TryRngCore;
use secp256k1_musig::{self as upstream, musig};
use zeroize::Zeroizing;

pub use musig::{PartialSignature, PublicNonce};

/// SHA256("MuSig2MuSig2MuSig2"), the chain code of every aggregate key (BIP 328)
const CHAIN_CODE: [u8; 32] = [
    0x86, 0x80, 0x87, 0xca, 0x02, 0xa6, 0xf9, 0x74, 0xc4, 0x59, 0x89, 0x24, 0xc3, 0x6b, 0x57, 0x76,
    0x2d, 0x32, 0xcb, 0x45, 0x71, 0x71, 0x67, 0xe3, 0x00, 0x62, 0x2c, 0x71, 0x67, 0xe3, 0x89, 0x65,
];

fn to_upstream(key: &PublicKey) -> upstream::PublicKey {
    upstream::PublicKey::from_byte_array_compressed(key.serialize())
        .expect("both libraries accept the same points")
}

fn from_upstream(key: &upstream::PublicKey) -> PublicKey {
    PublicKey::from_slice(&key.serialize()).expect("both libraries accept the same points")
}

fn aggregate(keys: &[PublicKey]) -> musig::KeyAggCache {
    let keys: Vec<_> = keys.iter().map(to_upstream).collect();
    musig::KeyAggCache::new(&keys.iter().collect::<Vec<_>>())
}

/// The untweaked aggregate of the participants of a wallet
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregateKey {
    participants: Vec<PublicKey>,
    cache: musig::KeyAggCache,
}

impl AggregateKey {
    /// Aggregates the keys in the order of BIP 327's KeySort, whatever order they come in
    pub fn new(mut participants: Vec<PublicKey>) -> anyhow::Result<Self> {
        ensure!(!participants.is_empty(), "MuSig2 needs at least one key");
        participants.sort_unstable_by_key(PublicKey::serialize);
        let cache = aggregate(&participants);
        Ok(Self {
            participants,
            cache,
        })
    }

    /// The participants in the order in which they were aggregated
    pub fn participants(&self) -> &[PublicKey] {
        &self.participants
    }

    pub fn public_key(&self) -> PublicKey {
        from_upstream(&self.cache.agg_pk_full())
    }

    /// The synthetic extended key of BIP 328
    pub fn xpub(&self, network: NetworkKind) -> Xpub {
        Xpub {
            network,
            depth: 0,
            parent_fingerprint: Fingerprint::default(),
            child_number: ChildNumber::Normal { index: 0 },
            public_key: self.public_key(),
            chain_code: ChainCode::from(CHAIN_CODE),
        }
    }

    /// Derives the key at an unhardened path and commits it to a script tree, or to having none
    pub fn spend_key<C: Verification>(
        &self,
        path: &[ChildNumber],
        merkle_root: Option<TapNodeHash>,
        secp: &Secp256k1<C>,
    ) -> anyhow::Result<SpendKey> {
        let mut cache = self.cache;
        let mut xpub = self.xpub(NetworkKind::Main);
        for child in path {
            let (tweak, _) = xpub.ckd_pub_tweak(*child)?;
            let tweaked = cache.pubkey_ec_tweak_add(&scalar(tweak.secret_bytes())?)?;
            xpub = xpub.ckd_pub(secp, *child)?;
            ensure!(
                from_upstream(&tweaked) == xpub.public_key,
                "The two derivations of the aggregate key differ"
            );
        }
        let internal_key = xpub.public_key.x_only_public_key().0;
        let tweak = TapTweakHash::from_key_and_tweak(internal_key, merkle_root).to_scalar();
        let output_key = cache.pubkey_xonly_tweak_add(&scalar(tweak.to_be_bytes())?)?;
        Ok(SpendKey {
            participants: self.participants.clone(),
            internal_key,
            merkle_root,
            output_key: from_upstream(&output_key),
            cache,
        })
    }
}

#[cfg(test)]
impl AggregateKey {
    /// The aggregate as the key of an output or a script by itself, which no wallet here uses
    pub(crate) fn untweaked(&self) -> SpendKey {
        SpendKey {
            participants: self.participants.clone(),
            internal_key: self.public_key().x_only_public_key().0,
            merkle_root: None,
            output_key: self.public_key(),
            cache: self.cache,
        }
    }
}

fn scalar(bytes: [u8; 32]) -> anyhow::Result<upstream::Scalar> {
    upstream::Scalar::from_be_bytes(bytes).context("The tweak is out of range")
}

/// The key of one address, with the tweaks needed to sign for it
#[derive(Clone, Debug)]
pub struct SpendKey {
    participants: Vec<PublicKey>,
    internal_key: XOnlyPublicKey,
    merkle_root: Option<TapNodeHash>,
    output_key: PublicKey,
    cache: musig::KeyAggCache,
}

impl SpendKey {
    pub fn participants(&self) -> &[PublicKey] {
        &self.participants
    }

    pub fn internal_key(&self) -> XOnlyPublicKey {
        self.internal_key
    }

    /// The script tree that the output commits to
    pub fn merkle_root(&self) -> Option<TapNodeHash> {
        self.merkle_root
    }

    /// The key in the output, with the parity that x-only keys lack
    pub fn output_key(&self) -> PublicKey {
        self.output_key
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        let key = self.output_key.x_only_public_key().0;
        ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(key))
    }

    /// Generates a nonce that can only sign `message` with this key and `signer`
    pub fn generate_nonce(
        &self,
        signer: &Keypair,
        message: [u8; 32],
    ) -> anyhow::Result<SecretNonce> {
        let public_key = signer.public_key();
        ensure!(
            self.participants.contains(&public_key),
            "The signer isn't a participant of the aggregate key"
        );
        // Two sources, so that a repeated state in one of them can't repeat a nonce. The one that can
        // fail comes first, so that nothing fails between making and using the session randomness
        let mut extra = Zeroizing::new([0; 32]);
        rand::rngs::OsRng
            .try_fill_bytes(extra.as_mut())
            .context("failure getting randomness from the operating system")?;
        let signer = Signer::new(signer);
        let session = musig::SessionSecretRand::from_rng(&mut rand::rng());
        let (nonce, public) = musig::new_nonce_pair(
            session,
            Some(&self.cache),
            Some(signer.0.secret_key()),
            signer.0.public_key(),
            Some(&message),
            Some(*extra),
        );
        let nonce = Zeroizing::new(nonce.dangerous_into_bytes());
        let mut secret = Box::new(Zeroizing::new([0; upstream::ffi::MUSIG_SECNONCE_SIZE]));
        secret.copy_from_slice(nonce.as_ref());
        Ok(SecretNonce {
            secret,
            public,
            signer: public_key,
            output_key: self.output_key,
            message,
        })
    }

    /// Starts signing `message`, which needs the public nonce of every participant
    pub fn session(
        &self,
        nonces: BTreeMap<PublicKey, PublicNonce>,
        message: [u8; 32],
    ) -> anyhow::Result<Session<'_>> {
        // BIP 327 allows repeated keys, but no wallet has them. The participants are sorted
        ensure!(
            self.participants.windows(2).all(|pair| pair[0] != pair[1]),
            "A participant of the aggregate key is repeated"
        );
        for participant in &self.participants {
            ensure!(
                nonces.contains_key(participant),
                "The public nonce of the participant {participant} is missing"
            );
        }
        ensure!(
            nonces.len() == self.participants.len(),
            "There is a public nonce of a key that isn't a participant"
        );
        let all: Vec<_> = self.participants.iter().map(|p| &nonces[p]).collect();
        let nonce = musig::AggregatedNonce::new(&all);
        Ok(Session {
            inner: musig::Session::new(&self.cache, nonce, &message),
            key: self,
            nonces,
            message,
        })
    }
}

/// A private key converted for the other library, erased when dropped
struct Signer(upstream::Keypair);

impl Signer {
    fn new(keypair: &Keypair) -> Self {
        let secret = Zeroizing::new(keypair.secret_bytes());
        Self(upstream::Keypair::from_secret_bytes(*secret).expect("the key is already valid"))
    }
}

impl Drop for Signer {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}

/// A secret nonce, which [`Session::sign`] consumes.
///
/// It has no `Clone`, `Debug` or serialization on purpose, and stays in a single
/// allocation that is erased when it's dropped, used or not.
pub struct SecretNonce {
    secret: Box<Zeroizing<[u8; upstream::ffi::MUSIG_SECNONCE_SIZE]>>,
    public: PublicNonce,
    signer: PublicKey,
    output_key: PublicKey,
    message: [u8; 32],
}

impl SecretNonce {
    pub fn public(&self) -> PublicNonce {
        self.public
    }

    pub fn signer(&self) -> PublicKey {
        self.signer
    }
}

/// The second round: a message and the nonces of all the participants
pub struct Session<'a> {
    inner: musig::Session,
    key: &'a SpendKey,
    nonces: BTreeMap<PublicKey, PublicNonce>,
    message: [u8; 32],
}

impl Session<'_> {
    /// Signs and verifies the signature. The nonce is gone afterwards, even on failure.
    pub fn sign(&self, nonce: SecretNonce, signer: &Keypair) -> anyhow::Result<PartialSignature> {
        ensure!(
            nonce.signer == signer.public_key()
                && nonce.output_key == self.key.output_key
                && nonce.message == self.message
                && self.nonces.get(&nonce.signer) == Some(&nonce.public),
            "The secret nonce was generated for something else"
        );
        let signature = self.inner.partial_sign(
            musig::SecretNonce::dangerous_from_bytes(**nonce.secret),
            &Signer::new(signer).0,
            &self.key.cache,
        );
        ensure!(
            self.verify(&nonce.signer, &signature),
            "The partial signature that was just made is invalid"
        );
        Ok(signature)
    }

    pub fn verify(&self, participant: &PublicKey, signature: &PartialSignature) -> bool {
        self.nonces.get(participant).is_some_and(|nonce| {
            self.inner
                .partial_verify(&self.key.cache, signature, nonce, to_upstream(participant))
        })
    }

    /// Combines the signatures of all the participants and verifies the result
    /// against the key in the output
    pub fn aggregate<C: Verification>(
        &self,
        signatures: &BTreeMap<PublicKey, PartialSignature>,
        secp: &Secp256k1<C>,
    ) -> anyhow::Result<schnorr::Signature> {
        let mut all = Vec::with_capacity(self.key.participants.len());
        for participant in &self.key.participants {
            match signatures.get(participant) {
                Some(signature) if self.verify(participant, signature) => all.push(signature),
                Some(_) => bail!("The partial signature of {participant} is invalid"),
                None => bail!("The partial signature of {participant} is missing"),
            }
        }
        let signature = self.inner.partial_sig_agg(&all).assume_valid();
        let signature = schnorr::Signature::from_slice(signature.as_ref())?;
        secp.verify_schnorr(
            &signature,
            &bitcoin::secp256k1::Message::from_digest(self.message),
            &self.key.output_key.x_only_public_key().0,
        )
        .context("The aggregated signature is invalid")?;
        Ok(signature)
    }
}

#[cfg(test)]
mod tests;
