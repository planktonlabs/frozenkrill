//! Output descriptors, including the Taproot multisig form that miniscript can't express.
use std::{collections::HashSet, fmt, str::FromStr};

use anyhow::{Context, bail, ensure};
use bitcoin::{
    Address, Network,
    key::XOnlyPublicKey,
    secp256k1::{All, Secp256k1, Verification},
};
use miniscript::{
    DefiniteDescriptorKey, Descriptor, DescriptorPublicKey, Miniscript, Terminal, Threshold,
    descriptor::{SinglePub, SinglePubKey, TapTree, Tr, checksum},
};

use crate::wallet_description::MultisigType;

/// The point `H` of BIP 341. Nobody knows its private key, so an output with it as the internal
/// key can only be spent by its scripts.
const NUMS_INTERNAL_KEY: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

fn nums_internal_key() -> anyhow::Result<DescriptorPublicKey> {
    Ok(DescriptorPublicKey::Single(SinglePub {
        origin: None,
        key: SinglePubKey::XOnly(XOnlyPublicKey::from_slice(&NUMS_INTERNAL_KEY)?),
    }))
}

/// A `tr()` descriptor whose leaves use `sortedmulti_a` (BIP 387), which miniscript lacks.
///
/// `multi_a` stands for `sortedmulti_a` in the inner descriptor. They differ in the text and in
/// the order of the derived keys, so the inner descriptor must never be shown or derived by
/// itself.
#[derive(Clone, PartialEq, Eq)]
pub struct SortedTr(Tr<DescriptorPublicKey>);

/// An output descriptor of a wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutputDescriptor {
    /// One that miniscript supports.
    Miniscript(Descriptor<DescriptorPublicKey>),
    /// `tr(K,...)` with `sortedmulti_a`.
    SortedTr(SortedTr),
}

const SORTED: &str = "sortedmulti_a(";
const UNSORTED: &str = "multi_a(";

impl SortedTr {
    pub(crate) fn new(
        internal_key: DescriptorPublicKey,
        required: usize,
        keys: Vec<DescriptorPublicKey>,
    ) -> anyhow::Result<Self> {
        let leaf = Miniscript::from_ast(Terminal::MultiA(Threshold::new(required, keys)?))?;
        // The parser does this too. It refuses repeated keys, among others
        leaf.sanity_check()?;
        Ok(Self(Tr::new(internal_key, Some(TapTree::leaf(leaf)))?))
    }

    /// The internal key, threshold and keys of `tr(K,sortedmulti_a(k,...))`. Refuses a descriptor
    /// without scripts, with several leaves or with any other script.
    pub(crate) fn parts(
        &self,
    ) -> anyhow::Result<(&DescriptorPublicKey, usize, &[DescriptorPublicKey])> {
        let mut leaves = self.0.leaves();
        let (Some(leaf), None) = (leaves.next(), leaves.next()) else {
            bail!("Expected a single script in the Taproot descriptor {self}");
        };
        let Terminal::MultiA(keys) = &leaf.miniscript().node else {
            bail!("Expected only sortedmulti_a in the Taproot descriptor {self}");
        };
        Ok((self.0.internal_key(), keys.k(), keys.data()))
    }

    /// Uses the given context for all the keys, instead of creating one for each.
    fn at_derivation_index_with_secp<C: Verification>(
        &self,
        index: u32,
        secp: &Secp256k1<C>,
    ) -> anyhow::Result<Tr<DefiniteDescriptorKey>> {
        let (internal_key, required, keys) = self.parts()?;
        let mut keys = keys
            .iter()
            .map(|key| {
                let key = key.clone().at_derivation_index(index)?;
                let (x_only, _) = key.derive_public_key(secp).inner.x_only_public_key();
                Ok((x_only.serialize(), key))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        // BIP 387 sorts the 32 bytes that go into the script, without the parity
        keys.sort_by_key(|(bytes, _)| *bytes);
        ensure!(
            keys.windows(2).all(|pair| pair[0].0 != pair[1].0),
            "The same public key appears twice in {self}"
        );
        let keys = keys.into_iter().map(|(_, key)| key).collect();
        let leaf = Miniscript::from_ast(Terminal::MultiA(Threshold::new(required, keys)?))?;
        let internal_key = internal_key.clone().at_derivation_index(index)?;
        Ok(Tr::new(internal_key, Some(TapTree::leaf(leaf)))?)
    }
}

impl fmt::Display for SortedTr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write;
        let text = format!("{:#}", self.0).replace(UNSORTED, SORTED);
        let mut f = checksum::Formatter::new(f);
        f.write_str(&text)?;
        f.write_checksum_if_not_alt()
    }
}

/// The descriptor's text, because the inner descriptor would show `multi_a`.
impl fmt::Debug for SortedTr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl OutputDescriptor {
    /// `tr(H,sortedmulti_a(k,...))`, which only the scripts can spend.
    pub(crate) fn taproot_multisig(
        required: usize,
        keys: Vec<DescriptorPublicKey>,
    ) -> anyhow::Result<Self> {
        SortedTr::new(nums_internal_key()?, required, keys).map(Self::SortedTr)
    }

    /// The keys of a Taproot multisig with this configuration. Refuses everything but
    /// `tr(H,sortedmulti_a(k,...))`: with another internal key its owner could spend alone, and
    /// another script would have other rules.
    pub(crate) fn taproot_multisig_keys(
        &self,
        configuration: &MultisigType,
    ) -> anyhow::Result<HashSet<DescriptorPublicKey>> {
        let Self::SortedTr(descriptor) = self else {
            bail!("Expected a Taproot descriptor tr(H,sortedmulti_a(...)), got {self}");
        };
        let (internal_key, k, keys) = descriptor.parts()?;
        ensure!(
            *internal_key == nums_internal_key()?,
            "The Taproot internal key {internal_key} isn't the unspendable key of BIP 341, so its owner could spend without the other signers"
        );
        let required = usize::try_from(configuration.required)?;
        ensure!(
            k == required,
            "expected required keys to be {required} but got {k}"
        );
        let total = usize::try_from(configuration.total)?;
        let distinct: HashSet<_> = keys.iter().cloned().collect();
        ensure!(
            keys.len() == total && distinct.len() == total,
            "expected {total} distinct keys but got {} ({} distinct)",
            keys.len(),
            distinct.len()
        );
        Ok(distinct)
    }

    /// The descriptor of one address, with sorted keys. It can fill in the fields of a PSBT.
    pub fn at_derivation_index(
        &self,
        index: u32,
    ) -> anyhow::Result<Descriptor<DefiniteDescriptorKey>> {
        match self {
            Self::Miniscript(descriptor) => Ok(descriptor.at_derivation_index(index)?),
            Self::SortedTr(descriptor) => descriptor
                .at_derivation_index_with_secp(index, &Secp256k1::verification_only())
                .map(Descriptor::Tr),
        }
    }

    pub fn derive_address(
        &self,
        index: u32,
        network: Network,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Address> {
        let descriptor = match self {
            Self::Miniscript(descriptor) => descriptor.at_derivation_index(index)?,
            Self::SortedTr(descriptor) => {
                Descriptor::Tr(descriptor.at_derivation_index_with_secp(index, secp)?)
            }
        };
        let descriptor = descriptor.derived_descriptor(secp);
        descriptor.sanity_check()?;
        Ok(descriptor.address(network)?)
    }
}

impl From<Descriptor<DescriptorPublicKey>> for OutputDescriptor {
    fn from(descriptor: Descriptor<DescriptorPublicKey>) -> Self {
        Self::Miniscript(descriptor)
    }
}

impl fmt::Display for OutputDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Miniscript(descriptor) => descriptor.fmt(f),
            Self::SortedTr(descriptor) => descriptor.fmt(f),
        }
    }
}

impl FromStr for OutputDescriptor {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if !s.contains(SORTED) {
            return Ok(Self::Miniscript(Descriptor::from_str(s)?));
        }
        // The checksum covers the text before the replacement
        let text = checksum::verify_checksum(s)?;
        ensure!(!text.contains('#'), "A descriptor has only one checksum");
        ensure!(
            !text.replace(SORTED, "").contains(UNSORTED),
            "A descriptor can't mix multi_a and sortedmulti_a"
        );
        match Descriptor::from_str(&text.replace(SORTED, UNSORTED))
            .context("invalid sortedmulti_a descriptor")?
        {
            Descriptor::Tr(descriptor) => Ok(Self::SortedTr(SortedTr(descriptor))),
            _ => bail!("sortedmulti_a is only valid inside tr()"),
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        hashes::{Hash, sha256},
        secp256k1::constants::{GENERATOR_X, GENERATOR_Y},
    };

    use super::*;

    const KEYS: [&str; 3] = [
        "[00000001/48'/0'/0'/3']xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
        "[00000002/48'/0'/0'/3']xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
        "[00000003/48'/0'/0'/3']xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13",
    ];

    fn keys(branch: u32) -> Vec<String> {
        KEYS.iter().map(|key| format!("{key}/{branch}/*")).collect()
    }

    fn h() -> String {
        nums_internal_key().unwrap().to_string()
    }

    #[test]
    fn nums_key_is_the_hash_of_the_generator() -> anyhow::Result<()> {
        // BIP 341: H = lift_x(SHA256(the uncompressed encoding of G))
        let g = [&[4][..], &GENERATOR_X, &GENERATOR_Y].concat();
        let hash = sha256::Hash::hash(&g).to_byte_array();
        assert_eq!(hash, NUMS_INTERNAL_KEY);
        assert_eq!(
            h(),
            "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
        );
        Ok(())
    }

    /// Checksums and addresses come from Bitcoin Core 32.1 (getdescriptorinfo, deriveaddresses).
    #[test]
    fn sortedmulti_a_matches_bitcoin_core() -> anyhow::Result<()> {
        let secp = Secp256k1::new();
        let vectors: [(u32, &str, [&str; 4]); 2] = [
            (
                0,
                "9wscsuzg",
                [
                    "bc1pvw34kmc35yh42yxeyew396m2vn3fh72ey3yrn95ftfdq8wshxmuqlsev6m",
                    "bc1przep5nnvm9rme37kjtkfh9qzagamlareaadhfwwr0nddn57lge9qjz8hen",
                    "bc1pmhqk0utlsspa54yxvljfkv8yp3dek52ah7qxs3thxdw0yhugmyzqjcq0nt",
                    "bc1pyd536570vme7nw95wg26ag0cfdxetp3lhfntapq95j6nyca0an2qsz79ln",
                ],
            ),
            (
                1,
                "qmmzw6jq",
                [
                    "bc1p65yu6d8xvj89ld6j7k3ztymm665tvdqy7uwu0j7h6lshjf0pspps0ufwpj",
                    "bc1pn9mlxq2vlqs90vgf40hvz6v98p5yuupr9fwqx3p5v4csmrpjnews9mq62n",
                    "bc1p5g42reahgf9fqtvgmza0as2pz7d2npr0lg0x20gm9u26s7k9u54q4v769f",
                    "bc1pd27r4q35652anncynwrq3kmf9sxvlhvq84vtk7d3jv2zah2k22sqxenlcl",
                ],
            ),
        ];
        for (branch, checksum, addresses) in vectors {
            let text = format!("tr({},sortedmulti_a(2,{}))", h(), keys(branch).join(","));
            let descriptor = OutputDescriptor::from_str(&text)?;
            let with_checksum = format!("{text}#{checksum}");
            assert_eq!(descriptor.to_string(), with_checksum);
            assert_eq!(OutputDescriptor::from_str(&with_checksum)?, descriptor);
            let parsed = keys(branch)
                .iter()
                .map(|key| Ok(DescriptorPublicKey::from_str(key)?))
                .collect::<anyhow::Result<_>>()?;
            assert_eq!(OutputDescriptor::taproot_multisig(2, parsed)?, descriptor);
            for (index, address) in (0..).zip(addresses) {
                let derived = descriptor.derive_address(index, Network::Bitcoin, &secp)?;
                assert_eq!(derived.to_string(), address);
            }
            // The checksum covers the real name of the script, not miniscript's
            let bad = format!(
                "{text}#{}",
                if branch == 0 { "qmmzw6jq" } else { "9wscsuzg" }
            );
            assert!(OutputDescriptor::from_str(&bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn only_nums_sortedmulti_a_is_a_taproot_multisig() -> anyhow::Result<()> {
        let [a, b, c]: [String; 3] = keys(0).try_into().unwrap();
        let h = h();
        let configuration = MultisigType::new(2, 3)?;
        let check = |text: &str| {
            let descriptor = OutputDescriptor::from_str(text)?;
            descriptor.taproot_multisig_keys(&configuration)
        };
        let good = format!("sortedmulti_a(2,{a},{b},{c})");
        assert_eq!(check(&format!("tr({h},{good})"))?.len(), 3);
        for (bad, says) in [
            (format!("tr({a},{good})"), "isn't the unspendable key"),
            (
                format!("tr([00000001/0]{h},{good})"),
                "isn't the unspendable key",
            ),
            (format!("tr({h},{{{good},pk({a})}})"), "single script"),
            (format!("tr({h},{{pk({a}),{good}}})"), "single script"),
            (
                format!("tr({h},multi_a(2,{a},{b},{c}))"),
                "Expected a Taproot",
            ),
            (
                format!("tr({h},and_v(v:pk({a}),sortedmulti_a(1,{b},{c})))"),
                "only sortedmulti_a",
            ),
            (format!("tr({h})"), "Expected a Taproot"),
            (
                format!("wsh(sortedmulti(2,{a},{b},{c}))"),
                "Expected a Taproot",
            ),
            (
                format!("tr({h},sortedmulti_a(1,{a},{b},{c}))"),
                "required keys to be 2",
            ),
            (
                format!("tr({h},sortedmulti_a(2,{a},{b}))"),
                "expected 3 distinct keys",
            ),
        ] {
            let error = format!("{:#}", check(&bad).expect_err(&bad));
            assert!(error.contains(says), "{bad}: {error}");
        }
        // Errors show the descriptor by its real name
        let descriptor = OutputDescriptor::from_str(&format!("tr({h},{good})"))?;
        let segwit = crate::wallet_description::ScriptType::SegwitNative;
        let error = crate::ms_ddpk_to_dpks(&descriptor, &configuration, &segwit).unwrap_err();
        for text in [error.to_string(), format!("{descriptor:?}")] {
            assert!(text.contains(&descriptor.to_string()), "{text}");
            assert!(!text.replace(SORTED, "").contains(UNSORTED), "{text}");
        }
        // The same key with both parities, which are the same 32 bytes
        let x = &GENERATOR_X
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let same = OutputDescriptor::from_str(&format!("tr({h},sortedmulti_a(1,02{x},03{x}))"))?;
        assert!(same.at_derivation_index(0).is_err());
        // Refused by the parser
        let with_checksum = |text: &str| -> anyhow::Result<String> {
            let mut engine = checksum::Engine::new();
            engine.input(text)?;
            Ok(format!("{text}#{}", engine.checksum()))
        };
        // The first checksum is right for the text that miniscript reads
        let twice = with_checksum(&format!("tr({h},multi_a(2,{a},{b},{c}))"))?;
        let twice = twice.replace(UNSORTED, SORTED);
        for bad in [
            with_checksum(&twice)?,
            format!("wsh({good})"),
            format!("tr({h},{{{good},multi_a(2,{a},{b})}})"),
            format!("tr({h},sortedmulti_a(4,{a},{b},{c}))"),
            format!("tr({h},sortedmulti_a(0,{a}))"),
        ] {
            let error = format!("{:#}", OutputDescriptor::from_str(&bad).expect_err(&bad));
            assert!(!error.replace(SORTED, "").contains(UNSORTED), "{error}");
        }
        Ok(())
    }
}
