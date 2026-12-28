//! Output descriptors, including the Taproot multisig forms that miniscript can't express.
use std::{collections::HashSet, fmt, str::FromStr};

use anyhow::{Context, bail, ensure};
use bitcoin::{
    Address, Network, NetworkKind, ScriptBuf, TapNodeHash,
    bip32::ChildNumber,
    key::XOnlyPublicKey,
    secp256k1::{All, Secp256k1, Verification},
    taproot::LeafVersion,
};
use miniscript::{
    DefiniteDescriptorKey, Descriptor, DescriptorPublicKey, Miniscript, Terminal, Threshold,
    descriptor::{DescriptorXKey, SinglePub, SinglePubKey, TapTree, Tr, Wildcard, checksum},
};

use crate::{
    musig2::{AggregateKey, SpendKey},
    wallet_description::{MultisigType, ScriptType},
};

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
    /// `tr(musig(...)/branch/*)`, maybe with `sortedmulti_a`.
    MusigTr(MusigTr),
}

/// `tr(musig(K1,K2,...)/branch/*)` (BIP 390): all the keys sign together by the key path.
///
/// The keys are extended keys without a path of their own. They're aggregated first, and the
/// aggregate is what derives the addresses (BIP 328).
///
/// The hybrid `tr(musig(K1,K2,...)/branch/*,sortedmulti_a(k,K1/branch/*,K2/branch/*,...))` can also
/// be spent by its only script, with the signatures of `k` of the same keys, which are fewer than
/// all.
#[derive(Clone, PartialEq, Eq)]
pub struct MusigTr {
    keys: Vec<DescriptorPublicKey>,
    branch: u32,
    fallback_required: Option<usize>,
    aggregate: AggregateKey,
}

const SORTED: &str = "sortedmulti_a(";
const UNSORTED: &str = "multi_a(";
const MUSIG: &str = "musig(";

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
            bail!("Expected a single script in the Taproot descriptor");
        };
        let Terminal::MultiA(keys) = &leaf.miniscript().node else {
            bail!("Expected only sortedmulti_a in the Taproot descriptor");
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
            "The same public key appears twice in the Taproot descriptor"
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

impl MusigTr {
    /// `fallback_required` is how many of the keys can spend by the script, if there is one
    pub(crate) fn new(
        keys: Vec<DescriptorPublicKey>,
        branch: u32,
        fallback_required: Option<usize>,
    ) -> anyhow::Result<Self> {
        ChildNumber::from_normal_idx(branch)?;
        if let Some(required) = fallback_required {
            ensure!(
                (1..keys.len()).contains(&required),
                "The script of a MuSig2 descriptor must need fewer signatures than its {} keys, and at least one, not {required}",
                keys.len()
            );
        }
        let mut participants = Vec::with_capacity(keys.len());
        for key in &keys {
            match key {
                DescriptorPublicKey::XPub(key)
                    if key.derivation_path.is_empty() && key.wildcard == Wildcard::None =>
                {
                    participants.push(key.xkey.public_key);
                }
                _ => bail!("Expected only extended public keys without a path in musig()"),
            }
        }
        // Whoever has the private key of a point also has that of its negation
        let distinct: HashSet<_> = participants
            .iter()
            .map(|key| key.x_only_public_key().0)
            .collect();
        ensure!(
            distinct.len() == participants.len(),
            "The same public key appears twice in musig()"
        );
        let descriptor = Self {
            aggregate: AggregateKey::new(participants)?,
            keys,
            branch,
            fallback_required,
        };
        // Refuses a script above the limits
        descriptor.tree()?;
        Ok(descriptor)
    }

    /// Takes the keys as a wallet keeps them, each with the path of the branch
    fn from_branch_keys(
        keys: Vec<DescriptorPublicKey>,
        fallback_required: Option<usize>,
    ) -> anyhow::Result<Self> {
        let mut branches = HashSet::new();
        let mut accounts = Vec::with_capacity(keys.len());
        for key in keys {
            let account = match &key {
                DescriptorPublicKey::XPub(xpub) if xpub.wildcard == Wildcard::Unhardened => {
                    match xpub.derivation_path.as_ref() {
                        [ChildNumber::Normal { index }] => Some((*index, xpub.clone())),
                        _ => None,
                    }
                }
                _ => None,
            };
            let (branch, xpub) = account.with_context(|| {
                format!("Expected an extended key that ends with /0/* or /1/*, got {key}")
            })?;
            branches.insert(branch);
            accounts.push(DescriptorPublicKey::XPub(DescriptorXKey {
                derivation_path: Default::default(),
                wildcard: Wildcard::None,
                ..xpub
            }));
        }
        let branch = branches.iter().next().copied().unwrap_or_default();
        ensure!(
            branches.len() <= 1,
            "The keys of a MuSig2 descriptor must end with the same path"
        );
        Self::new(accounts, branch, fallback_required)
    }

    /// The opposite of `from_branch_keys`
    fn branch_keys(&self) -> HashSet<DescriptorPublicKey> {
        self.keys.iter().map(|key| self.on_branch(key)).collect()
    }

    fn on_branch(&self, key: &DescriptorPublicKey) -> DescriptorPublicKey {
        match key.clone() {
            DescriptorPublicKey::XPub(key) => DescriptorPublicKey::XPub(DescriptorXKey {
                derivation_path: vec![ChildNumber::Normal { index: self.branch }].into(),
                wildcard: Wildcard::Unhardened,
                ..key
            }),
            key => key,
        }
    }

    pub(crate) fn keys(&self) -> &[DescriptorPublicKey] {
        &self.keys
    }

    pub(crate) fn branch(&self) -> u32 {
        self.branch
    }

    pub(crate) fn fallback_required(&self) -> Option<usize> {
        self.fallback_required
    }

    pub(crate) fn aggregate(&self) -> &AggregateKey {
        &self.aggregate
    }

    /// The path below an account of the address at an index
    pub(crate) fn path(&self, index: u32) -> anyhow::Result<[ChildNumber; 2]> {
        Ok([
            ChildNumber::from_normal_idx(self.branch)?,
            ChildNumber::from_normal_idx(index)?,
        ])
    }

    /// The key that signs for the address at an index, and the script of a hybrid
    pub(crate) fn spend_key<C: Verification>(
        &self,
        index: u32,
        secp: &Secp256k1<C>,
    ) -> anyhow::Result<(SpendKey, Option<ScriptBuf>)> {
        let derived = self.tree()?.at_derivation_index_with_secp(index, secp)?;
        let Descriptor::Tr(derived) = derived.derived_descriptor(secp) else {
            bail!("Expected a Taproot descriptor, got {self}");
        };
        let script = derived.leaves().next().map(|leaf| leaf.compute_script());
        let merkle_root = script
            .as_ref()
            .map(|script| TapNodeHash::from_script(script, LeafVersion::TapScript));
        let key = self
            .aggregate
            .spend_key(&self.path(index)?, merkle_root, secp)?;
        Ok((key, script))
    }

    /// The same descriptor with the extended key of the aggregate in the place of `musig()`
    fn tree(&self) -> anyhow::Result<OutputDescriptor> {
        let aggregate = DescriptorPublicKey::XPub(DescriptorXKey {
            origin: None,
            xkey: self.aggregate.xpub(NetworkKind::Main),
            derivation_path: Default::default(),
            wildcard: Wildcard::None,
        });
        let internal_key = self.on_branch(&aggregate);
        match self.fallback_required {
            None => Ok(Descriptor::new_tr(internal_key, None)?.into()),
            Some(required) => {
                let keys = self.keys.iter().map(|key| self.on_branch(key)).collect();
                SortedTr::new(internal_key, required, keys).map(OutputDescriptor::SortedTr)
            }
        }
    }

    fn parse(text: &str) -> anyhow::Result<Self> {
        const FORM: &str = "Expected tr(musig(K1,K2,...)/0/*) or tr(musig(K1,K2,...)/0/*,sortedmulti_a(k,K1/0/*,K2/0/*,...)), or the same with /1/*";
        let (keys, rest) = text
            .strip_prefix("tr(musig(")
            .and_then(|rest| rest.split_once(')'))
            .context(FORM)?;
        let (branch, script) = rest
            .strip_prefix('/')
            .and_then(|rest| rest.split_once("/*"))
            .context(FORM)?;
        // Other ways to write a number would change the text, and so its checksum
        let number = |text: &str| {
            let number: u32 = text.parse().context(FORM)?;
            ensure!(number.to_string() == text, "{FORM}");
            Ok(number)
        };
        let branch = number(branch)?;
        let keys = keys
            .split(',')
            .map(|key| {
                DescriptorPublicKey::from_str(key)
                    .ok()
                    .context("invalid key in musig()")
            })
            .collect::<anyhow::Result<_>>()?;
        if script == ")" {
            return Self::new(keys, branch, None);
        }
        let (required, script_keys) = script
            .strip_prefix(',')
            .and_then(|script| script.strip_prefix(SORTED))
            .and_then(|script| script.strip_suffix("))"))
            .and_then(|script| script.split_once(','))
            .context(FORM)?;
        let descriptor = Self::new(keys, branch, Some(number(required)?.try_into()?))?;
        // Otherwise the script would let somebody else spend, or keep out one of the signers. The
        // order is the same too, because the text is written again from the keys in musig()
        let script_keys = script_keys
            .split(',')
            .map(|key| {
                DescriptorPublicKey::from_str(key)
                    .ok()
                    .context("invalid key in sortedmulti_a()")
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let expected = descriptor.keys.iter().map(|key| descriptor.on_branch(key));
        ensure!(
            script_keys.iter().cloned().eq(expected),
            "The keys in sortedmulti_a() aren't those in musig() in the same order, each followed by /{branch}/*"
        );
        Ok(descriptor)
    }
}

impl fmt::Display for MusigTr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write;
        let mut f = checksum::Formatter::new(f);
        f.write_str("tr(musig(")?;
        for (i, key) in self.keys.iter().enumerate() {
            write!(f, "{}{key}", if i == 0 { "" } else { "," })?;
        }
        write!(f, ")/{}/*", self.branch)?;
        if let Some(required) = self.fallback_required {
            write!(f, ",{SORTED}{required}")?;
            for key in &self.keys {
                write!(f, ",{}", self.on_branch(key))?;
            }
            f.write_str(")")?;
        }
        f.write_str(")")?;
        f.write_checksum_if_not_alt()
    }
}

impl fmt::Debug for MusigTr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// How many signatures the script of a MuSig2 multisig needs. It has none if all must sign.
fn musig2_fallback(configuration: &MultisigType) -> anyhow::Result<Option<usize>> {
    let required = configuration.required.try_into()?;
    Ok((configuration.required < configuration.total).then_some(required))
}

impl OutputDescriptor {
    /// `tr(musig(...)/branch/*)` from keys that end with `/branch/*`, with `sortedmulti_a` unless all
    /// of them are required
    pub(crate) fn musig2_multisig(
        configuration: &MultisigType,
        keys: Vec<DescriptorPublicKey>,
    ) -> anyhow::Result<Self> {
        let fallback_required = musig2_fallback(configuration)?;
        let descriptor = MusigTr::from_branch_keys(keys, fallback_required).map(Self::MusigTr)?;
        descriptor.musig2_multisig_keys(configuration)?;
        Ok(descriptor)
    }

    /// The keys of a MuSig2 multisig with this configuration, each with the path of the branch.
    pub(crate) fn musig2_multisig_keys(
        &self,
        configuration: &MultisigType,
    ) -> anyhow::Result<HashSet<DescriptorPublicKey>> {
        configuration.ensure_fits(ScriptType::TaprootMusig2)?;
        let Self::MusigTr(descriptor) = self else {
            bail!("Expected a MuSig2 descriptor tr(musig(...)/0/*)");
        };
        let total = usize::try_from(configuration.total)?;
        ensure!(
            descriptor.keys.len() == total,
            "expected {total} keys but got {}",
            descriptor.keys.len()
        );
        // Otherwise fewer or more signers could spend than the configuration says
        ensure!(
            descriptor.fallback_required == musig2_fallback(configuration)?,
            "A {configuration} MuSig2 multisig doesn't have the descriptor that was given"
        );
        Ok(descriptor.branch_keys())
    }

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
            bail!("Expected a Taproot descriptor tr(H,sortedmulti_a(...))");
        };
        let (internal_key, k, keys) = descriptor.parts()?;
        ensure!(
            *internal_key == nums_internal_key()?,
            "The Taproot internal key isn't the unspendable key of BIP 341, so its owner could spend without the other signers"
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

    /// The descriptor of one address, with sorted keys. It can fill in the fields of a PSBT, except
    /// those of the participants in a MuSig2 key, which it shows as a single key.
    pub fn at_derivation_index(
        &self,
        index: u32,
    ) -> anyhow::Result<Descriptor<DefiniteDescriptorKey>> {
        self.at_derivation_index_with_secp(index, &Secp256k1::verification_only())
    }

    /// Uses the given context for all the keys, instead of creating one.
    fn at_derivation_index_with_secp<C: Verification>(
        &self,
        index: u32,
        secp: &Secp256k1<C>,
    ) -> anyhow::Result<Descriptor<DefiniteDescriptorKey>> {
        match self {
            Self::Miniscript(descriptor) => Ok(descriptor.at_derivation_index(index)?),
            Self::SortedTr(descriptor) => descriptor
                .at_derivation_index_with_secp(index, secp)
                .map(Descriptor::Tr),
            Self::MusigTr(descriptor) => descriptor
                .tree()?
                .at_derivation_index_with_secp(index, secp),
        }
    }

    pub fn derive_address(
        &self,
        index: u32,
        network: Network,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Address> {
        let descriptor = self.at_derivation_index_with_secp(index, secp)?;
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
            Self::MusigTr(descriptor) => descriptor.fmt(f),
        }
    }
}

impl FromStr for OutputDescriptor {
    type Err = anyhow::Error;

    /// The errors never quote the text, as those of miniscript do. It can be from a file that was
    /// picked by mistake.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const CHECKSUM: &str = "invalid checksum of the descriptor";
        if s.contains(MUSIG) {
            let text = checksum::verify_checksum(s).ok().context(CHECKSUM)?;
            return MusigTr::parse(text)
                .context("invalid or unsupported MuSig2 descriptor")
                .map(Self::MusigTr);
        }
        if !s.contains(SORTED) {
            let descriptor = Descriptor::from_str(s).ok();
            let descriptor = descriptor.context("invalid descriptor, or its checksum is wrong")?;
            return Ok(Self::Miniscript(descriptor));
        }
        // The checksum covers the text before the replacement
        let text = checksum::verify_checksum(s).ok().context(CHECKSUM)?;
        ensure!(!text.contains('#'), "A descriptor has only one checksum");
        ensure!(
            !text.replace(SORTED, "").contains(UNSORTED),
            "A descriptor can't mix multi_a and sortedmulti_a"
        );
        match Descriptor::from_str(&text.replace(SORTED, UNSORTED))
            .ok()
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
        // It's shown by its real name
        let descriptor = OutputDescriptor::from_str(&format!("tr({h},{good})"))?;
        let text = format!("{descriptor:?}");
        assert!(text.contains(&descriptor.to_string()), "{text}");
        assert!(!text.replace(SORTED, "").contains(UNSORTED), "{text}");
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

    fn hybrid(keys: &[&str], required: u32, branch: u32) -> String {
        let script_keys: Vec<_> = keys.iter().map(|k| format!("{k}/{branch}/*")).collect();
        let (keys, script_keys) = (keys.join(","), script_keys.join(","));
        format!("tr(musig({keys})/{branch}/*,sortedmulti_a({required},{script_keys}))")
    }

    /// Checksums and addresses at 0, 1 and 130 come from Bitcoin Core 32.1.
    #[test]
    fn musig_matches_bitcoin_core() -> anyhow::Result<()> {
        let secp = Secp256k1::new();
        for (total, required, branch, checksum, addresses) in [
            (
                2,
                None,
                0,
                "jsgc30p8",
                [
                    "bc1prqvnlpdvmd3exty8lahl3y0x960tedtseurfr77k6rewchq2sa6qhpjrjs",
                    "bc1p9qp2arv2lj0pg277nwy6selygs6xxe7rs4mlfcjknak2mn8yye4qtpkcke",
                    "bc1pj0p78rxg709qa5qqa88met6u757pzngyxc8ll7jzuq7unfj6umcqc0fuq9",
                ],
            ),
            (
                2,
                None,
                1,
                "rydev63l",
                [
                    "bc1pxnfmtr4slztydqjyuysreqcvam58dd49j9uxwdc79hamk63c9lfszcfnp6",
                    "bc1pc6cpdz67h3rzrxaafkpym43fyak4xdw2c59hqffhqk7kputkvd3qc3x99t",
                    "bc1pvgfmxnudrvq02nc7vcf3llw6ykzswe6lqv53dx92mwg6he6ul94sqfcx64",
                ],
            ),
            (
                3,
                None,
                0,
                "mvdg89yu",
                [
                    "bc1pkku8yglaueh633ncnu063qvlgavjjyxvaquxqmz6gwx75ydv08mqmygrgl",
                    "bc1ppf6w04qh7y2cp9xdtxveck5zxyjer5r7t5att72hqk3cdr4jcenqhd5yd4",
                    "bc1pgydaxtc93z3rpz3nuy2rtw7g077jf6yheac7r2yqjv8nxckfxg0q4uhkf7",
                ],
            ),
            (
                3,
                None,
                1,
                "2cgf6s5y",
                [
                    "bc1pakt3w3f4zh5jzyxpu5sqmzmxys8lm0n6zafcpcs88ur5xngv3nys0f8sy4",
                    "bc1pu8d0a6l7hasq6esf65qj2m0apfp88nx0xevhcdk7n2t2cklxvzqq92rncr",
                    "bc1p49ywv6nyd50x2wjatc4x8xtlufwrs5qwrdc53pgt5lhuhccwnkvqkxkgm8",
                ],
            ),
            (
                2,
                Some(1),
                0,
                "66ppw3fq",
                [
                    "bc1ps553nvvh3xhkejd8gqd568a472xzqgqjjgxjjzg7f7mflm87mwssxyc7dh",
                    "bc1p76fmhna8zhhttqkx4hxvsd3wtj8ecaejfa734r7fvy4r90gtwh6sugn95w",
                    "bc1prdy2uwqpzxq7r0v675v6ucadz4xr0qr4nfc5t86eyr2s2kkau4lsp0fw94",
                ],
            ),
            (
                2,
                Some(1),
                1,
                "yvkygn9n",
                [
                    "bc1pkfzkn6qduenptkq47sfrrmw3gu5wm9vzyqkjeug39snpkhfeu2wsmtal0e",
                    "bc1ptjrkau3apuf6x9agtya04mfaw48l2xt9zjf94tr2vsng2g8g3w8q95jw3q",
                    "bc1pcw6xvtlwx6y6glnzhmc5tjxcw8j059fkyz7ktes2w4ngylrhd9sqs6fjwa",
                ],
            ),
            (
                3,
                Some(2),
                0,
                "8sa7wnts",
                [
                    "bc1pge2h8tusqs3gqkxqgh5kzzyknq68annw0y5q7yelmv9ehmt0q25qhu9rl7",
                    "bc1pahy7002csj7xe5vtsyqu2xly2d64u7nlgepqp5pplujqwwxqzm7qfywyfg",
                    "bc1pyrnkp6ut8wv79ry7t2l05r4lzxuks95jd98cjt3mcv36n76htaas7z5zum",
                ],
            ),
            (
                3,
                Some(2),
                1,
                "f4pytzwv",
                [
                    "bc1p57ttjwux3xjhsnlw0m52jct0j66jp8ex3jx0dx5hx6kschqrnjaslcsz32",
                    "bc1pvl7fadrkhapm2uhjlhjaxrng7sln2km30s4u89khn98jajfmagmqkssy58",
                    "bc1pjur7umqpl0ke5gn2hvp9wzgfup4q8l9qj97sznrk9f4jttf8gsls2dqgmk",
                ],
            ),
        ] {
            let text = |keys: &[&str]| match required {
                None => format!("tr(musig({})/{branch}/*)", keys.join(",")),
                Some(k) => hybrid(keys, k, branch),
            };
            let mut keys = KEYS[..total].to_vec();
            let with_checksum = format!("{}#{checksum}", text(&keys));
            let descriptor = OutputDescriptor::from_str(&with_checksum)?;
            assert_eq!(descriptor.to_string(), with_checksum);
            assert_eq!(OutputDescriptor::from_str(&text(&keys))?, descriptor);
            let bad = with_checksum.replace(checksum, "jsgc30p9");
            assert!(OutputDescriptor::from_str(&bad).is_err());
            // The order of the keys changes the text, but not the addresses (BIP 390)
            keys.reverse();
            let reversed = OutputDescriptor::from_str(&text(&keys))?;
            assert_ne!(reversed, descriptor);
            for (index, address) in [0, 1, 130].into_iter().zip(addresses) {
                for descriptor in [&descriptor, &reversed] {
                    let derived = descriptor.derive_address(index, Network::Bitcoin, &secp)?;
                    assert_eq!(derived.to_string(), address);
                }
                // The key that signs is derived in another way
                let OutputDescriptor::MusigTr(musig) = &descriptor else {
                    panic!("{descriptor}");
                };
                let (key, script) = musig.spend_key(index, &secp)?;
                assert_eq!(script.is_some(), required.is_some());
                let address = Address::from_str(address)?.assume_checked();
                assert_eq!(key.script_pubkey(), address.script_pubkey());
            }
        }
        Ok(())
    }

    const BIP390_A: &str = "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL";
    const BIP390_B: &str = "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y";
    const BIP390_RAW: &str = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66";

    /// The scripts of BIP 390. Its descriptors have forms that no wallet here uses, so the scripts
    /// are built from the aggregate keys that they contain.
    #[test]
    fn bip390_scripts() -> anyhow::Result<()> {
        use bitcoin::{ScriptBuf, TapNodeHash, script, secp256k1::PublicKey};
        let secp = Secp256k1::new();
        let raw: Vec<_> = BIP390_RAW
            .split(',')
            .map(|key| PublicKey::from_str(key).unwrap())
            .collect();
        let key = |participants: &[PublicKey], path: &[u32]| {
            let path: Vec<_> = path.iter().map(|i| ChildNumber::from(*i)).collect();
            let key = AggregateKey::new(participants.to_vec()).unwrap();
            key.spend_key(&path, None, &secp).unwrap()
        };
        let rawtr = |key: XOnlyPublicKey| format!("5120{key}");
        let tr = |internal: XOnlyPublicKey, leaf: XOnlyPublicKey| {
            let script = script::Builder::new()
                .push_x_only_key(&leaf)
                .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
                .into_script();
            let leaf = TapNodeHash::from_script(&script, bitcoin::taproot::LeafVersion::TapScript);
            ScriptBuf::new_p2tr(&secp, internal, Some(leaf)).to_hex_string()
        };
        // rawtr(musig(raw)), which has the first key as a private key, and tr(musig(raw))
        assert_eq!(
            rawtr(key(&raw, &[]).internal_key()),
            "5120789d937bade6673538f3e28d8368dda4d0512f94da44cf477a505716d26a1575"
        );
        assert_eq!(
            key(&raw, &[]).script_pubkey().to_hex_string(),
            "512079e6c3e628c9bfbce91de6b7fb28e2aec7713d377cf260ab599dcbc40e542312"
        );
        // rawtr(musig(A,B)/0/*), tr(musig(A,B)/0/*,pk(raw)) and tr(raw,pk(musig(A,B)/0/*))
        let [a, b] = [BIP390_A, BIP390_B].map(|key| bitcoin::bip32::Xpub::from_str(key).unwrap());
        let single = raw[0].x_only_public_key().0;
        for (index, scripts) in (0..).zip([
            [
                "51209508c08832f3bb9d5e8baf8cb5cfa3669902e2f2da19acea63ff47b93faa9bfc",
                "51201d377b637b5c73f670f5c8a96a2c0bb0d1a682a1fca6aba91fe673501a189782",
                "512068983d461174afc90c26f3b2821d8a9ced9534586a756763b68371a404635cc8",
            ],
            [
                "51205ca1102663025a83dd9b5dbc214762c5a6309af00d48167d2d6483808525a298",
                "51208950c83b117a6c208d5205ffefcf75b187b32512eb7f0d8577db8d9102833036",
                "5120368e2d864115181bdc8bb5dc8684be8d0760d5c33315570d71a21afce4afd43e",
            ],
            [
                "51207dbed1b89c338df6a1ae137f133a19cae6e03d481196ee6f1a5c7d1aeb56b166",
                "5120a49a477c61df73691b77fcd563a80a15ea67bb9c75470310ce5c0f25918db60d",
                "512097a1e6270b33ad85744677418bae5f59ea9136027223bc6e282c47c167b471d5",
            ],
        ]) {
            let key = key(&[a.public_key, b.public_key], &[0, index]).internal_key();
            assert_eq!([rawtr(key), tr(key, single), tr(single, key)], scripts);
        }
        // tr(musig(A/1,A/1)/2)
        let child = a.derive_pub(&secp, &[ChildNumber::from(1)])?.public_key;
        assert_eq!(
            key(&[child, child], &[2]).script_pubkey().to_hex_string(),
            "5120a17ceacd6422bd5ffd9f165807b254b7d68ad39f179cc4f11545a6835227e97c"
        );
        Ok(())
    }

    #[test]
    fn other_musig_descriptors_are_refused() -> anyhow::Result<()> {
        let (a, b) = (BIP390_A, BIP390_B);
        let good = format!("tr(musig({a},{b})/0/*)");
        let good = OutputDescriptor::from_str(&good)?.to_string();
        let mut engine = checksum::Engine::new();
        engine.input(&good)?;
        let raw = BIP390_RAW;
        let mut negated = bitcoin::bip32::Xpub::from_str(a)?;
        negated.public_key = negated.public_key.negate(&Secp256k1::new());
        for bad in [
            // The checksum of the text with its checksum
            format!("{good}#{}", engine.checksum()),
            // Invalid in BIP 390
            format!("pk(musig({raw}))"),
            format!("pkh(musig({raw}))"),
            format!("wpkh(musig({raw}))"),
            format!("combo(musig({raw}))"),
            format!("sh(wpkh(musig({raw})))"),
            format!("sh(wsh(pk(musig({raw}))))"),
            format!("wsh(musig({raw}))"),
            format!("sh(musig({raw}))"),
            format!("tr(musig({raw})/0/0)"),
            format!("tr(musig({a}/*,{b})/0/*)"),
            format!("tr(musig({a}/<0;1>,{b})/<2;3>)"),
            format!("tr(musig({a},{b})/0h/*)"),
            format!("tr(musig({a},{b})/0'/*)"),
            format!("tr(musig({a},{b})/0/*h)"),
            format!("tr(musig({a}/*,{b}/*)/1/2)"),
            // Valid there, but not the descriptor of a wallet
            format!("rawtr(musig({a},{b})/0/*)"),
            format!("tr(musig({raw}))"),
            format!("tr(musig({raw})/0/*)"),
            format!("tr(musig({a},{b})/0/*,pk({b}))"),
            format!("tr({b},pk(musig({a},{b})/0/*))"),
            format!("tr(musig({a}/1,{a}/1)/2)"),
            format!("tr(musig({a}/0/*,{b}/0/*))"),
            format!("tr(musig({a},{b})/<0;1>/*)"),
            format!("tr(musig({a},{b})/*)"),
            format!("tr(musig({a},{b})/0/1/*)"),
            // Malformed or ambiguous
            format!("tr(musig({a},{a})/0/*)"),
            format!("tr(musig({a},[00000001/0]{a})/0/*)"),
            format!("tr(musig({a},{negated})/0/*)"),
            format!("tr(musig(musig({a},{b}),{b})/0/*)"),
            format!("tr(musig({a},{b})/00/*)"),
            format!("tr(musig({a},{b})/+0/*)"),
            format!("tr(musig({a},{b})/2147483648/*)"),
            format!("tr(musig({a},{b},)/0/*)"),
            "tr(musig()/0/*)".to_string(),
            format!("tr(musig({a},{b})/0/*"),
            format!("tr(musig({a},{b})/0/*))"),
        ] {
            assert!(OutputDescriptor::from_str(&bad).is_err(), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn other_hybrid_descriptors_are_refused() -> anyhow::Result<()> {
        let (a, b, c) = (BIP390_A, BIP390_B, KEYS[0]);
        let (sa, sb, sc) = (format!("{a}/0/*"), format!("{b}/0/*"), format!("{c}/0/*"));
        let good = hybrid(&[a, b, c], 2, 0);
        let good = OutputDescriptor::from_str(&good)?.to_string();
        let mut engine = checksum::Engine::new();
        engine.input(&good)?;
        let twice = format!("{good}#{}", engine.checksum());
        assert!(OutputDescriptor::from_str(&twice).is_err());
        let origin = "[00000001/48'/0'/0'/3']";
        let (bare, other_origin) = (sc.replace(origin, ""), sc.replace("[00000001", "[00000009"));
        let mut negated = bitcoin::bip32::Xpub::from_str(a)?;
        negated.public_key = negated.public_key.negate(&Secp256k1::new());
        let raw = BIP390_RAW.split(',').next().unwrap();
        let musig = format!("musig({a},{b},{c})");
        for script in [
            // Another number of signatures. That of all the keys is what musig() already needs
            format!("sortedmulti_a(0,{sa},{sb},{sc})"),
            format!("sortedmulti_a(3,{sa},{sb},{sc})"),
            format!("sortedmulti_a(4,{sa},{sb},{sc})"),
            format!("sortedmulti_a(02,{sa},{sb},{sc})"),
            format!("sortedmulti_a(+2,{sa},{sb},{sc})"),
            format!("sortedmulti_a(,{sa},{sb},{sc})"),
            // Other keys than those of musig()
            format!("sortedmulti_a(2,{sa},{sb})"),
            format!("sortedmulti_a(2,{sa},{sb},{sc},{sc})"),
            format!("sortedmulti_a(2,{sa},{sb},{sb})"),
            format!("sortedmulti_a(2,{sa},{sc},{sb})"),
            format!("sortedmulti_a(2,{sa},{sb},{}/0/*)", KEYS[1]),
            format!("sortedmulti_a(2,{sa},{sb},{bare})"),
            format!("sortedmulti_a(2,{sa},{sb},{other_origin})"),
            format!("sortedmulti_a(2,{negated}/0/*,{sb},{sc})"),
            format!("sortedmulti_a(2,{raw},{sb},{sc})"),
            format!("sortedmulti_a(2,{musig}/0/*,{sb},{sc})"),
            // Other paths
            format!("sortedmulti_a(2,{a}/1/*,{b}/1/*,{c}/1/*)"),
            format!("sortedmulti_a(2,{sa},{sb},{c}/1/*)"),
            format!("sortedmulti_a(2,{a},{b},{c})"),
            format!("sortedmulti_a(2,{a}/*,{b}/*,{c}/*)"),
            format!("sortedmulti_a(2,{sa}h,{sb}h,{sc}h)"),
            format!("sortedmulti_a(2,{a}/0h/*,{b}/0h/*,{c}/0h/*)"),
            format!("sortedmulti_a(2,{a}/<0;1>/*,{b}/<0;1>/*,{c}/<0;1>/*)"),
            // Other scripts
            format!("multi_a(2,{sa},{sb},{sc})"),
            format!("sortedmulti(2,{sa},{sb},{sc})"),
            format!("pk({sa})"),
            format!("{{sortedmulti_a(2,{sa},{sb},{sc}),pk({sa})}}"),
            format!("{{pk({sa}),sortedmulti_a(2,{sa},{sb},{sc})}}"),
            format!("sortedmulti_a(2,{sa},{sb},{sc}),pk({sa})"),
            format!("and_v(v:pk({sa}),sortedmulti_a(2,{sa},{sb},{sc}))"),
            format!("sortedmulti_a(2,{sa},{sb},{sc}))"),
            format!("sortedmulti_a(2,{sa},{sb},{sc}"),
            String::new(),
        ] {
            let bad = format!("tr({musig}/0/*,{script})");
            assert!(OutputDescriptor::from_str(&bad).is_err(), "{bad}");
        }
        // The same wallet opens only with the number of signatures of its script
        let keys = |text: &str, required, total| {
            let configuration = MultisigType::new(required, total)?;
            OutputDescriptor::from_str(text)?.musig2_multisig_keys(&configuration)
        };
        let pure = format!("tr({musig}/0/*)");
        assert_eq!(keys(&good, 2, 3)?.len(), 3);
        assert_eq!(keys(&pure, 3, 3)?.len(), 3);
        for (text, required) in [(&good, 1), (&good, 3), (&pure, 1), (&pure, 2)] {
            let error = keys(text, required, 3).unwrap_err().to_string();
            assert!(error.contains("doesn't have the descriptor"), "{error}");
        }
        Ok(())
    }
}
