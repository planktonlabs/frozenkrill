use std::io::{BufReader, BufWriter, Read, Write};

use anyhow::{Context, bail, ensure};
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::key::XOnlyPublicKey;
use itertools::Itertools;
use miniscript::{
    Descriptor, DescriptorPublicKey,
    descriptor::{DerivPaths, Wildcard},
};

use crate::{
    OptOrigin,
    output_descriptor::{MusigTr, OutputDescriptor, SortedTr},
};

use super::VarInt;

pub fn serialize_descriptor_pk(
    descriptor: &DescriptorPublicKey,
    w: &mut BufWriter<impl Write>,
) -> anyhow::Result<()> {
    match descriptor {
        DescriptorPublicKey::Single(miniscript::descriptor::SinglePub { origin, key }) => {
            // Single
            VarInt::ZERO.serialize(w)?;
            // Origin information (fingerprint and derivation path).
            serialize_opt_origin(origin, w)?;
            // The public key.
            match key {
                miniscript::descriptor::SinglePubKey::FullKey(k) => {
                    VarInt::ZERO.serialize(w)?;
                    // can be read with bitcoin::PublicKey::read_from()
                    k.write_into(w)?;
                }
                miniscript::descriptor::SinglePubKey::XOnly(k) => {
                    VarInt::ONE.serialize(w)?;
                    let vector: [u8; 32] = k.serialize();
                    super::serialize_byte_vector(&vector, w)?;
                }
            }
        }
        DescriptorPublicKey::XPub(miniscript::descriptor::DescriptorXKey::<
            bitcoin::bip32::Xpub,
        > {
            origin,
            xkey,
            derivation_path,
            wildcard,
        }) => {
            // XPub
            VarInt::ONE.serialize(w)?;
            // Origin information
            serialize_opt_origin(origin, w)?;
            // The extended key
            serialize_xpub(xkey, w)?;
            // The derivation path
            serialize_derivation_path(derivation_path, w)?;
            // Whether the descriptor is wildcard
            serialize_wildcard(wildcard, w)?;
        }
        DescriptorPublicKey::MultiXPub(miniscript::descriptor::DescriptorMultiXKey::<
            bitcoin::bip32::Xpub,
        > {
            origin,
            xkey,
            derivation_paths,
            wildcard,
        }) => {
            // MultiXPub
            VarInt(2).serialize(w)?;
            // Origin information
            serialize_opt_origin(origin, w)?;
            // The extended key
            serialize_xpub(xkey, w)?;
            // The derivation paths. Never empty.
            serialize_derivation_paths(derivation_paths, w)?;
            // Whether the descriptor is wildcard
            serialize_wildcard(wildcard, w)?;
        }
    };
    Ok(())
}

fn serialize_wildcard(
    wildcard: &miniscript::descriptor::Wildcard,
    w: &mut BufWriter<impl Write>,
) -> anyhow::Result<()> {
    match wildcard {
        Wildcard::None => VarInt::ZERO.serialize(w)?,
        Wildcard::Unhardened => VarInt::ONE.serialize(w)?,
        Wildcard::Hardened => VarInt(2).serialize(w)?,
    };
    Ok(())
}

pub fn deserialize_wildcard(r: &mut BufReader<impl Read>) -> anyhow::Result<Wildcard> {
    Ok(match VarInt::deserialize(r)? {
        VarInt::ZERO => Wildcard::None,
        VarInt::ONE => Wildcard::Unhardened,
        VarInt(2) => Wildcard::Hardened,
        other => bail!("Found unexpected varint: {other:?} while deserializing Wildcard"),
    })
}

fn serialize_xpub(xkey: &Xpub, w: &mut BufWriter<impl Write>) -> anyhow::Result<()> {
    let buffer: [u8; 78] = xkey.encode();
    w.write_all(&buffer)?;
    Ok(())
}

pub fn deserialize_xpub(r: &mut BufReader<impl Read>) -> anyhow::Result<Xpub> {
    let mut buffer = [0u8; 78];
    r.read_exact(&mut buffer)?;
    Ok(Xpub::decode(&buffer)?)
}

pub fn deserialize_descriptor_pk(
    r: &mut BufReader<impl Read>,
) -> anyhow::Result<DescriptorPublicKey> {
    match VarInt::deserialize(r)? {
        VarInt::ZERO => {
            let origin = deserialize_opt_origin(r)?;
            match VarInt::deserialize(r)? {
                VarInt::ZERO => {
                    let key = bitcoin::PublicKey::read_from(r)?;
                    let key = miniscript::descriptor::SinglePubKey::FullKey(key);
                    Ok(DescriptorPublicKey::Single(
                        miniscript::descriptor::SinglePub { origin, key },
                    ))
                }
                VarInt::ONE => {
                    let len = super::deserialize_length(r)?;
                    let mut key = [0; 32];
                    ensure!(len == key.len(), "Invalid x-only public key length: {len}");
                    r.read_exact(&mut key)?;
                    let key = XOnlyPublicKey::from_slice(&key)?;
                    let key = miniscript::descriptor::SinglePubKey::XOnly(key);
                    Ok(DescriptorPublicKey::Single(
                        miniscript::descriptor::SinglePub { origin, key },
                    ))
                }
                other => bail!(
                    "Found unexpected varint: {other:?} while deserializing Single DescriptorPublicKey"
                ),
            }
        }
        VarInt::ONE => {
            let origin = deserialize_opt_origin(r)?;
            let xkey = deserialize_xpub(r)?;
            let derivation_path = deserialize_derivation_path(r)?;
            let wildcard = deserialize_wildcard(r)?;
            Ok(DescriptorPublicKey::XPub(
                miniscript::descriptor::DescriptorXKey::<bitcoin::bip32::Xpub> {
                    origin,
                    xkey,
                    derivation_path,
                    wildcard,
                },
            ))
        }
        VarInt(2) => {
            let origin = deserialize_opt_origin(r)?;
            let xkey = deserialize_xpub(r)?;
            let derivation_paths = deserialize_derivation_paths(r)?;
            let wildcard = deserialize_wildcard(r)?;
            Ok(DescriptorPublicKey::MultiXPub(
                miniscript::descriptor::DescriptorMultiXKey::<bitcoin::bip32::Xpub> {
                    origin,
                    xkey,
                    derivation_paths,
                    wildcard,
                },
            ))
        }
        other => {
            bail!("Found unexpected varint: {other:?} while deserializing DescriptorPublicKey")
        }
    }
}

pub fn serialize_opt_origin(
    origin: &OptOrigin,
    w: &mut BufWriter<impl Write>,
) -> anyhow::Result<()> {
    match origin {
        None => {
            VarInt::ZERO.serialize(w)?;
        }
        Some((fingerprint, derivation_path)) => {
            VarInt::ONE.serialize(w)?;
            serialize_fingerprint(fingerprint, w)?;
            serialize_derivation_path(derivation_path, w)?;
        }
    };
    Ok(())
}

pub fn deserialize_opt_origin(r: &mut BufReader<impl Read>) -> anyhow::Result<OptOrigin> {
    match VarInt::deserialize(r)? {
        VarInt::ZERO => Ok(None),
        VarInt::ONE => {
            let fingerprint = deserialize_fingerprint(r)?;
            let derivation_path = deserialize_derivation_path(r)?;
            Ok(Some((fingerprint, derivation_path)))
        }
        other => bail!("Found unexpected varint: {other:?} while deserializing opt origin"),
    }
}

pub fn serialize_derivation_path(
    derivation_path: &DerivationPath,
    w: &mut BufWriter<impl Write>,
) -> anyhow::Result<()> {
    let children = derivation_path.to_u32_vec();
    // Sanity check if we can reverse this operation
    let c: Vec<ChildNumber> = children.iter().copied().map_into().collect_vec();
    let d = DerivationPath::from(c);
    ensure!(
        &d == derivation_path,
        "generated derivation path {d:?} is different from source {derivation_path:?}"
    );
    let varint_children = children.into_iter().map(VarInt::from).collect_vec();
    super::serialize_varint_vector(&varint_children, w)
}

pub fn deserialize_derivation_path(r: &mut BufReader<impl Read>) -> anyhow::Result<DerivationPath> {
    let children: Vec<VarInt> = super::deserialize_varint_vector(r)?;
    let children: Vec<u32> = children
        .into_iter()
        .map(|v| Ok(u32::try_from(v.0)?))
        .collect::<anyhow::Result<_>>()?;
    let children: Vec<ChildNumber> = children.into_iter().map_into().collect();
    Ok(children.into())
}

pub fn serialize_derivation_paths(
    derivation_paths: &DerivPaths,
    w: &mut BufWriter<impl Write>,
) -> anyhow::Result<()> {
    let derivation_paths = derivation_paths.paths();
    if derivation_paths.is_empty() {
        bail!("Tried to serialize empty derivation paths")
    }
    VarInt::try_from(derivation_paths.len())?.serialize(w)?;
    for p in derivation_paths {
        serialize_derivation_path(p, w)?;
    }
    Ok(())
}

pub fn deserialize_derivation_paths(r: &mut BufReader<impl Read>) -> anyhow::Result<DerivPaths> {
    let len = super::deserialize_length(r)?;
    let mut paths = Vec::new();
    for _ in 0..len {
        paths.push(deserialize_derivation_path(r)?);
    }
    DerivPaths::new(paths).context("expected non-empty list of derivation paths")
}

pub fn serialize_fingerprint(f: &Fingerprint, w: &mut BufWriter<impl Write>) -> anyhow::Result<()> {
    let f: &[u8; 4] = f.as_bytes();
    w.write_all(f)?;
    Ok(())
}

pub fn deserialize_fingerprint(r: &mut BufReader<impl Read>) -> anyhow::Result<Fingerprint> {
    let mut f = [0u8; 4];
    r.read_exact(&mut f)?;
    Ok(f.into())
}

pub fn serialize_descriptor_descriptor_pk(
    d: &OutputDescriptor,
    w: &mut BufWriter<impl Write>,
) -> anyhow::Result<()> {
    use miniscript::descriptor::{ShInner, WshInner};

    let d = match d {
        OutputDescriptor::Miniscript(d) => d,
        OutputDescriptor::SortedTr(d) => {
            let (internal_key, required, keys) = d.parts()?;
            VarInt(5).serialize(w)?;
            serialize_descriptor_pk(internal_key, w)?;
            return serialize_sorted_multi(required, keys, w);
        }
        OutputDescriptor::MusigTr(d) => {
            // The keys of a hybrid are stored once, although its script has them too
            let fallback = d.fallback_required();
            VarInt(if fallback.is_some() { 7 } else { 6 }).serialize(w)?;
            VarInt::from(d.branch()).serialize(w)?;
            return serialize_sorted_multi(fallback.unwrap_or(d.keys().len()), d.keys(), w);
        }
    };
    match d {
        Descriptor::Pkh(d) => {
            VarInt::ONE.serialize(w)?;
            serialize_descriptor_pk(d.as_inner(), w)
        }
        Descriptor::Wpkh(d) => {
            VarInt(2).serialize(w)?;
            serialize_descriptor_pk(d.as_inner(), w)
        }
        Descriptor::Sh(d) => match d.as_inner() {
            ShInner::Wpkh(d) => {
                VarInt(3).serialize(w)?;
                VarInt::ONE.serialize(w)?;
                serialize_descriptor_pk(d.as_inner(), w)
            }
            ShInner::SortedMulti(d) => {
                VarInt(3).serialize(w)?;
                VarInt(2).serialize(w)?;
                serialize_sorted_multi(d.k(), d.pks(), w)
            }
            _ => bail!("Unsupported Sh descriptor"),
        },
        Descriptor::Wsh(d) => match d.as_inner() {
            WshInner::SortedMulti(d) => {
                VarInt(4).serialize(w)?;
                VarInt::ZERO.serialize(w)?;
                serialize_sorted_multi(d.k(), d.pks(), w)
            }
            _ => bail!("Unsupported Wsh descriptor"),
        },
        _ => bail!("Unsupported descriptor type"),
    }
}

fn serialize_sorted_multi(
    required: usize,
    keys: &[DescriptorPublicKey],
    w: &mut BufWriter<impl Write>,
) -> anyhow::Result<()> {
    VarInt::try_from(required)?.serialize(w)?;
    VarInt::try_from(keys.len())?.serialize(w)?;
    for key in keys {
        serialize_descriptor_pk(key, w)?;
    }
    Ok(())
}

pub fn deserialize_descriptor_descriptor_pk(
    r: &mut BufReader<impl Read>,
) -> anyhow::Result<OutputDescriptor> {
    use miniscript::descriptor::{Pkh, Sh, Wpkh, Wsh};

    let descriptor = match VarInt::deserialize(r)? {
        VarInt::ONE => Descriptor::Pkh(Pkh::new(deserialize_descriptor_pk(r)?)?),
        VarInt(2) => Descriptor::Wpkh(Wpkh::new(deserialize_descriptor_pk(r)?)?),
        VarInt(3) => match VarInt::deserialize(r)? {
            VarInt::ONE => Descriptor::Sh(Sh::new_wpkh(deserialize_descriptor_pk(r)?)?),
            VarInt(2) => Descriptor::Sh(Sh::new_sortedmulti(deserialize_sorted_multi(r)?)?),
            kind => bail!("Unsupported Sh descriptor tag {kind:?}"),
        },
        VarInt(4) => {
            let kind = VarInt::deserialize(r)?;
            ensure!(
                kind == VarInt::ZERO,
                "Unsupported Wsh descriptor tag {kind:?}"
            );
            Descriptor::Wsh(Wsh::new_sortedmulti(deserialize_sorted_multi(r)?)?)
        }
        VarInt(5) => {
            let internal_key = deserialize_descriptor_pk(r)?;
            let keys: miniscript::Threshold<_, MAX_SORTED_MULTI_A_KEYS> =
                deserialize_sorted_multi(r)?;
            return SortedTr::new(internal_key, keys.k(), keys.into_data())
                .map(OutputDescriptor::SortedTr);
        }
        VarInt(tag @ (6 | 7)) => {
            let branch = VarInt::deserialize(r)?.0.try_into()?;
            let keys: miniscript::Threshold<_, MAX_SORTED_MULTI_A_KEYS> =
                deserialize_sorted_multi(r)?;
            // Each descriptor has a single encoding
            ensure!(
                (keys.k() < keys.n()) == (tag == 7),
                "A MuSig2 descriptor with the tag {tag} can't need {} of {} keys",
                keys.k(),
                keys.n()
            );
            let fallback = (tag == 7).then_some(keys.k());
            return MusigTr::new(keys.into_data(), branch, fallback).map(OutputDescriptor::MusigTr);
        }
        kind => bail!("Unsupported descriptor tag {kind:?}"),
    };
    Ok(descriptor.into())
}

/// The consensus limit on the keys of a `multi_a` script.
const MAX_SORTED_MULTI_A_KEYS: usize = 999;

fn deserialize_sorted_multi<const MAX: usize>(
    r: &mut BufReader<impl Read>,
) -> anyhow::Result<miniscript::Threshold<DescriptorPublicKey, MAX>> {
    let required = VarInt::deserialize(r)?.0.try_into()?;
    let len = super::deserialize_length(r)?;
    ensure!(
        MAX == 0 || len <= MAX,
        "Too many keys in sortedmulti: {len}"
    );
    let mut keys = Vec::new();
    for _ in 0..len {
        keys.push(deserialize_descriptor_pk(r)?);
    }
    Ok(miniscript::Threshold::new(required, keys)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random_generation_utils::*;
    use std::str::FromStr;

    #[test]
    fn test_serialization_deserialization() -> anyhow::Result<()> {
        use pretty_assertions::assert_eq;
        let mut rng = rand::rng();
        let secp = get_secp(&mut rng);
        for _ in 0..50 {
            let pk = random_descriptor_pk(&secp, &mut rng)?;
            let mut w = BufWriter::new(Vec::new());
            serialize_descriptor_pk(&pk, &mut w)?;
            let w = w.into_inner()?;
            assert_eq!(
                pk,
                deserialize_descriptor_pk(&mut BufReader::new(w.as_slice()))?
            );
        }
        Ok(())
    }

    fn xpub(seed: u8) -> String {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let key = bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Bitcoin, &[seed; 32]);
        Xpub::from_priv(&secp, &key.unwrap()).to_string()
    }

    #[test]
    fn full_descriptor_codec_keeps_supported_tags() -> anyhow::Result<()> {
        let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let other = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        for (text, tags) in [
            (format!("pkh({key})"), &[1][..]),
            (format!("wpkh({key})"), &[2][..]),
            (format!("sh(wpkh({key}))"), &[3, 1][..]),
            (format!("sh(sortedmulti(1,{key}))"), &[3, 2][..]),
            (format!("wsh(sortedmulti(1,{key}))"), &[4, 0][..]),
            (
                format!("tr({key},sortedmulti_a(2,{key},{other}))"),
                &[5][..],
            ),
            (
                format!("tr(musig({},{})/1/*)", xpub(0), xpub(1)),
                &[6, 1, 2, 2][..],
            ),
            (
                format!(
                    "tr(musig({0},{1})/1/*,sortedmulti_a(1,{0}/1/*,{1}/1/*))",
                    xpub(0),
                    xpub(1)
                ),
                &[7, 1, 1, 2][..],
            ),
        ] {
            let descriptor = OutputDescriptor::from_str(&text)?;
            let mut writer = BufWriter::new(Vec::new());
            serialize_descriptor_descriptor_pk(&descriptor, &mut writer)?;
            let bytes = writer.into_inner()?;
            assert!(bytes.starts_with(tags));
            assert_eq!(
                descriptor,
                deserialize_descriptor_descriptor_pk(&mut BufReader::new(&bytes[..]))?
            );
        }
        Ok(())
    }

    #[test]
    fn taproot_descriptor_codec_refuses_malformed_bytes() -> anyhow::Result<()> {
        let a = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let b = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        let encode = |text: &str| -> anyhow::Result<Vec<u8>> {
            let mut writer = BufWriter::new(Vec::new());
            let descriptor = OutputDescriptor::from_str(text)?;
            serialize_descriptor_descriptor_pk(&descriptor, &mut writer)?;
            Ok(writer.into_inner()?)
        };
        let decode =
            |bytes: &[u8]| deserialize_descriptor_descriptor_pk(&mut BufReader::new(bytes));
        let bytes = encode(&format!("tr({a},sortedmulti_a(1,{a},{b}))"))?;
        assert!(decode(&bytes).is_ok());
        for len in 0..bytes.len() {
            assert!(decode(&bytes[..len]).is_err(), "{len} bytes");
        }
        // The threshold and the number of keys follow the tag and the internal key
        let key_len = (bytes.len() - 3) / 3;
        let (required, count) = (1 + key_len, 2 + key_len);
        assert_eq!((bytes[required], bytes[count]), (1, 2));
        for (position, value) in [(required, 0), (required, 3), (count, 0), (count, 3)] {
            let mut bytes = bytes.clone();
            bytes[position] = value;
            assert!(decode(&bytes).is_err(), "{value} at {position}");
        }
        // The second key replaced by a copy of the first
        let mut repeated = bytes.clone();
        repeated.copy_within(count + 1..count + 1 + key_len, count + 1 + key_len);
        let error = decode(&repeated).expect_err("the same key twice");
        assert!(error.to_string().contains("repeated pubkeys"), "{error}");
        // tr(musig(a,b)/0/*): the tag, the branch, the threshold and the number of keys
        let (a_key, b_key) = (xpub(0), xpub(1));
        let bytes = encode(&format!("tr(musig({a_key},{b_key})/0/*)"))?;
        assert_eq!(bytes[..4], [6, 0, 2, 2]);
        // The same with ,sortedmulti_a(1,a/0/*,b/0/*) has the same keys, once
        let hybrid = encode(&format!(
            "tr(musig({a_key},{b_key})/0/*,sortedmulti_a(1,{a_key}/0/*,{b_key}/0/*))"
        ))?;
        assert_eq!(hybrid, [&[7, 0, 1, 2], &bytes[4..]].concat());
        for bytes in [bytes, hybrid] {
            assert!(decode(&bytes).is_ok());
            for len in 0..bytes.len() {
                assert!(decode(&bytes[..len]).is_err(), "{len} bytes");
            }
            // 254 introduces a number of 4 bytes, 2^31 in this case
            let hardened = [&[bytes[0], 254, 0, 0, 0, 0x80], &bytes[2..]].concat();
            let key = 4..4 + (bytes.len() - 4) / 2;
            let mut repeated = bytes.clone();
            repeated.copy_within(key.clone(), key.end);
            let with_header = |header: [u8; 4]| [&header, &bytes[4..]].concat();
            for bad in [
                hardened,
                repeated,
                with_header([6, 0, 1, 2]),
                with_header([6, 0, 0, 0]),
                with_header([7, 0, 0, 2]),
                with_header([7, 0, 2, 2]),
                with_header([7, 0, 3, 2]),
                with_header([7, 0, 1, 1]),
                with_header([7, 0, 0, 0]),
                with_header([8, 0, 1, 2]),
            ] {
                assert!(decode(&bad).is_err(), "{:?}", &bad[..6]);
            }
        }
        // The codec has no form for other scripts, so it must not write them
        for text in [
            format!("tr({a})"),
            format!("tr({a},multi_a(1,{a},{b}))"),
            format!("tr({a},{{sortedmulti_a(1,{a},{b}),pk({b})}})"),
        ] {
            assert!(encode(&text).is_err(), "{text}");
        }
        Ok(())
    }
}
