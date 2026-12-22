use std::io::{BufReader, BufWriter, Read, Write};

use anyhow::{Context, bail, ensure};
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::key::XOnlyPublicKey;
use itertools::Itertools;
use miniscript::{
    Descriptor, DescriptorPublicKey,
    descriptor::{DerivPaths, Wildcard},
};

use crate::OptOrigin;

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
    d: &Descriptor<DescriptorPublicKey>,
    w: &mut BufWriter<impl Write>,
) -> anyhow::Result<()> {
    use miniscript::descriptor::{ShInner, WshInner};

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
) -> anyhow::Result<Descriptor<DescriptorPublicKey>> {
    use miniscript::descriptor::{Pkh, Sh, Wpkh, Wsh};

    match VarInt::deserialize(r)? {
        VarInt::ONE => Ok(Descriptor::Pkh(Pkh::new(deserialize_descriptor_pk(r)?)?)),
        VarInt(2) => Ok(Descriptor::Wpkh(Wpkh::new(deserialize_descriptor_pk(r)?)?)),
        VarInt(3) => match VarInt::deserialize(r)? {
            VarInt::ONE => Ok(Descriptor::Sh(Sh::new_wpkh(deserialize_descriptor_pk(r)?)?)),
            VarInt(2) => Ok(Descriptor::Sh(Sh::new_sortedmulti(
                deserialize_sorted_multi(r)?,
            )?)),
            kind => bail!("Unsupported Sh descriptor tag {kind:?}"),
        },
        VarInt(4) => {
            let kind = VarInt::deserialize(r)?;
            ensure!(
                kind == VarInt::ZERO,
                "Unsupported Wsh descriptor tag {kind:?}"
            );
            Ok(Descriptor::Wsh(Wsh::new_sortedmulti(
                deserialize_sorted_multi(r)?,
            )?))
        }
        kind => bail!("Unsupported descriptor tag {kind:?}"),
    }
}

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

    #[test]
    fn full_descriptor_codec_keeps_supported_tags() -> anyhow::Result<()> {
        let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        for (text, tags) in [
            (format!("pkh({key})"), &[1][..]),
            (format!("wpkh({key})"), &[2][..]),
            (format!("sh(wpkh({key}))"), &[3, 1][..]),
            (format!("sh(sortedmulti(1,{key}))"), &[3, 2][..]),
            (format!("wsh(sortedmulti(1,{key}))"), &[4, 0][..]),
        ] {
            let descriptor = Descriptor::from_str(&text)?;
            let mut writer = BufWriter::new(Vec::new());
            serialize_descriptor_descriptor_pk(&descriptor, &mut writer)?;
            let bytes = writer.into_inner()?;
            assert!(bytes.starts_with(tags));
            assert_eq!(
                descriptor,
                deserialize_descriptor_descriptor_pk(&mut BufReader::new(&bytes[..]))?
            );
        }
        assert!(deserialize_descriptor_descriptor_pk(&mut BufReader::new(&[5][..])).is_err());
        Ok(())
    }
}
