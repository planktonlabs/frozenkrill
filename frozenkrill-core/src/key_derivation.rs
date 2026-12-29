use std::{
    fmt::Display,
    fs::OpenOptions,
    io::{self, Read},
    path::PathBuf,
    str::FromStr,
};

use anyhow::{Context, bail};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use zeroize::Zeroizing;
type Secret<T> = SecretBox<T>;

use crate::wallet_description::{KEY_SIZE, SALT_SIZE};

pub struct Argon2DifficultyParams {
    pub ops_limit: u32,
    pub mem_limit_kbytes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyDerivationDifficulty {
    Easy,
    Normal,
    Hard,
    VeryHard,
}

pub const DEFAULT_DIFFICULTY_LEVEL: KeyDerivationDifficulty = KeyDerivationDifficulty::Normal;

pub const DIFFICULTY_LEVELS: [KeyDerivationDifficulty; 4] = [
    KeyDerivationDifficulty::Easy,
    KeyDerivationDifficulty::Normal,
    KeyDerivationDifficulty::Hard,
    KeyDerivationDifficulty::VeryHard,
];

impl FromStr for KeyDerivationDifficulty {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "easy" => Ok(Self::Easy),
            "normal" => Ok(Self::Normal),
            "hard" => Ok(Self::Hard),
            "veryhard" => Ok(Self::VeryHard),
            other => bail!(
                "Invalid difficulty: {other}, valid options are: easy, normal, hard, veryhard"
            ),
        }
    }
}

impl Display for KeyDerivationDifficulty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl KeyDerivationDifficulty {
    pub const fn as_str(&self) -> &str {
        match self {
            KeyDerivationDifficulty::Easy => "Easy",
            KeyDerivationDifficulty::Normal => "Normal",
            KeyDerivationDifficulty::Hard => "Hard",
            KeyDerivationDifficulty::VeryHard => "VeryHard",
        }
    }

    const fn argon2_difficulty_params(&self) -> Argon2DifficultyParams {
        match self {
            KeyDerivationDifficulty::Easy => Argon2DifficultyParams {
                ops_limit: 42,
                mem_limit_kbytes: 256 * 1024,
            },
            KeyDerivationDifficulty::Normal => Argon2DifficultyParams {
                ops_limit: 210,
                mem_limit_kbytes: 512 * 1024,
            },
            KeyDerivationDifficulty::Hard => Argon2DifficultyParams {
                ops_limit: 930,
                mem_limit_kbytes: 1024 * 1024,
            },
            KeyDerivationDifficulty::VeryHard => Argon2DifficultyParams {
                ops_limit: 5500,
                mem_limit_kbytes: 2 * 1024 * 1024,
            },
        }
    }

    /// How many derivations batch work runs at once. Each one holds its whole memory limit, so
    /// two derivations share up to 1 GiB. Very hard needs 2 GiB for one derivation.
    pub const fn max_parallel_derivations(&self) -> usize {
        if self.argon2_difficulty_params().mem_limit_kbytes <= 512 * 1024 {
            2
        } else {
            1
        }
    }

    pub const fn estimate_time(&self) -> &str {
        match self {
            KeyDerivationDifficulty::Easy => "min 2-4s",
            KeyDerivationDifficulty::Normal => "min 20-40s",
            KeyDerivationDifficulty::Hard => "min 3-6m",
            KeyDerivationDifficulty::VeryHard => "min 40-80m",
        }
    }
    pub const fn estimate_memory(&self) -> &str {
        match self {
            KeyDerivationDifficulty::Easy => "256MB of RAM",
            KeyDerivationDifficulty::Normal => "512MB of RAM",
            KeyDerivationDifficulty::Hard => "1GB of RAM",
            KeyDerivationDifficulty::VeryHard => "2GB of RAM",
        }
    }
}

const KEYFILES_CONTEXT: &str = "frozenkrill keyfiles derivation";

fn libsodium_argon2id_derive_key(
    password: &[u8],
    salt: &[u8; SALT_SIZE],
    ops_limit: usize,
    mem_limit_kbytes: usize,
    key: &mut [u8; KEY_SIZE],
) -> anyhow::Result<()> {
    let mem_limit_bytes = mem_limit_kbytes * 1024;
    alkali::hash::pbkdf::argon2id::derive_key(
        password,
        salt,
        ops_limit,
        mem_limit_bytes,
        &mut key[..],
    )?;
    Ok(())
}

fn _default_derive_key(
    password: &SecretString,
    keyfiles: &[PathBuf],
    salt: &[u8; SALT_SIZE],
    difficulty: &KeyDerivationDifficulty,
) -> anyhow::Result<SecretBox<[u8; KEY_SIZE]>> {
    // note that if keyfiles is empty the resulting password will be the original password
    let password = generate_password_with_keyfiles(password, salt, keyfiles)?;
    let argon2_difficulty_params = difficulty.argon2_difficulty_params();
    // Derived in place so no copy of the key is left behind
    let mut key = Secret::from(Box::new([0u8; KEY_SIZE]));
    libsodium_argon2id_derive_key(
        password.expose_secret(),
        salt,
        argon2_difficulty_params.ops_limit.try_into()?,
        argon2_difficulty_params.mem_limit_kbytes.try_into()?,
        key.expose_secret_mut(),
    )?;
    Ok(key)
}

#[must_use = "expensive to calculate"]
pub fn default_derive_key(
    password: &SecretString,
    keyfiles: &[PathBuf],
    salt: &[u8; SALT_SIZE],
    difficulty: &KeyDerivationDifficulty,
) -> anyhow::Result<SecretBox<[u8; KEY_SIZE]>> {
    _default_derive_key(password, keyfiles, salt, difficulty)
        .context("failure deriving key, check if you have enough memory, perhaps try with a easier difficulty param")
}

/// Size of the buffer keyfiles are read through, reused for all of them
const KEYFILE_BUFFER_SIZE: usize = 1024 * 1024;

fn copy_wide(
    mut reader: impl Read,
    hasher: &mut blake3::Hasher,
    buffer: &mut [u8],
) -> io::Result<()> {
    loop {
        match reader.read(buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                hasher.update_rayon(&buffer[..n]);
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn generate_password_with_keyfiles(
    password: &SecretString,
    salt: &[u8],
    keyfiles: &[PathBuf],
) -> anyhow::Result<SecretBox<Vec<u8>>> {
    if keyfiles.is_empty() {
        return Ok(Secret::from(Box::new(
            password.expose_secret().as_bytes().to_vec(),
        )));
    }
    let mut hashes = Vec::with_capacity(keyfiles.len());
    // Wiped on drop as it holds keyfile contents
    let mut buffer = Zeroizing::new(vec![0; KEYFILE_BUFFER_SIZE]);
    for keyfile in keyfiles {
        let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(KEYFILES_CONTEXT));
        let f = OpenOptions::new()
            .read(true)
            .open(keyfile)
            .with_context(|| format!("failure opening keyfile {}", keyfile.display()))?;
        copy_wide(f, &mut hasher, &mut buffer)
            .with_context(|| format!("failure reading keyfile {}", keyfile.display()))?;
        hasher.update(password.expose_secret().as_bytes());
        hasher.update(salt);
        hashes.push(Zeroizing::new(hasher.finalize()));
    }
    // Sorted by reference so the hashes aren't copied around
    let mut sorted: Vec<_> = hashes.iter().map(|h| h.as_bytes()).collect();
    sorted.sort();
    let password = password.expose_secret().as_bytes();
    // Everything fits, so the buffer never reallocates, which would leave an unwiped copy
    let mut concatenated = Secret::from(Box::new(Vec::with_capacity(
        sorted.len() * blake3::OUT_LEN + password.len(),
    )));
    for hash in sorted {
        concatenated.expose_secret_mut().extend_from_slice(hash);
    }
    concatenated.expose_secret_mut().extend_from_slice(password);
    Ok(concatenated)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    fn rust_argon2id_derive_key(
        password: &[u8],
        salt: &[u8; SALT_SIZE],
        ops_limit: u32,
        mem_limit_kbytes: u32,
    ) -> anyhow::Result<[u8; KEY_SIZE]> {
        let mut key = [0u8; KEY_SIZE];
        let params = argon2::Params::new(
            mem_limit_kbytes,
            ops_limit,
            argon2::Params::DEFAULT_P_COST,
            None,
        )
        .map_err(|e| anyhow::anyhow!("Error creating argon2 params: {e:?}"))?;
        let algorithm =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        algorithm
            .hash_password_into(password, salt, &mut key)
            .map_err(|e| anyhow::anyhow!("Error hashing password with argon2: {e:?}"))?;
        Ok(key)
    }

    fn rargon2_derive_key(
        password: &[u8],
        salt: &[u8; SALT_SIZE],
        ops_limit: u32,
        mem_limit_kbytes: u32,
    ) -> anyhow::Result<[u8; KEY_SIZE]> {
        let mut key = [0u8; KEY_SIZE];
        let config = rargon2::Config {
            mem_cost: mem_limit_kbytes,
            time_cost: ops_limit,
            variant: rargon2::Variant::Argon2id,
            ..Default::default()
        };
        let raw = rargon2::hash_raw(password, salt, &config)?;
        key.copy_from_slice(&raw);
        Ok(key)
    }

    use alkali::random;
    use rand_core::RngCore;

    use crate::{random_generation_utils::get_random_salt, utils::create_file};

    use super::*;

    #[test]
    fn test_key_derivation() -> anyhow::Result<()> {
        use pretty_assertions::assert_eq;
        let mut rng = rand::rng();
        let mut password = [1u8; 1024 * 1024];
        rng.fill_bytes(&mut password);
        let salt = get_random_salt(&mut rng)?;
        let difficulty = KeyDerivationDifficulty::Easy.argon2_difficulty_params();
        let ops_limit = difficulty.ops_limit;
        let mem_limit = difficulty.mem_limit_kbytes;

        let libsodium_time = Instant::now();
        let mut sodium_argon2_key = [0u8; KEY_SIZE];
        libsodium_argon2id_derive_key(
            &password,
            &salt,
            ops_limit.try_into()?,
            mem_limit.try_into()?,
            &mut sodium_argon2_key,
        )?;
        dbg!(libsodium_time.elapsed());
        let rust_argon2_time = Instant::now();
        let rust_argon2_key = rust_argon2id_derive_key(&password, &salt, ops_limit, mem_limit)?;
        dbg!(rust_argon2_time.elapsed());
        let rargon2_time = Instant::now();
        let rargon2_key = rargon2_derive_key(&password, &salt, ops_limit, mem_limit)?;
        dbg!(rargon2_time.elapsed());
        assert_eq!(sodium_argon2_key, rust_argon2_key);
        assert_eq!(rust_argon2_key, rargon2_key);

        Ok(())
    }

    #[test]
    fn generate_password_with_keyfiles_test() -> anyhow::Result<()> {
        // very simple test for quick regression discover. more tests are present as integration tests
        let tempdir = tempfile::tempdir()?;
        let password = "abc123";
        let keyfile = tempdir
            .path()
            .join(format!("whatever{i}", i = random::random_u32()?));
        create_file("somecontent".as_bytes(), keyfile.as_path())?;
        let salt = vec![123u8; 32];

        let secret = generate_password_with_keyfiles(
            &SecretString::new(password.into()),
            &salt,
            &[keyfile],
        )?;

        assert_eq!(
            hex::encode(secret.expose_secret().as_slice()),
            "a4cca66b4fa11239814965941b2d49f59543654cfd26ac547d8bf6de93d7546f616263313233"
        );

        Ok(())
    }

    #[test]
    fn generate_password_with_two_keyfiles_test() -> anyhow::Result<()> {
        // Pins hash sorting and chunked reads: the big keyfile spans several read buffers
        let tempdir = tempfile::tempdir()?;
        let big = tempdir.path().join("big");
        create_file(&vec![7u8; 3 * 1024 * 1024 + 1], &big)?;
        let small = tempdir.path().join("small");
        create_file(b"other", &small)?;
        let secret = generate_password_with_keyfiles(
            &SecretString::new("abc123".into()),
            &[123u8; 32],
            &[small, big],
        )?;
        assert_eq!(
            hex::encode(secret.expose_secret().as_slice()),
            "310ad698391e3e914fa6b4ebd49fc4b74f47eb6a7b4d27c1b648b0abe91bd74d3b52adbf9a8a7ec3d9216541d942eedbf5eef7b1e922077c33aaad0acd6ec6fc616263313233"
        );
        Ok(())
    }

    #[test]
    fn generate_password_with_empty_keyfiles_test() -> anyhow::Result<()> {
        // if not keyfiles given, this function just returns the password
        let password = "abc123";
        let salt = vec![123u8; 32];
        let secret =
            generate_password_with_keyfiles(&SecretString::new(password.into()), &salt, &[])?;
        assert_eq!(secret.expose_secret().as_slice(), password.as_bytes());
        Ok(())
    }
}
