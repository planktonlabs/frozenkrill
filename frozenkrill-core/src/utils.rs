use std::{
    fs::{File, OpenOptions},
    io::{BufReader, Read, Write},
    path::Path,
};

use anyhow::{self, Context};
use serde::de::DeserializeOwned;
use serde_json::error::Category;

/// Creates a file and only returns once it's on the disk, name included.
pub fn create_file<'a>(data: &[u8], output_file_path: &'a Path) -> anyhow::Result<&'a Path> {
    create(data, output_file_path, OpenOptions::new())
}

/// Like [`create_file`], but on Unix only the owner can read it. Not for files that are meant for
/// another user, like a signed PSBT.
pub fn create_private_file<'a>(
    data: &[u8],
    output_file_path: &'a Path,
) -> anyhow::Result<&'a Path> {
    #[allow(unused_mut)]
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    create(data, output_file_path, options)
}

fn create<'a>(
    data: &[u8],
    output_file_path: &'a Path,
    mut options: OpenOptions,
) -> anyhow::Result<&'a Path> {
    let mut f = options
        .write(true)
        .create_new(true)
        .open(output_file_path)
        .context("failure opening output file for write")?;
    let written = f
        .write_all(data)
        .context("failure writing final data")
        .and_then(|()| f.sync_all().context("failure syncing final data"))
        .and_then(|()| sync_parent_dir(output_file_path));
    if let Err(e) = written {
        // Files are never replaced, so one that may be lost or partial would block another attempt
        if !is_still_at(&f, output_file_path) {
            log::warn!("Not removing {output_file_path:?}, which was replaced meanwhile");
        } else if let Err(e) = std::fs::remove_file(output_file_path) {
            log::warn!("Failure removing the incomplete file {output_file_path:?}: {e}");
        }
        return Err(e);
    }
    Ok(output_file_path)
}

/// Whether the path still leads to this file, and not to one that another program put there.
#[cfg(unix)]
fn is_still_at(file: &File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let id = |m: std::fs::Metadata| (m.dev(), m.ino());
    let there = std::fs::symlink_metadata(path).map(id);
    there.is_ok_and(|there| file.metadata().map(id).is_ok_and(|ours| ours == there))
}

#[cfg(not(unix))]
fn is_still_at(_: &File, _: &Path) -> bool {
    true
}

/// Syncing a new file doesn't sync its name, which is in the directory.
fn sync_parent_dir(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::ErrorKind::{InvalidInput, PermissionDenied, Unsupported};
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        match File::open(parent).and_then(|dir| dir.sync_all()) {
            // Some filesystems can't do it
            Err(e) if matches!(e.kind(), InvalidInput | PermissionDenied | Unsupported) => {
                log::warn!(
                    "Can't sync the directory {parent:?}: {e}. If it's in a removable drive, eject it before unplugging"
                );
            }
            result => {
                result.with_context(|| format!("failure syncing the directory {parent:?}"))?
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub fn open_file(path: &Path) -> anyhow::Result<File> {
    Ok(OpenOptions::new().read(true).open(path)?)
}

pub fn buf_open_file(path: &Path) -> anyhow::Result<BufReader<File>> {
    Ok(BufReader::new(open_file(path)?))
}

/// Parses JSON. The errors of `serde_json` can quote the text, like a seed phrase that is a JSON
/// string, so only its position and the name of a missing field are told.
pub fn parse_json<T: DeserializeOwned>(data: impl Read) -> anyhow::Result<T> {
    serde_json::from_reader(data).map_err(|e| {
        let text = e.to_string();
        match e.classify() {
            Category::Io => e.into(),
            Category::Data if text.starts_with("missing field") => anyhow::anyhow!(text),
            Category::Data => anyhow::anyhow!("unexpected JSON value at line {}", e.line()),
            Category::Syntax | Category::Eof => anyhow::anyhow!("invalid JSON"),
        }
    })
}

/// How much of a file is read to find a wallet or its public info. Whatever follows a wallet is
/// ignored, and it can be the rest of a whole drive.
pub const MAX_WALLET_FILE_LENGTH: usize = 64 * 1024 * 1024;

/// Reads a wallet or its public info up to [`MAX_WALLET_FILE_LENGTH`]. A pipe can be read only once.
pub fn read_wallet_file(path: &Path) -> anyhow::Result<Vec<u8>> {
    let mut data = Vec::new();
    open_file(path)
        .with_context(|| format!("failure opening {path:?}"))?
        .take(MAX_WALLET_FILE_LENGTH as u64)
        .read_to_end(&mut data)
        .with_context(|| format!("failure reading {path:?}"))?;
    Ok(data)
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs::{self, Permissions},
        os::unix::fs::PermissionsExt,
    };

    use super::*;

    #[test]
    fn a_directory_that_cant_be_synced_only_warns() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        // Creating files is allowed here, but not opening the directory to sync it
        fs::set_permissions(dir.path(), Permissions::from_mode(0o300))?;
        let path = dir.path().join("wallet");
        create_private_file(b"first", &path)?;
        assert!(create_file(b"second", &path).is_err());
        assert_eq!(fs::read(&path)?, b"first");
        let readers = fs::metadata(&path)?.permissions().mode() & 0o777;
        assert_eq!(readers, 0o600);
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700))?;
        Ok(())
    }
}
