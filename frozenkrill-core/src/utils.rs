use std::{
    fs::{File, OpenOptions},
    io::{BufReader, BufWriter, Write},
    path::Path,
};

use anyhow::{self, Context};

pub fn open_create_file(output_file_path: &Path) -> anyhow::Result<BufWriter<File>> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    Ok(BufWriter::new(
        options
            .open(output_file_path)
            .context("failure opening output file for write")?,
    ))
}

/// Creates a file and only returns once it's on the disk, name included.
pub fn create_file<'a>(data: &[u8], output_file_path: &'a Path) -> anyhow::Result<&'a Path> {
    let mut f = open_create_file(output_file_path)?;
    let written = f
        .write_all(data)
        .context("failure writing final data")
        .and_then(|()| f.flush().context("failure flushing final data"))
        .and_then(|()| f.get_ref().sync_all().context("failure syncing final data"));
    if let Err(e) = written {
        // Files are never replaced, so a partial one would block another attempt
        if let Err(e) = std::fs::remove_file(output_file_path) {
            log::warn!("Failure removing the incomplete file {output_file_path:?}: {e}");
        }
        return Err(e);
    }
    sync_parent_dir(output_file_path)?;
    Ok(output_file_path)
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
            result => result.with_context(|| {
                format!("{path:?} was written, but there was a failure syncing its directory")
            })?,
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

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs::{self, Permissions},
        os::unix::fs::PermissionsExt,
    };

    use super::*;

    #[test]
    fn created_files_are_private_and_never_replaced() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        // Creating files is allowed here, but not opening the directory to sync it
        fs::set_permissions(dir.path(), Permissions::from_mode(0o300))?;
        let path = dir.path().join("wallet");
        create_file(b"first", &path)?;
        assert!(create_file(b"second", &path).is_err());
        assert_eq!(fs::read(&path)?, b"first");
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700))?;
        Ok(())
    }
}
