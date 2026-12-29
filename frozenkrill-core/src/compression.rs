use std::io::{self, Write};

use secrecy::SecretBox;
use zeroize::Zeroizing;

/// Largest serialized wallet that is written in a compressed format.
pub const MAX_UNCOMPRESSED_LENGTH: usize = 1024 * 1024;

/// Largest one that is read. Earlier versions wrote wallets of any size.
pub const MAX_READ_UNCOMPRESSED_LENGTH: usize = 16 * MAX_UNCOMPRESSED_LENGTH;

pub(crate) fn check_wallet_size(len: usize) -> io::Result<()> {
    if len > MAX_UNCOMPRESSED_LENGTH {
        return Err(io::Error::other(format!(
            "Uncompressed wallet exceeds the limit of {MAX_UNCOMPRESSED_LENGTH} bytes"
        )));
    }
    Ok(())
}

/// Wipes plaintext when growing the buffer and when a write fails.
pub(crate) struct SecretWriter {
    bytes: Zeroizing<Vec<u8>>,
    max_len: usize,
}

impl SecretWriter {
    pub(crate) fn new(max_len: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            max_len,
        }
    }

    fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut *self.bytes)
    }

    pub(crate) fn into_secret(self) -> SecretBox<Vec<u8>> {
        SecretBox::from(Box::new(self.into_vec()))
    }
}

impl Write for SecretWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = self.bytes.len().saturating_add(buf.len());
        if len > self.max_len {
            return Err(io::Error::other(format!(
                "The uncompressed wallet has more than {} bytes, the most that this version reads. The version that created it can still open it",
                self.max_len
            )));
        }
        if len > self.bytes.capacity() {
            let capacity = len.max(
                self.bytes
                    .capacity()
                    .saturating_mul(2)
                    .max(128)
                    .min(self.max_len),
            );
            let mut grown = Zeroizing::new(Vec::new());
            grown
                .try_reserve_exact(capacity)
                .map_err(io::Error::other)?;
            grown.extend_from_slice(&self.bytes);
            self.bytes = grown;
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn uncompress(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut e = flate2::write::ZlibDecoder::new(SecretWriter::new(MAX_READ_UNCOMPRESSED_LENGTH));
    e.write_all(data)?;
    Ok(e.finish()?.into_vec())
}

pub(crate) fn compress(data: &[u8]) -> anyhow::Result<SecretBox<Vec<u8>>> {
    check_wallet_size(data.len())?;
    let mut e =
        flate2::write::ZlibEncoder::new(SecretWriter::new(usize::MAX), flate2::Compression::best());
    e.write_all(data)?;
    Ok(e.finish()?.into_secret())
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn test_uncompress_limit() -> anyhow::Result<()> {
        let fits = vec![0u8; MAX_UNCOMPRESSED_LENGTH];
        assert_eq!(uncompress(compress(&fits)?.expose_secret())?, fits);
        let written_before = |len| -> anyhow::Result<_> {
            let wallet = vec![0u8; len];
            assert!(compress(&wallet).is_err());
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
            encoder.write_all(&wallet)?;
            uncompress(&encoder.finish()?)
        };
        for len in [MAX_UNCOMPRESSED_LENGTH + 1, MAX_READ_UNCOMPRESSED_LENGTH] {
            assert_eq!(written_before(len)?.len(), len);
        }
        let error = written_before(MAX_READ_UNCOMPRESSED_LENGTH + 1).unwrap_err();
        assert!(error.to_string().contains("The version that created it"));
        Ok(())
    }
}
