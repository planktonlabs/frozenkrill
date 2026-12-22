use std::io::{self, Write};

/// Largest decompressed size accepted. A wallet decompresses to a few kilobytes.
pub const MAX_UNCOMPRESSED_LENGTH: usize = 1024 * 1024;

/// Refuses writes that would grow the buffer past [`MAX_UNCOMPRESSED_LENGTH`]
struct Limited(Vec<u8>);

impl Write for Limited {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0.len() + buf.len() > MAX_UNCOMPRESSED_LENGTH {
            return Err(io::Error::other(format!(
                "uncompressed data is over the limit of {MAX_UNCOMPRESSED_LENGTH} bytes"
            )));
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn uncompress(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut e = flate2::write::ZlibDecoder::new(Limited(Vec::with_capacity(data.len())));
    e.write_all(data)?;
    Ok(e.finish()?.0)
}

pub(crate) fn compress(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut e = flate2::write::ZlibEncoder::new(
        Vec::with_capacity(data.len()),
        flate2::Compression::best(),
    );
    e.write_all(data)?;
    Ok(e.finish()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uncompress_limit() -> anyhow::Result<()> {
        let fits = vec![0u8; MAX_UNCOMPRESSED_LENGTH];
        assert_eq!(uncompress(&compress(&fits)?)?, fits);
        let bomb = compress(&vec![0u8; MAX_UNCOMPRESSED_LENGTH + 1])?;
        assert!(uncompress(&bomb).is_err());
        Ok(())
    }
}
