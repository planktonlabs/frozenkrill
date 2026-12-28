use anyhow::{Context, bail};
use bitcoin::bip158::{BitStreamReader, BitStreamWriter};
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const ENGLISH: bip39::Language = bip39::Language::English;

pub fn complete_words_with_checksum(
    rng: &mut impl CryptoRng,
    words: &[String],
) -> anyhow::Result<Zeroizing<Vec<String>>> {
    anyhow::ensure!(
        words.len() == 11 || words.len() == 23,
        "Only 11 or 23 words inputs are supported, got {}",
        words.len()
    );
    // Room for 32 bytes of entropy and the checksum byte, so the buffer never reallocates
    let mut data = Zeroizing::new(Vec::with_capacity(33));
    let mut writer = BitStreamWriter::new(&mut *data);
    for word in words {
        if let Some(idx) = ENGLISH.find_word(word) {
            writer.write(idx.into(), 11)?;
        } else {
            bail!("Mnemonic contains an unknown word")
        }
    }
    if words.len() == 11 {
        writer.write(rng.next_u64(), 7)?;
    } else {
        // 23 words
        writer.write(rng.next_u64(), 3)?;
    }
    writer.flush()?;
    let checksum = calculate_checksum(&data).context("failure on calculate_checksum")?;
    data.extend_from_slice(&checksum);
    let mut cursor = bitcoin::io::Cursor::new(&data[..]);
    let mut reader = BitStreamReader::new(&mut cursor);
    let mut mnemonic = Zeroizing::new(Vec::with_capacity(words.len() + 1));
    let mlen = data.len() * 3 / 4;
    for _ in 0..mlen {
        let i: usize = reader.read(11)?.try_into()?;
        mnemonic.push(ENGLISH.word_list()[i].to_owned());
    }
    Ok(mnemonic)
}

fn calculate_checksum(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut checksum = Vec::new();
    let mut writer = BitStreamWriter::new(&mut checksum);
    let hash = Sha256::digest(data);
    let mut check_cursor = bitcoin::io::Cursor::new(&hash);
    let mut check_reader = BitStreamReader::new(&mut check_cursor);
    for _ in 0..data.len() / 4 {
        writer.write(check_reader.read(1)?, 1)?;
    }
    writer.flush()?;
    Ok(checksum)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bip39::{Mnemonic, WordCount};
    use std::str::FromStr;

    #[test]
    fn test_complete_words_with_checksum() -> anyhow::Result<()> {
        let mut rng = rand::rng();
        for word_count in [WordCount::Words24, WordCount::Words12] {
            let seed_phrase =
                Mnemonic::generate_in(bip39::Language::English, word_count)?.to_string();
            println!("original seed phrase: {seed_phrase}");
            let seed_phrase: Vec<_> = seed_phrase.split(' ').map(ToString::to_string).collect();
            let last = seed_phrase.len();
            let without_last_word = &seed_phrase[0..last - 1];
            let with_checksum = complete_words_with_checksum(&mut rng, without_last_word)?;
            let new_seed_phrase = with_checksum.join(" ");
            println!("modified seed phrase: {new_seed_phrase}");
            Mnemonic::from_str(&new_seed_phrase)?;
        }
        Ok(())
    }
}
