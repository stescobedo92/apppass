//! Base64 (RFC 4648, the standard alphabet with padding).
//!
//! Encrypted data is binary, and both a credential store and an exported file hold text.

use crate::app::error::{AppError, AppResult};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `bytes` as base64 text.
pub fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let (first, second, third) = (group[0], group.get(1).copied(), group.get(2).copied());
        let sextets = [
            first >> 2,
            (first & 0b11) << 4 | second.unwrap_or(0) >> 4,
            (second.unwrap_or(0) & 0b1111) << 2 | third.unwrap_or(0) >> 6,
            third.unwrap_or(0) & 0b11_1111,
        ];
        text.push(ALPHABET[sextets[0] as usize] as char);
        text.push(ALPHABET[sextets[1] as usize] as char);
        text.push(if second.is_some() { ALPHABET[sextets[2] as usize] as char } else { '=' });
        text.push(if third.is_some() { ALPHABET[sextets[3] as usize] as char } else { '=' });
    }
    text
}

/// The bytes that `text` encodes. White space between characters is ignored, so that text
/// wrapped in lines decodes as it is.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if `text` is not base64: a character outside the alphabet, a
/// length that is not a multiple of four, or padding anywhere but at the end.
pub fn decode(text: &str) -> AppResult<Vec<u8>> {
    let not_base64 = || AppError::InvalidInput("the data is not valid base64".to_string());
    let characters: Vec<u8> = text.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    if !characters.len().is_multiple_of(4) {
        return Err(not_base64());
    }
    let padding = characters.iter().rev().take_while(|byte| **byte == b'=').count();
    if padding > 2 {
        return Err(not_base64());
    }
    let mut bytes = Vec::with_capacity(characters.len() / 4 * 3);
    for (number, group) in characters.chunks(4).enumerate() {
        let last = (number + 1) * 4 == characters.len();
        let mut sextets = [0u8; 4];
        for (at, character) in group.iter().enumerate() {
            sextets[at] = match ALPHABET.iter().position(|letter| letter == character) {
                Some(value) => value as u8,
                // Padding is only what ends the text.
                None if *character == b'=' && last && at >= 4 - padding => 0,
                None => return Err(not_base64()),
            };
        }
        let decoded =
            [sextets[0] << 2 | sextets[1] >> 4, sextets[1] << 4 | sextets[2] >> 2, sextets[2] << 6 | sextets[3]];
        let kept = if last { 3 - padding } else { 3 };
        bytes.extend_from_slice(&decoded[..kept]);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test vectors of RFC 4648, section 10.
    const RFC_4648: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn the_vectors_of_the_standard_encode_and_decode() {
        for (plain, encoded) in RFC_4648 {
            assert_eq!(encode(plain.as_bytes()), encoded);
            assert_eq!(decode(encoded).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn every_byte_value_survives_a_round_trip_at_every_length() {
        let all: Vec<u8> = (0..=255).collect();
        for length in 0..=all.len() {
            assert_eq!(decode(&encode(&all[..length])).unwrap(), &all[..length], "length {length}");
        }
    }

    #[test]
    fn text_wrapped_in_lines_decodes() {
        assert_eq!(decode("Zm9v\r\nYmFy\n").unwrap(), b"foobar");
        assert_eq!(decode("  Zm9v YmFy  ").unwrap(), b"foobar");
    }

    #[test]
    fn what_is_not_base64_is_refused() {
        for text in ["Zm9", "Zm9v=", "Z===", "Zm=v", "=m9v", "Zm9v*mFy", "Zg==Zg==", "Zg=", "ñandú=="] {
            assert!(matches!(decode(text), Err(AppError::InvalidInput(_))), "{text:?}");
        }
    }
}
