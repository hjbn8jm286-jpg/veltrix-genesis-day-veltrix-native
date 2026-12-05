//! The existing V-Mail envelope stores the attachment as the final body line.
extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

pub const MAX_NAME: usize = 32;
// Includes the leading newline, "[ATT:", the separator and closing bracket.
const TRAILER_OVERHEAD: usize = 8;

pub const fn capacity(max_body: usize, compose_body: usize, name_len: usize) -> usize {
    max_body.saturating_sub(compose_body + name_len + TRAILER_OVERHEAD) / 2
}

pub fn append(body: &mut String, name: &str, bytes: &[u8], limit: usize) -> Result<(), &'static str> {
    if !valid_name(name) {
        return Err("Attachment name is invalid or too long");
    }
    if body.len() + name.len() + TRAILER_OVERHEAD > limit
        || bytes.len() > capacity(limit, body.len(), name.len()) {
        return Err("Attachment exceeds the encrypted message size limit");
    }
    body.push_str("\n[ATT:");
    body.push_str(name);
    body.push(':');
    for b in bytes {
        write!(body, "{b:02x}").unwrap();
    }
    body.push(']');
    Ok(())
}

pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NAME && !s.chars().any(char::is_control)
}

pub fn decode(body: &str) -> Result<Vec<u8>, &'static str> {
    let line = body.lines().last().ok_or("No attachment in this message")?;
    let trailer = line.strip_prefix("[ATT:").ok_or("No attachment in this message")?;
    let (name, hex) = trailer.strip_suffix(']').and_then(|s| s.rsplit_once(':'))
        .ok_or("Malformed attachment trailer")?;
    if !valid_name(name) || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Malformed attachment data");
    }
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i+2], 16)
        .map_err(|_| "Malformed attachment data")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_payload_including_after_192_bytes_roundtrips() {
        let raw: Vec<u8> = (0..capacity(2048, 512, MAX_NAME)).map(|i| i as u8).collect();
        let mut body = "x".repeat(512);
        append(&mut body, &"y".repeat(MAX_NAME), &raw, 2048).unwrap();
        assert_eq!(body.len(), 2048);
        assert_eq!(decode(&body).unwrap(), raw);
    }

    #[test]
    fn over_limit_rejected_without_partial_marker() {
        let mut body = String::from("hello");
        assert!(append(&mut body, "a", &[1, 2], 16).is_err());
        assert_eq!(body, "hello");
    }

    #[test]
    fn legacy_and_empty_file() {
        assert_eq!(decode("memo\n[ATT:旧:名.bin:Ab4300ff]").unwrap(), &[0xab, 0x43, 0, 255]);
        assert!(decode("memo\n[ATT:empty.bin:]").unwrap().is_empty());
        assert_eq!(decode("[ATT:fake:11]\nbody\n[ATT:real:22]").unwrap(), &[0x22]);
    }

    #[test]
    fn malformed_data_never_returns_partial_file() {
        for body in ["[ATT:f:0]", "[ATT:f:00z1]", "[ATT:f:夜]", "[ATT:f:00", "[ATT::00]"] {
            assert!(decode(body).is_err());
        }
    }
}
