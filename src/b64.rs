//! Standard base64, just enough of it: `Proxy-Authorization` on the way out and
//! `Authorization: Basic` on the way in. A dependency would be a lot of crate
//! for two functions.

/// Encodes with the standard alphabet and `=` padding.
pub fn encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Decodes standard base64, tolerating missing padding and surrounding
/// whitespace. Returns `None` on anything it does not understand rather than
/// guessing, since the result decides whether a request is let through.
pub fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut bits: u32 = 0;
    let mut have = 0u8;
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut padded = false;

    for &c in text {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            padded = true;
            continue;
        }
        if padded {
            return None; // data after padding
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32;
        bits = (bits << 6) | v;
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
        }
    }

    // A clean encoding leaves only zero bits over.
    if have >= 6 || (bits & ((1 << have) - 1)) != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_known_vectors() {
        assert_eq!(encode(b""), "");
        assert_eq!(encode(b"f"), "Zg==");
        assert_eq!(encode(b"fo"), "Zm8=");
        assert_eq!(encode(b"foo"), "Zm9v");
        assert_eq!(encode(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn decodes_what_it_encodes() {
        let cases: [&[u8]; 7] =
            [b"", b"f", b"fo", b"foo", b"foob", b"user:pass", b"\x00\xff\x10binary"];
        for raw in cases {
            assert_eq!(decode(encode(raw).as_bytes()).as_deref(), Some(raw));
        }
    }

    #[test]
    fn tolerates_missing_padding_and_spaces() {
        assert_eq!(decode(b"Zm8").as_deref(), Some(&b"fo"[..]));
        assert_eq!(decode(b" dXNlcjpwYXNz ").as_deref(), Some(&b"user:pass"[..]));
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        assert!(decode(b"Zm9v!").is_none()); // not in the alphabet
        assert!(decode(b"Zg==Zg==").is_none()); // data after padding
        assert!(decode(b"Z").is_none()); // a lone sextet decodes to nothing
        assert!(decode(b"Zh==").is_none()); // leftover bits are not zero
    }
}
