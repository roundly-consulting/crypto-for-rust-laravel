//! PEM reading and writing, with OpenSSL's tolerance on input: the first block with a wanted
//! label wins, wherever it sits; preamble lines, other blocks and trailing text are ignored.

use crate::codec::base64;

/// One PEM block.
pub(crate) struct Block {
    pub label: String,
    pub der: Vec<u8>,
}

/// Whether `input` looks like PEM text OpenSSL would read as such (and not a `file://` path).
pub(crate) fn is_pem_text(input: &[u8]) -> bool {
    !input.starts_with(b"file://") && contains(input, b"-----BEGIN ")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// Every well-formed block in `input`, in order. A block whose body is not base64 (or that has
/// RFC 1421 headers, as encrypted keys do) is skipped.
pub(crate) fn blocks(input: &[u8]) -> Vec<Block> {
    let text = String::from_utf8_lossy(input);
    // A UTF-8 byte-order mark before the first line, as Windows editors save it.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut blocks = Vec::new();
    let mut lines = text.split('\n').map(|line| line.trim_end_matches('\r'));
    while let Some(line) = lines.next() {
        // OpenSSL drops trailing whitespace from the BEGIN line, as from the END line.
        let Some(label) = line
            .trim_end_matches([' ', '\t', '\r'])
            .strip_prefix("-----BEGIN ")
            .and_then(|rest| rest.strip_suffix("-----"))
        else {
            continue;
        };
        let end = format!("-----END {label}-----");
        let mut body = String::new();
        let mut closed = false;
        let mut headers = false;
        for line in lines.by_ref() {
            if line.trim_end() == end {
                closed = true;
                break;
            }
            if line.contains(':') {
                headers = true;
            }
            body.extend(line.chars().filter(|character| !character.is_ascii_whitespace()));
        }
        if !closed || headers {
            continue;
        }
        if let Some(der) = decode_body(&body) {
            blocks.push(Block {
                label: label.to_owned(),
                der,
            });
        }
    }
    blocks
}

/// The first block whose label is one of `labels`.
pub(crate) fn find(input: &[u8], labels: &[&str]) -> Option<Block> {
    if !is_pem_text(input) {
        return None;
    }
    blocks(input)
        .into_iter()
        .find(|block| labels.contains(&block.label.as_str()))
}

fn decode_body(body: &str) -> Option<Vec<u8>> {
    if body.is_empty() {
        return None;
    }
    // OpenSSL tolerates a missing final padding run; normalise it, then decode strictly.
    let padded = match body.len() % 4 {
        0 => body.to_owned(),
        2 => format!("{body}=="),
        3 => format!("{body}="),
        _ => return None,
    };
    base64::decode(&padded).ok()
}

/// `der` as PEM with 64-column lines and a trailing newline, as OpenSSL writes it.
pub(crate) fn encode(label: &str, der: &[u8]) -> String {
    let encoded = base64::encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}
