//! The marked block `magicpipes up` keeps in the system's hosts file: the text, not the file.
//!
//! Other software edits the hosts file too, so only the block between the markers is ever
//! rewritten, and everything outside it stays byte for byte as it was, line endings and a missing
//! last line break included. Taking the block out again gives back the exact bytes there were
//! before it went in.

use std::net::Ipv4Addr;

/// The first line of the block. Matched by its start, so a later version may reword the rest.
pub const BEGIN: &str = "# magicpipes: begin - managed by `magicpipes up`, removed by `magicpipes down`";
const BEGIN_PREFIX: &[u8] = b"# magicpipes: begin";
/// The last line of the block.
pub const END: &str = "# magicpipes: end";
/// The largest hosts file the helper will rewrite.
pub const MAX_HOSTS: u64 = 1 << 20;

/// Whether `line` is one the block holds: an app's address, whitespace, and a name.
fn ours(line: &[u8]) -> bool {
    let Ok(line) = std::str::from_utf8(line) else { return false };
    let mut words = line.split_whitespace();
    let address = words.next().and_then(|a| a.parse::<Ipv4Addr>().ok()).is_some_and(super::rules::is_app_address);
    address && words.next().is_some() && words.next().is_none()
}

/// Where the block is: from the start of its first line to just after its last line's break (or
/// the end of the text). A begin marker whose end line is gone (an editor or another program took
/// it out) holds only the lines directly after it that are ours, so lines someone added below it
/// are never taken out with it.
fn block(text: &[u8]) -> Option<(usize, usize)> {
    let mut begin = None;
    // Just after the begin line, or the last of ours that follow it.
    let mut ours_end = 0;
    let mut pos = 0;
    while pos < text.len() {
        let rest = text.get(pos..).unwrap_or_default();
        let next = rest.iter().position(|&b| b == b'\n').map_or(text.len(), |i| pos + i + 1);
        let line = text.get(pos..next).unwrap_or_default();
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        match begin {
            None if line.starts_with(BEGIN_PREFIX) => {
                begin = Some(pos);
                ours_end = next;
            }
            Some(start) if line == END.as_bytes() => return Some((start, next)),
            Some(start) if !ours(line) => return Some((start, ours_end)),
            Some(_) => ours_end = next,
            None => {}
        }
        pos = next;
    }
    begin.map(|start| (start, ours_end))
}

/// Whether `text` has a block.
pub fn has_block(text: &[u8]) -> bool {
    block(text).is_some()
}

/// `text` without its block.
fn without_block(text: &[u8]) -> Vec<u8> {
    let Some((mut start, end)) = block(text) else { return text.to_vec() };
    // A block at the very end with no break after it was written onto a file that had no last
    // line break: the break before it was ours too.
    if end == text.len() && !text.ends_with(b"\n") && start > 0 && text.get(start - 1) == Some(&b'\n') {
        start -= 1;
    }
    let mut out = text.get(..start).unwrap_or_default().to_vec();
    out.extend_from_slice(text.get(end..).unwrap_or_default());
    out
}

/// `text` with its block holding exactly `entries` (one `address<TAB>name` line each), at the end
/// of the file; with no entries, the block is taken out altogether. The names must have been
/// checked (`rules::name_under`): they are written as they are.
pub fn with_block(text: &[u8], entries: &[(Ipv4Addr, String)]) -> Vec<u8> {
    let mut out = without_block(text);
    if entries.is_empty() {
        return out;
    }
    let no_last_break = !out.is_empty() && !out.ends_with(b"\n");
    if no_last_break {
        out.push(b'\n');
    }
    out.extend_from_slice(BEGIN.as_bytes());
    out.push(b'\n');
    for (address, name) in entries {
        out.extend_from_slice(format!("{address}\t{name}\n").as_bytes());
    }
    out.extend_from_slice(END.as_bytes());
    if !no_last_break {
        out.push(b'\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(names: &[(&str, &str)]) -> Vec<(Ipv4Addr, String)> {
        names.iter().map(|(a, n)| (a.parse().unwrap(), n.to_string())).collect()
    }

    #[test]
    fn a_block_goes_in_and_comes_out_leaving_the_rest_as_it_was() {
        let two = entries(&[("127.77.0.10", "db.t.example.com"), ("127.77.0.11", "dns.t.example.com")]);
        let originals: [&[u8]; 6] = [
            b"127.0.0.1\tlocalhost\n::1\tlocalhost\n",
            b"127.0.0.1 localhost",
            b"",
            b"\n\n",
            b"127.0.0.1 localhost\r\n# a comment\r\n10.0.0.5 nas\r\n",
            b"\xff\xfe not text \x00\n",
        ];
        for original in originals {
            let with = with_block(original, &two);
            assert!(has_block(&with) && !has_block(original));
            let text = String::from_utf8_lossy(&with);
            assert!(text.contains("\n127.77.0.10\tdb.t.example.com\n127.77.0.11\tdns.t.example.com\n# magicpipes: end"), "{text:?}");
            assert!(with.starts_with(original), "what was there stays as it was, and first");
            assert_eq!(with_block(&with, &[]), original, "an empty set restores the exact bytes: {original:?}");
        }
        let written = with_block(b"127.0.0.1 localhost", &two);
        assert_eq!(String::from_utf8_lossy(&written), format!("127.0.0.1 localhost\n{BEGIN}\n127.77.0.10\tdb.t.example.com\n127.77.0.11\tdns.t.example.com\n{END}"));
    }

    #[test]
    fn a_block_is_replaced_not_added_to() {
        let original = b"127.0.0.1 localhost\n";
        let first = with_block(original, &entries(&[("127.77.0.10", "db.t.example.com")]));
        let second = with_block(&first, &entries(&[("127.77.0.11", "dns.t.example.com")]));
        assert_eq!(second, with_block(original, &entries(&[("127.77.0.11", "dns.t.example.com")])));
        assert!(!String::from_utf8_lossy(&second).contains("db.t.example.com"));
        // Someone added a line after the block: it stays, and the block moves after it.
        let mut edited = first.clone();
        edited.extend_from_slice(b"10.0.0.9 printer\n");
        let again = with_block(&edited, &entries(&[("127.77.0.10", "db.t.example.com")]));
        assert_eq!(with_block(&again, &[]), b"127.0.0.1 localhost\n10.0.0.9 printer\n");
    }

    #[test]
    fn a_begin_marker_without_an_end_runs_to_the_end() {
        let broken = format!("127.0.0.1 localhost\n{BEGIN}\n127.77.0.10\tdb.t.example.com\n");
        assert!(has_block(broken.as_bytes()));
        assert_eq!(with_block(broken.as_bytes(), &[]), b"127.0.0.1 localhost\n");
        // Its end line gone, and someone's lines added below it: those stay, byte for byte.
        let added = format!("127.0.0.1 localhost\n{BEGIN}\n127.77.0.10\tdb.t.example.com\n127.77.0.11 dns.t.example.com\r\n10.0.0.9 printer\n# mine\n127.77.0.12\tx.t.example.com\n");
        assert_eq!(with_block(added.as_bytes(), &[]), b"127.0.0.1 localhost\n10.0.0.9 printer\n# mine\n127.77.0.12\tx.t.example.com\n");
        let replaced = with_block(added.as_bytes(), &entries(&[("127.77.0.10", "db.t.example.com")]));
        assert!(replaced.starts_with(b"127.0.0.1 localhost\n10.0.0.9 printer\n# mine\n127.77.0.12\tx.t.example.com\n"), "{:?}", String::from_utf8_lossy(&replaced));
        // A line that only looks like ours isn't: another address, or more words.
        for foreign in ["127.0.0.1 db.t.example.com", "127.77.0.10 a b", "127.77.0.10", "not an entry"] {
            let text = format!("{BEGIN}\n127.77.0.10 db.t.example.com\n{foreign}\n");
            assert_eq!(with_block(text.as_bytes(), &[]), format!("{foreign}\n").as_bytes(), "{foreign}");
        }
        // An older wording of the first line is still ours; a marker inside a line isn't.
        let older = b"a\n# magicpipes: begin (https://example.com)\n127.77.0.10 x.t.example.com\n# magicpipes: end\nb\n";
        assert_eq!(with_block(older, &[]), b"a\nb\n");
        let inside = b"10.0.0.1 x # magicpipes: begin\n# magicpipes: end\n";
        assert!(!has_block(inside));
        assert_eq!(with_block(inside, &[]), inside);
        // An end marker before any begin is someone else's line.
        let stray = b"# magicpipes: end\nx\n";
        assert_eq!(with_block(stray, &[]), stray);
    }
}
