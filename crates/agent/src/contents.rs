//! Finds code in files whose name does not tell.
//!
//! Python and Java run what they find in an archive, and Java also takes files of its own
//! kinds, all with any name. The answer does not depend on which of them asks, because the
//! driver remembers it for the file.

use std::io::{Read, Seek, SeekFrom};

/// Whether Python or Java could run something in this file.
pub fn holds_code(file: &mut (impl Read + Seek)) -> std::io::Result<bool> {
    let mut start = vec![];
    file.rewind()?;
    file.take(4).read_to_end(&mut start)?;
    Ok(is_of_java(&start) || is_archive_with_code(file)?)
}

/// Compiled classes, the file with Java's own library, and the memory images that let Java
/// start faster. The last two are written in the order of bytes that the processor uses.
fn is_of_java(start: &[u8]) -> bool {
    matches!(
        start,
        [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xDA, 0xDA, 0xFE, 0xCA]
            | [0xCA, 0xFE, 0xDA, 0xDA]
            | [_, 0xBA, 0x0B, 0xF0]
    )
}

/// Whether Python or Java could run something in this file as in an archive, whatever the
/// name of the file and whatever comes before the archive. The small programs that `pip` makes
/// are like that. A signature does not cover everything at the end of a program, so it
/// says nothing about the archive.
///
/// Documents are often ZIP archives too, but without such files in them.
fn is_archive_with_code(file: &mut (impl Read + Seek)) -> std::io::Result<bool> {
    const END: &[u8] = b"PK\x05\x06";
    /// Large archives have a second end. Their list is not followed here.
    const LARGE: &[u8] = b"PK\x06\x06";
    /// The longest end that they look at, with the longest comment.
    const LONGEST: u64 = 22 + 65_535 + 76;
    const LONGEST_LIST: u64 = 32 << 20;
    let has = |bytes: &[u8], part: &[u8]| bytes.windows(part.len()).any(|found| found == part);

    let length = file.seek(SeekFrom::End(0))?;
    let start = file.seek(SeekFrom::Start(length.saturating_sub(LONGEST)))?;
    let mut end = vec![];
    file.take(LONGEST).read_to_end(&mut end)?;
    // Which of several ends counts differs between programs and versions, so all do. The
    // list of names comes before the end that tells its size, and can go on behind it.
    let mut first = None;
    for (at, _) in end
        .windows(END.len())
        .enumerate()
        .filter(|(_, bytes)| *bytes == END)
    {
        let size = end.get(at + 12..at + 16).map_or(0, |bytes| {
            u32::from_le_bytes(bytes.try_into().expect("four bytes"))
        });
        let list = (start + at as u64).saturating_sub(size.into());
        first = Some(first.map_or(list, |first: u64| first.min(list)));
    }
    let Some(first) = first else {
        return Ok(false);
    };
    if has(&end, LARGE) || length - first > LONGEST_LIST {
        return Ok(true);
    }
    file.seek(SeekFrom::Start(first))?;
    let mut list = vec![];
    file.take(LONGEST_LIST).read_to_end(&mut list)?;
    // Python looks for names with this ending, or with one more letter.
    Ok(has(&list, b".py") || has(&list, b".class"))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// A list with one name, and the end that belongs to it.
    fn archive(name: &str, comment: usize) -> Vec<u8> {
        let list = [&b"PK\x01\x02"[..], &[0; 42], name.as_bytes()].concat();
        let size = (list.len() as u32).to_le_bytes();
        [
            &list,
            &b"PK\x05\x06"[..],
            &[0; 8],
            &size,
            &[0; 6],
            &vec![1; comment],
        ]
        .concat()
    }

    #[test]
    fn archives() {
        let holds = |bytes: &[u8]| holds_code(&mut Cursor::new(bytes)).unwrap();
        for name in ["__main__.py", "a/b.pyc", "a/B.class"] {
            assert!(holds(&archive(name, 0)));
            assert!(holds(&archive(name, 65_535)));
            assert!(holds(&[&[0; 100_000], &archive(name, 9)[..]].concat()));
        }
        for harmless in [
            archive("word/document.xml", 0),
            b"import x.py".to_vec(),
            [&b"x.py"[..], &[0; 9], &archive("a.xml", 0)].concat(),
            vec![],
            b"PK\x05".to_vec(),
        ] {
            assert!(!holds(&harmless));
        }
        // Two ends, of which only the first leads to the name.
        let both = [archive("a.py", 0), archive("b.xml", 0)].concat();
        assert!(holds(&both));
        // A list that is longer than the file.
        let mut odd = archive("a.py", 0);
        let at = odd.len() - 10;
        odd[at..at + 4].fill(0xFF);
        assert!(holds(&odd));
        assert!(holds(&[&archive("b.xml", 0)[..], b"PK\x06\x06"].concat()));
    }

    #[test]
    fn files_of_java() {
        for start in [
            &b"\xCA\xFE\xBA\xBE\0"[..],
            b"\xDA\xDA\xFE\xCA",
            b"\xA2\xBA\x0B\xF0",
        ] {
            assert!(holds_code(&mut Cursor::new(start)).unwrap());
        }
        assert!(!holds_code(&mut Cursor::new(b"\xCA\xFE\xBA")).unwrap());
    }
}
