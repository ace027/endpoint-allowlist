//! Finds code in files whose name does not tell.
//!
//! Python and Java run what they find in an archive, and Java also takes files of its own
//! kinds, all with any name. The answer does not depend on which of them asks, because the
//! driver remembers it for the file.

use std::io::{Read, Seek, SeekFrom};

/// How files begin that hold others the way Windows does it.
const COMPOUND: &[u8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";

/// Whether Python or Java could run something in this file.
pub fn holds_code(file: &mut (impl Read + Seek)) -> std::io::Result<bool> {
    let mut start = vec![];
    file.rewind()?;
    file.take(4).read_to_end(&mut start)?;
    Ok(is_of_java(&start) || is_archive_with_code(file)?)
}

/// Whether Windows Installer or the management console could run something in this file:
/// packages, changes to packages, and console files of the old kind and the new one.
pub fn is_for_windows(file: &mut (impl Read + Seek)) -> std::io::Result<bool> {
    const LONGEST: u64 = 32 << 20;
    let mut text = vec![];
    file.rewind()?;
    file.take(COMPOUND.len() as u64).read_to_end(&mut text)?;
    if text == COMPOUND {
        return Ok(true);
    }
    // Text with two bytes for each letter has a zero in one of them.
    let looks_like_xml = text
        .iter()
        .find(|byte| {
            !matches!(
                byte,
                0 | b' ' | b'\t' | b'\r' | b'\n' | 0xEF | 0xBB | 0xBF | 0xFE | 0xFF
            )
        })
        .is_none_or(|first| *first == b'<');
    if text.is_empty() || !looks_like_xml {
        return Ok(false);
    }
    file.take(LONGEST + 1).read_to_end(&mut text)?;
    let long = text.len() as u64 > LONGEST;
    text.retain(|byte| *byte != 0);
    let has = |part: &[u8]| text.windows(part.len()).any(|found| found == part);
    Ok(long || has(b"MMC_ConsoleFile") || has_odd_letters(&text))
}

/// Whether this is one of the files where Windows Installer keeps notes of its own, and not
/// something that it could install. They have the form of a package, but differ on every
/// computer. The place of the file has to be checked as well.
///
/// A package needs a table with the name `Property`, which holds the code of the product. Tables
/// are streams, and their names are in the file as they are. Changes to packages do not need
/// that table, but say at the start of their list of streams what they are.
pub fn is_installers_notes(file: &mut (impl Read + Seek)) -> std::io::Result<bool> {
    const LONGEST: u64 = 8 << 20;
    /// Two letters go into one unit. The first unit is there for every table.
    const PROPERTY: [u16; 5] = [0x4840, 0x4559, 0x44F2, 0x4568, 0x4737];
    const TRANSFORM: u8 = 0x82;
    const PATCH: u8 = 0x86;
    let class = |kind: u8| {
        [
            kind, 0x10, 0x0C, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46,
        ]
    };

    let mut all = vec![];
    file.rewind()?;
    file.take(LONGEST + 1).read_to_end(&mut all)?;
    let has = |part: &[u8]| all.windows(part.len()).any(|found| found == part);
    let property: Vec<u8> = PROPERTY
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    Ok(all.starts_with(COMPOUND)
        && all.len() as u64 <= LONGEST
        && !has(&property)
        && !has(&class(TRANSFORM))
        && !has(&class(PATCH)))
}

/// Whether this XML says that its letters are written in a way that hides them here.
fn has_odd_letters(text: &[u8]) -> bool {
    const PLAIN: [&str; 6] = [
        "utf-8",
        "utf-16",
        "us-ascii",
        "ascii",
        "windows-",
        "iso-8859-",
    ];
    let start = String::from_utf8_lossy(&text[..text.len().min(300)]).to_ascii_lowercase();
    let Some((declaration, _)) = start.split_once("?>") else {
        return false;
    };
    let Some((_, name)) = declaration.split_once("encoding") else {
        return false;
    };
    let name = name.trim_start_matches([' ', '\t', '\r', '\n', '=', '"', '\'']);
    !PLAIN.iter().any(|plain| name.starts_with(plain))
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
    fn files_for_windows() {
        let known = |bytes: &[u8]| is_for_windows(&mut Cursor::new(bytes)).unwrap();
        let wide =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let console = "<?xml version=\"1.0\"?>\r\n<MMC_ConsoleFile ConsoleVersion=\"3.0\">";
        assert!(known(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1 and more"));
        assert!(known(console.as_bytes()));
        assert!(known(&wide(console)));
        assert!(known(&wide(&format!("\u{feff}{console}"))));
        assert!(known(
            format!("\u{feff}\n  <!--{}-->{console}", " ".repeat(100_000)).as_bytes()
        ));
        assert!(known(b"<?xml version='1.0' encoding='utf-7'?><a/>"));
        for harmless in [
            &b""[..],
            b"\xD0\xCF\x11",
            b"MMC_ConsoleFile",
            b"<?xml version='1.0' encoding='UTF-8'?><ViewerConfig/>",
            b"PK\x03\x04",
        ] {
            assert!(!known(harmless));
        }
    }

    #[test]
    fn notes_of_windows_installer() {
        // How Windows Installer writes the name of a table.
        let table = |name: &str| -> Vec<u8> {
            let number = |letter: u8| {
                let known = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
                known.iter().position(|known| *known == letter).unwrap() as u16
            };
            let units = name.as_bytes().chunks(2).map(|letters| match letters {
                [one, two] => 0x3800 + number(*one) + (number(*two) << 6),
                _ => 0x4800 + number(letters[0]),
            });
            let units = std::iter::once(0x4840).chain(units);
            units.flat_map(u16::to_le_bytes).collect()
        };
        let notes = |parts: &[&[u8]]| {
            let bytes = [&[COMPOUND, &[0; 99]], parts].concat().concat();
            is_installers_notes(&mut Cursor::new(bytes)).unwrap()
        };
        assert!(notes(&[&table("InProgress")]));
        assert!(!notes(&[&table("InProgress"), &table("Property")]));
        assert!(!notes(&[b"\x86\x10\x0C\0\0\0\0\0\xC0\0\0\0\0\0\0\x46"]));
        assert!(!notes(&[&vec![0; 9 << 20]]));
        assert!(!is_installers_notes(&mut Cursor::new(b"text")).unwrap());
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
