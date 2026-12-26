//! Reads the name that a program's maker recorded in it, which stays when the
//! file is renamed.
//!
//! Windows can tell this too, but only for a path, and a path can lead to another
//! file a moment later. This reads the very file that is being judged. The file
//! can hold anything, so every number in it is checked before use.

use std::io::{Read, Seek, SeekFrom};

const VERSION: u32 = 16;
/// Far more than any real program has.
const MAX_ENTRIES: u16 = 1000;
const MAX_VERSION: u32 = 1 << 20;
/// What the server accepts.
const MAX_NAME: usize = 255;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..)?.first_chunk().copied()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..)?.first_chunk().copied()?))
}

fn read(file: &mut (impl Read + Seek), at: u64, length: usize) -> Option<Vec<u8>> {
    let mut bytes = vec![0; length];
    file.seek(SeekFrom::Start(at)).ok()?;
    file.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

/// Where a part of the running program is in its file.
struct Section {
    start: u32,
    length: u32,
    in_file: u32,
}

struct Program<'a, F> {
    file: &'a mut F,
    sections: Vec<Section>,
    /// Where the resources start in the file.
    resources: u64,
}

pub fn original_name(file: &mut (impl Read + Seek)) -> Option<String> {
    let mut program = Program::open(file)?;
    let kind = program
        .entries(0)?
        .into_iter()
        .find(|(name, _)| *name == VERSION)?;
    let names = program.entries(folder(kind.1)?)?;
    for (_, languages) in names {
        for (_, data) in program.entries(folder(languages)?)? {
            if let Some(name) = program
                .data(data)
                .and_then(|version| name_in_version(&version))
            {
                return Some(name);
            }
        }
    }
    None
}

/// The place of a folder of resources, marked by the highest bit.
fn folder(place: u32) -> Option<u32> {
    (place >> 31 == 1).then_some(place & 0x7fff_ffff)
}

impl<'a, F: Read + Seek> Program<'a, F> {
    fn open(file: &'a mut F) -> Option<Self> {
        let start = read(file, 0, 64)?;
        if !start.starts_with(b"MZ") {
            return None;
        }
        let header = u64::from(u32_at(&start, 0x3c)?);
        let common = read(file, header, 24)?;
        if !common.starts_with(b"PE\0\0") {
            return None;
        }
        let count = u16_at(&common, 6)?;
        let optional_length = u16_at(&common, 20)?;
        let optional = read(file, header + 24, optional_length.into())?;
        let directories = match u16_at(&optional, 0)? {
            0x10b => 96,
            0x20b => 112,
            _ => return None,
        };
        // The third one is for resources.
        let resources = u32_at(&optional, directories + 2 * 8)?;
        let table = header + 24 + u64::from(optional_length);
        let table = read(file, table, usize::from(count) * 40)?;
        let sections = table
            .chunks(40)
            .map(|section| {
                Some(Section {
                    start: u32_at(section, 12)?,
                    length: u32_at(section, 16)?,
                    in_file: u32_at(section, 20)?,
                })
            })
            .collect::<Option<_>>()?;
        let mut program = Self {
            file,
            sections,
            resources: 0,
        };
        program.resources = program.place(resources)?;
        Some(program)
    }

    fn place(&self, address: u32) -> Option<u64> {
        self.sections.iter().find_map(|section| {
            let inside = address.checked_sub(section.start)?;
            (inside < section.length).then(|| u64::from(section.in_file) + u64::from(inside))
        })
    }

    /// The number and place of everything in a folder. Those with a name instead
    /// have a number of 2^31 or more.
    fn entries(&mut self, folder: u32) -> Option<Vec<(u32, u32)>> {
        let at = self.resources + u64::from(folder);
        let header = read(self.file, at, 16)?;
        let count = u16_at(&header, 12)?.checked_add(u16_at(&header, 14)?)?;
        let entries = read(self.file, at + 16, usize::from(count.min(MAX_ENTRIES)) * 8)?;
        entries
            .chunks(8)
            .map(|entry| Some((u32_at(entry, 0)?, u32_at(entry, 4)?)))
            .collect()
    }

    fn data(&mut self, place: u32) -> Option<Vec<u8>> {
        let entry = read(self.file, self.resources + u64::from(place), 8)?;
        let (address, length) = (u32_at(&entry, 0)?, u32_at(&entry, 4)?);
        let at = self.place(address)?;
        read(self.file, at, length.min(MAX_VERSION) as usize)
    }
}

/// Version information is made of blocks, which hold a value and more blocks.
struct Block<'a> {
    key: String,
    value: &'a [u8],
    inside: &'a [u8],
}

/// Reads the block at the start, and returns it with what comes after it.
fn block(bytes: &[u8]) -> Option<(Block<'_>, &[u8])> {
    let length = usize::from(u16_at(bytes, 0)?);
    let value_length = usize::from(u16_at(bytes, 2)?);
    let is_text = u16_at(bytes, 4)? == 1;
    if length < 6 {
        return None;
    }
    // The last block can claim a little more than there is.
    let whole = &bytes[..length.min(bytes.len())];
    let (key, key_length) = text(whole.get(6..)?);
    let value_at = (6 + key_length).next_multiple_of(4).min(whole.len());
    let value_length = if is_text {
        value_length * 2
    } else {
        value_length
    };
    let value_end = (value_at + value_length).min(whole.len());
    let inside_at = value_end.next_multiple_of(4).min(whole.len());
    let rest = bytes.get(length.next_multiple_of(4)..).unwrap_or_default();
    let block = Block {
        key,
        value: &whole[value_at..value_end],
        inside: &whole[inside_at..],
    };
    Some((block, rest))
}

fn blocks(mut bytes: &[u8]) -> impl Iterator<Item = Block<'_>> {
    std::iter::from_fn(move || {
        let (block, rest) = block(bytes)?;
        bytes = rest;
        Some(block)
    })
}

/// Text up to a zero, and how many bytes it took with that zero.
fn text(bytes: &[u8]) -> (String, usize) {
    let units: Vec<u16> = bytes
        .as_chunks()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();
    (
        String::from_utf16_lossy(&units),
        ((units.len() + 1) * 2).min(bytes.len()),
    )
}

fn name_in_version(version: &[u8]) -> Option<String> {
    let (version, _) = block(version)?;
    let mut names = vec![];
    let mut preferred = vec![];
    for part in blocks(version.inside) {
        if part.key == "StringFileInfo" {
            for table in blocks(part.inside) {
                let name = blocks(table.inside)
                    .find(|entry| entry.key.eq_ignore_ascii_case("OriginalFilename"));
                if let Some(entry) = name {
                    let name = text(entry.value).0.trim().to_owned();
                    names.push((table.key.to_lowercase(), name));
                }
            }
        } else if part.key == "VarFileInfo" {
            for entry in blocks(part.inside).filter(|entry| entry.key == "Translation") {
                preferred.extend(entry.value.as_chunks::<4>().0.iter().filter_map(|pair| {
                    Some(format!("{:04x}{:04x}", u16_at(pair, 0)?, u16_at(pair, 2)?))
                }));
            }
        }
    }
    // Windows shows the first language that the program lists.
    let listed = preferred
        .iter()
        .find_map(|language| names.iter().find(|(key, _)| key == language));
    let name = &listed.or(names.first())?.1;
    (!name.is_empty()).then(|| name.chars().take(MAX_NAME).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn units(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn pad(bytes: &mut Vec<u8>) {
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }

    fn make(key: &str, value: &[u8], is_text: bool, inside: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0; 6];
        bytes.extend(units(key));
        pad(&mut bytes);
        bytes.extend(value);
        for block in inside {
            pad(&mut bytes);
            bytes.extend(block);
        }
        let length = bytes.len() as u16;
        let value_length = value.len() as u16 / if is_text { 2 } else { 1 };
        bytes[..2].copy_from_slice(&length.to_le_bytes());
        bytes[2..4].copy_from_slice(&value_length.to_le_bytes());
        bytes[4] = is_text.into();
        bytes
    }

    fn version(names: &[(&str, &str)], listed: &[[u16; 2]]) -> Vec<u8> {
        let tables: Vec<_> = names
            .iter()
            .map(|(language, name)| {
                let entries = [
                    make("CompanyName", &units("Somebody"), true, &[]),
                    make("OriginalFilename", &units(name), true, &[]),
                ];
                make(language, &[], true, &entries)
            })
            .collect();
        let listed: Vec<u8> = listed
            .iter()
            .flatten()
            .flat_map(|n| n.to_le_bytes())
            .collect();
        make(
            "VS_VERSION_INFO",
            &[7; 52],
            false,
            &[
                make("StringFileInfo", &[], true, &tables),
                make(
                    "VarFileInfo",
                    &[],
                    true,
                    &[make("Translation", &listed, false, &[])],
                ),
            ],
        )
    }

    /// The smallest file that Windows would call a program with this version.
    fn program(version: &[u8]) -> Vec<u8> {
        const RESOURCES: u32 = 0x2000;
        let mut bytes = vec![0; 0x400];
        let mut put = |at: usize, value: &[u8]| bytes[at..at + value.len()].copy_from_slice(value);
        put(0, b"MZ");
        put(0x3c, &0x40u32.to_le_bytes());
        put(0x40, b"PE\0\0");
        put(0x46, &1u16.to_le_bytes());
        put(0x54, &240u16.to_le_bytes());
        put(0x58, &0x20bu16.to_le_bytes());
        put(0x58 + 112 + 16, &RESOURCES.to_le_bytes());
        let section = 0x58 + 240;
        put(section + 12, &RESOURCES.to_le_bytes());
        put(section + 16, &0x4000u32.to_le_bytes());
        put(section + 20, &0x200u32.to_le_bytes());
        // Three folders with one entry each, and then the data.
        for (at, name, next) in [
            (0, VERSION, 0x8000_0020u32),
            (0x20, 1, 0x8000_0040),
            (0x40, 1033, 0x60),
        ] {
            put(0x200 + at + 14, &1u16.to_le_bytes());
            put(0x200 + at + 16, &name.to_le_bytes());
            put(0x200 + at + 20, &next.to_le_bytes());
        }
        put(0x260, &(RESOURCES + 0x200).to_le_bytes());
        put(0x264, &(version.len() as u32).to_le_bytes());
        bytes.extend(version);
        bytes
    }

    #[test]
    fn finds_the_name_in_the_listed_language() {
        let names = [("040704b0", "Eins.exe"), ("040904B0", "One.exe")];
        for (listed, expected) in [
            (&[[0x409, 0x4b0]][..], "One.exe"),
            (&[[0x407, 0x4b0]], "Eins.exe"),
            (&[], "Eins.exe"),
        ] {
            let file = program(&version(&names, listed));
            let name = original_name(&mut Cursor::new(file));
            assert_eq!(name.as_deref(), Some(expected));
        }
        let none = program(&version(&[], &[[0x409, 0x4b0]]));
        assert_eq!(original_name(&mut Cursor::new(none)), None);
    }

    #[test]
    fn survives_damaged_files() {
        let good = program(&version(&[("040904b0", "One.exe")], &[[0x409, 0x4b0]]));
        for length in 0..good.len() {
            original_name(&mut Cursor::new(&good[..length]));
        }
        for at in 0..good.len() {
            for value in [0, 1, 0x7f, 0x80, 0xff] {
                let mut bad = good.clone();
                bad[at] = value;
                original_name(&mut Cursor::new(bad));
            }
        }
    }
}
