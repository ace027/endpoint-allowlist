//! Finds the website that an HTTP/3 connection is for in the first packets that a
//! program sends.
//!
//! QUIC encrypts these packets too, but with a key that anyone can work out from the
//! packet itself (RFC 9001, section 5.2). They come from any program on the computer,
//! so nothing here trusts them.

use aws_lc_rs::{
    aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey, quic},
    hkdf::{HKDF_SHA256, KeyType, Prk, Salt},
};
use driver_abi::VISIT_PACKET_HEADER;

use crate::first::{self, First, Reader};

/// The most that a message can be to get read. The usual size is below 2,000 bytes.
const LONGEST_MESSAGE: usize = 65_536;

/// What sets the versions of QUIC apart.
struct Version {
    number: usize,
    salt: [u8; 20],
    labels: [&'static str; 3],
    /// The packet type for the start of a connection, and the one for an answer that
    /// asks to start again.
    initial: u8,
    retry: u8,
}

const VERSIONS: [Version; 2] = [
    Version {
        number: 1,
        salt: [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ],
        labels: ["quic key", "quic iv", "quic hp"],
        initial: 0,
        retry: 3,
    },
    // RFC 9369
    Version {
        number: 0x6b33_43cf,
        salt: [
            0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
            0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
        ],
        labels: ["quicv2 key", "quicv2 iv", "quicv2 hp"],
        initial: 1,
        retry: 0,
    },
];

/// Reads packets as the driver writes them down. `last` says that nothing more will
/// come.
pub fn read(sent: &[u8], last: bool) -> First {
    let mut message = Pieces::default();
    let mut first_id = None;
    let mut sent = Reader(sent);
    while let Some(length) = sent.take(VISIT_PACKET_HEADER) {
        let length = usize::from_le_bytes(length.try_into().unwrap());
        let part = length.min(sent.0.len());
        let mut packets = Reader(sent.take(part).unwrap_or_default());
        while let Some(packet) = Packet::read(&mut packets) {
            let first_id = *first_id.get_or_insert(packet.id);
            // The key stays the same when the server picks another name for the
            // connection, but not when it asked to start again.
            let open = |id| packet.open(id);
            if let Some(frames) = open(first_id).or_else(|| open(packet.id)) {
                message.add(&frames);
            }
        }
    }
    if first_id.is_none() {
        // Another version, or something else that uses this port.
        return First::Unnamed;
    }
    match first::hello_message(&message.start()) {
        First::More if last => First::Unnamed,
        found => found,
    }
}

/// One packet of the kind that starts a connection.
struct Packet<'a> {
    version: &'static Version,
    /// The connection's name.
    id: &'a [u8],
    all: &'a [u8],
    /// Where the encrypted part starts, packet number included.
    header: usize,
}

impl<'a> Packet<'a> {
    /// Takes the next such packet off the front, and leaves out others before it.
    fn read(from: &mut Reader<'a>) -> Option<Self> {
        const LONG_HEADER: u8 = 0x80;
        const LONGEST_ID: usize = 20;
        loop {
            let start = from.0;
            let first = from.number(1)? as u8;
            if first & LONG_HEADER == 0 {
                return None;
            }
            let number = from.number(4)?;
            let version = VERSIONS.iter().find(|version| version.number == number)?;
            let id = from.piece(1)?.0;
            if id.len() > LONGEST_ID {
                return None;
            }
            from.piece(1)?; // the sender's own name for the connection
            let kind = first >> 4 & 3;
            if kind == version.retry {
                return None;
            }
            if kind == version.initial {
                let token = number_in(from)?;
                from.take(token)?;
            }
            let length = number_in(from)?;
            let header = start.len() - from.0.len();
            from.take(length)?;
            if kind == version.initial {
                return Some(Self {
                    version,
                    id,
                    all: &start[..header + length],
                    header,
                });
            }
        }
    }

    /// The contents, if the key for this connection name fits.
    fn open(&self, id: &[u8]) -> Option<Vec<u8>> {
        /// The sample starts as if the packet number had this length.
        const LONGEST_NUMBER: usize = 4;
        let keys = Keys::new(self.version, id)?;
        let sample = self.header + LONGEST_NUMBER;
        let sample = self.all.get(sample..sample + 16)?;
        let mask = keys.header.new_mask(sample).ok()?;
        let mut header = self.all[..self.header].to_vec();
        header[0] ^= mask[0] & 0x0F;
        let length = usize::from(header[0] & 3) + 1;
        let (number, body) = self.all[self.header..].split_at_checked(length)?;
        header.extend(
            number
                .iter()
                .zip(&mask[1..])
                .map(|(byte, mask)| byte ^ mask),
        );
        let mut nonce = keys.nonce;
        for (byte, number) in nonce.iter_mut().rev().zip(header.iter().rev().take(length)) {
            *byte ^= number;
        }
        let mut body = body.to_vec();
        let nonce = Nonce::assume_unique_for_key(nonce);
        let length = keys
            .body
            .open_in_place(nonce, Aad::from(&header), &mut body)
            .ok()?
            .len();
        body.truncate(length);
        Some(body)
    }
}

/// The keys for what the program sends at the start.
struct Keys {
    body: LessSafeKey,
    nonce: [u8; 12],
    header: quic::HeaderProtectionKey,
}

struct Length(usize);

impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand<const N: usize>(secret: &Prk, label: &str) -> Option<[u8; N]> {
    let label = format!("tls13 {label}");
    let info = [&[0, N as u8, label.len() as u8], label.as_bytes(), &[0]];
    let mut key = [0; N];
    secret.expand(&info, Length(N)).ok()?.fill(&mut key).ok()?;
    Some(key)
}

fn secrets(version: &Version, id: &[u8]) -> Option<([u8; 16], [u8; 12], [u8; 16])> {
    let secret = Salt::new(HKDF_SHA256, &version.salt).extract(id);
    let secret: [u8; 32] = expand(&secret, "client in")?;
    let secret = Prk::new_less_safe(HKDF_SHA256, &secret);
    let [key, nonce, header] = version.labels;
    Some((
        expand(&secret, key)?,
        expand(&secret, nonce)?,
        expand(&secret, header)?,
    ))
}

impl Keys {
    fn new(version: &Version, id: &[u8]) -> Option<Self> {
        let (key, nonce, header) = secrets(version, id)?;
        Some(Self {
            body: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).ok()?),
            nonce,
            header: quic::HeaderProtectionKey::new(&quic::AES_128, &header).ok()?,
        })
    }
}

/// A number that says in its first two bits how long it is.
fn number_in(from: &mut Reader<'_>) -> Option<usize> {
    let bytes = 1 << (from.0.first()? >> 6);
    Some(from.number(bytes)? & (usize::MAX >> (66 - bytes * 8)))
}

/// Parts of a message, which browsers send in any order.
#[derive(Default)]
struct Pieces(Vec<(usize, Vec<u8>)>);

impl Pieces {
    /// Keeps the parts of the message among the contents of a packet.
    fn add(&mut self, frames: &[u8]) {
        let mut frames = Reader(frames);
        while self.add_next(&mut frames).is_some() {}
    }

    fn add_next(&mut self, frames: &mut Reader<'_>) -> Option<()> {
        const PADDING: usize = 0;
        const PING: usize = 1;
        const ACK: usize = 2;
        const ACK_WITH_COUNTS: usize = 3;
        const CRYPTO: usize = 6;
        match number_in(frames)? {
            PADDING | PING => {}
            kind @ (ACK | ACK_WITH_COUNTS) => {
                number_in(frames)?; // the newest packet
                number_in(frames)?; // delay
                let ranges = number_in(frames)?;
                number_in(frames)?; // the first range
                for _ in 0..ranges {
                    number_in(frames)?;
                    number_in(frames)?;
                }
                if kind == ACK_WITH_COUNTS {
                    for _ in 0..3 {
                        number_in(frames)?;
                    }
                }
            }
            CRYPTO => {
                let start = number_in(frames)?;
                let length = number_in(frames)?;
                let part = frames.take(length)?;
                if start < LONGEST_MESSAGE {
                    self.0.push((start, part.to_vec()));
                }
            }
            _ => return None,
        }
        Some(())
    }

    /// The message up to the first gap.
    fn start(mut self) -> Vec<u8> {
        self.0.sort();
        let mut message = vec![];
        for (start, part) in self.0 {
            let Some(known) = message.len().checked_sub(start) else {
                break;
            };
            message.extend_from_slice(part.get(known..).unwrap_or_default());
        }
        message
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    fn number(value: usize) -> [u8; 4] {
        (value as u32 | 0x8000_0000).to_be_bytes()
    }

    fn crypto(message: &[u8], start: usize, end: usize) -> Vec<u8> {
        let part = &message[start..end];
        [&[6][..], &number(start), &number(part.len()), part].concat()
    }

    /// Encrypts a packet with the key for `key_id`.
    fn packet(version: &Version, id: &[u8], key_id: &[u8], count: u8, frames: &[u8]) -> Vec<u8> {
        let keys = Keys::new(version, key_id).unwrap();
        let mut all = vec![0xC0 | version.initial << 4 | 1];
        all.extend((version.number as u32).to_be_bytes());
        all.extend([&[id.len() as u8][..], id, &[2, 9, 9], &[3, 1, 2, 3]].concat());
        all.extend(number(2 + frames.len() + 16));
        let header = all.len();
        all.extend([0, count]);
        let mut nonce = keys.nonce;
        nonce[11] ^= count;
        let mut body = frames.to_vec();
        let nonce = Nonce::assume_unique_for_key(nonce);
        keys.body
            .seal_in_place_append_tag(nonce, Aad::from(&all), &mut body)
            .unwrap();
        all.extend(body);
        let mask = keys.header.new_mask(&all[header + 4..header + 20]).unwrap();
        all[0] ^= mask[0] & 0x0F;
        all[header] ^= mask[1];
        all[header + 1] ^= mask[2];
        all
    }

    fn sent(packets: &[&[u8]]) -> Vec<u8> {
        let framed = packets.iter().map(|packet| {
            let length = (packet.len() as u64).to_le_bytes();
            [&length[..], packet].concat()
        });
        framed.collect::<Vec<_>>().concat()
    }

    fn found() -> First {
        First::Host {
            name: "www.example.com".into(),
            proxied: false,
        }
    }

    /// The keys that the standards give as examples.
    #[test]
    fn keys() {
        for (version, expected) in VERSIONS.iter().zip([
            [
                "1f369613dd76d5467730efcbe3b1a22d",
                "fa044b2f42a3fd3b46fb255c",
                "9f50449e04a0e810283a1e9933adedd2",
            ],
            [
                "8b1a0bc121284290a29e0971b5cd045d",
                "91f73e2351d8fa91660e909f",
                "45b95e15235d6f45a6b19cbcb0294ba9",
            ],
        ]) {
            let (key, nonce, header) = secrets(version, &ID).unwrap();
            let all = [hex::encode(key), hex::encode(nonce), hex::encode(header)];
            assert_eq!(all, expected);
        }
    }

    #[test]
    fn names() {
        let hello = first::tests::message(Some("Www.Example.com"));
        let half = hello.len() / 2;
        for version in &VERSIONS {
            // In any order, between other things, and twice.
            let one = [
                &[1, 0, 0][..],
                &crypto(&hello, half, half + 100),
                &[2, 5, 0, 1, 0, 2, 2],
                &crypto(&hello, 0, half + 9),
                &[0; 50],
            ]
            .concat();
            let two = crypto(&hello, half + 50, hello.len());
            let one = packet(version, &ID, &ID, 0, &one);
            let two = packet(version, &ID, &ID, 1, &two);
            for order in [[&one[..], &two], [&two, &one]] {
                assert_eq!(read(&sent(&order[..1]), false), First::More);
                assert_eq!(read(&sent(&order[..1]), true), First::Unnamed);
                assert_eq!(read(&sent(&order), false), found());
            }
            // Both in one packet, with other data in front and behind.
            let mut early = one.clone();
            early[0] = 0xC0 | (version.initial + 1) << 4;
            // That kind has no token, so its length comes where the token was.
            let place = 5 + 1 + ID.len() + 3;
            early.splice(place..place + 8, number(one.len() - place - 8));
            let both = [&early[..], &one, &two, &[0; 30]].concat();
            assert_eq!(read(&sent(&[&both]), false), found());
            // The server has named the connection anew, with and without a new key.
            for key in [&ID[..], &[5; 4]] {
                let two = crypto(&hello, half + 50, hello.len());
                let two = packet(version, &[5; 4], key, 1, &two);
                assert_eq!(read(&sent(&[&one, &two]), false), found());
            }
            // A changed byte anywhere, or an early end, is never a wrong name.
            let all = sent(&[&one, &two]);
            for at in (0..all.len()).step_by(3) {
                let mut changed = all.clone();
                changed[at] ^= 0x41;
                for found_now in [read(&changed, false), read(&all[..at], false)] {
                    let fine = [First::More, First::Unnamed, found()];
                    assert!(fine.contains(&found_now), "{at}: {found_now:?}");
                }
            }
        }
        let without = first::tests::message(None);
        let one = packet(
            &VERSIONS[0],
            &ID,
            &ID,
            0,
            &crypto(&without, 0, without.len()),
        );
        assert_eq!(read(&sent(&[&one]), false), First::Unnamed);
        assert_eq!(
            read(&sent(&[&[0xC0, 1, 2, 3, 4, 0, 0]]), false),
            First::Unnamed
        );
        assert_eq!(read(&[], false), First::Unnamed);
    }

    #[test]
    fn numbers() {
        // Also from the standard.
        for (bytes, expected) in [
            ("c2197c5eff14e88c", 151_288_809_941_952_652),
            ("9d7f3e7d", 494_878_333),
            ("7bbd", 15_293),
            ("25", 37),
        ] {
            let bytes = hex::decode(bytes).unwrap();
            assert_eq!(number_in(&mut Reader(&bytes)), Some(expected));
        }
    }
}
