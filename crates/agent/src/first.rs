//! Finds the website that a connection is for in the first bytes that a program sends.
//!
//! These bytes come from any program on the computer, so nothing here trusts them.

use proto::web;

/// What the first bytes tell.
#[derive(Debug, PartialEq, Eq)]
pub enum First {
    /// Not enough yet.
    More,
    /// The website's name or address, as [`web::host`] writes it.
    Host {
        name: String,
        /// Whether a proxy is asked to go there, so the connection itself leads
        /// somewhere else.
        proxied: bool,
    },
    /// This is how one talks to websites, but it does not say which one.
    Unnamed,
    /// Something else.
    Other,
}

/// `last` says that nothing more will come.
pub fn read(bytes: &[u8], last: bool) -> First {
    const TLS_HANDSHAKE: u8 = 22;
    let found = match bytes.first() {
        None => First::More,
        Some(&TLS_HANDSHAKE) => hello(bytes),
        Some(_) => http(bytes),
    };
    if last && found == First::More {
        return First::Unnamed;
    }
    found
}

fn named(host: &str, proxied: bool) -> First {
    match web::host(host) {
        Some(name) => First::Host { name, proxied },
        None => First::Unnamed,
    }
}

/// Splits `example.com:443` or `[::1]:443`. The port may be missing.
pub fn split_port(place: &str) -> (&str, Option<u16>) {
    match place.rsplit_once(':') {
        // Without brackets, more colons mean an IPv6 address and no port.
        Some((host, port)) if !host.contains(':') || host.ends_with(']') => {
            (host, port.parse().ok())
        }
        _ => (place, None),
    }
}

/// Splits off the host and the port of a web address, up to the path.
pub fn place(address: &str) -> Option<(&str, u16)> {
    let (scheme, rest) = address.split_once("://")?;
    let usual = match scheme.to_ascii_lowercase().as_str() {
        "http" | "ws" => 80,
        "https" | "wss" => 443,
        _ => return None,
    };
    let rest = rest.split(['/', '?', '#']).next()?;
    let (host, port) = split_port(rest.rsplit('@').next()?);
    Some((host, port.unwrap_or(usual)))
}

fn http(bytes: &[u8]) -> First {
    const LONGEST_METHOD: usize = 20;
    let method = bytes
        .iter()
        .take_while(|byte| byte.is_ascii_uppercase())
        .count();
    let after = match bytes.get(method) {
        None if method <= LONGEST_METHOD => return First::More,
        Some(b' ') if (1..=LONGEST_METHOD).contains(&method) => &bytes[method + 1..],
        _ => return First::Other,
    };
    let mut lines = after.split_inclusive(|byte| *byte == b'\n');
    let mut next = || {
        let line = lines.next()?.strip_suffix(b"\n")?;
        Some(line.strip_suffix(b"\r").unwrap_or(line))
    };
    let Some(first) = next() else {
        return First::More;
    };
    let first = String::from_utf8_lossy(first);
    let Some((target, version)) = first.rsplit_once(' ') else {
        return First::Other;
    };
    if !version.starts_with("HTTP/") {
        return First::Other;
    }
    // Both of these go to a proxy.
    if bytes.starts_with(b"CONNECT ") {
        return named(split_port(target).0, true);
    }
    if let Some((host, _)) = place(target) {
        return named(host, true);
    }
    while let Some(line) = next() {
        if line.is_empty() {
            return First::Unnamed;
        }
        let line = String::from_utf8_lossy(line);
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            return named(split_port(value.trim()).0, false);
        }
    }
    First::More
}

/// Takes pieces off the front. `None` means that there is not enough.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    /// A number of so many bytes.
    pub fn number(&mut self, bytes: usize) -> Option<usize> {
        let all = self.take(bytes)?.iter();
        Some(all.fold(0, |number, byte| number << 8 | usize::from(*byte)))
    }

    /// A piece that starts with its length, which takes so many bytes.
    pub fn piece(&mut self, bytes: usize) -> Option<Reader<'a>> {
        let length = self.number(bytes)?;
        self.take(length).map(Reader)
    }
}

/// The start of an encrypted connection (TLS). The message can be spread over several
/// records, and browsers do that on purpose.
fn hello(bytes: &[u8]) -> First {
    let mut message = vec![];
    let mut records = Reader(bytes);
    while let Some(head) = records.take(3) {
        if head[..2] != [22, 3] {
            return First::Other;
        }
        let Some(length) = records.number(2) else {
            break;
        };
        // Part of a record is as good as a short one.
        let part = length.min(records.0.len());
        message.extend_from_slice(records.take(part).unwrap_or_default());
        if part < length {
            break;
        }
    }
    hello_message(&message)
}

/// The same without records, as far as there is any of it.
pub fn hello_message(message: &[u8]) -> First {
    const CLIENT_HELLO: u8 = 1;
    if message.first().is_some_and(|kind| *kind != CLIENT_HELLO) {
        return First::Other;
    }
    let mut all = Reader(message);
    let Some(length) = all.take(1).and_then(|_| all.number(3)) else {
        return First::More;
    };
    let is_complete = all.0.len() >= length;
    let body = Reader(&all.0[..length.min(all.0.len())]);
    match server_name(body) {
        Some(name) => named(&String::from_utf8_lossy(name), false),
        None if is_complete => First::Unnamed,
        None => First::More,
    }
}

/// The name in the message, as far as the message goes.
fn server_name(mut body: Reader<'_>) -> Option<&[u8]> {
    const SERVER_NAME: usize = 0;
    const HOST_NAME: usize = 0;
    body.take(2 + 32)?; // version and random number
    body.piece(1)?; // session
    body.piece(2)?; // ciphers
    body.piece(1)?; // compression
    body.take(2)?; // length of all extensions
    loop {
        let kind = body.number(2)?;
        let mut extension = body.piece(2)?;
        if kind != SERVER_NAME {
            continue;
        }
        let mut names = extension.piece(2)?;
        loop {
            let kind = names.number(1)?;
            let name = names.piece(2)?;
            if kind == HOST_NAME {
                return Some(name.0);
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn long(bytes: &[u8]) -> Vec<u8> {
        [&(bytes.len() as u16).to_be_bytes()[..], bytes].concat()
    }

    /// The message by itself, without records.
    pub fn message(name: Option<&str>) -> Vec<u8> {
        let mut extensions = [&[0x0A, 0x0A][..], &long(&[1; 1500])].concat();
        if let Some(name) = name {
            let entry = [&[0][..], &long(name.as_bytes())].concat();
            extensions.extend([&[0, 0][..], &long(&long(&entry))].concat());
        }
        extensions.extend([&[0, 43][..], &long(&[2, 3, 4])].concat());
        let body = [
            &[3, 3][..],
            &[7; 32],
            &[4, 1, 2, 3, 4],
            &long(&[0x13, 1]),
            &[1, 0],
            &long(&extensions),
        ]
        .concat();
        let length = (body.len() as u32).to_be_bytes();
        [&[1][..], &length[1..], &body].concat()
    }

    fn records(message: &[u8], size: usize) -> Vec<u8> {
        let record = |part: &[u8]| [&[22, 3, 1][..], &long(part)].concat();
        message.chunks(size).flat_map(record).collect()
    }

    fn host(name: &str, proxied: bool) -> First {
        let name = name.into();
        First::Host { name, proxied }
    }

    #[test]
    fn encrypted_connections() {
        let hello = message(Some("Www.Example.com"));
        for size in [1, 7, 500, 9999] {
            let bytes = records(&hello, size);
            assert_eq!(read(&bytes, false), host("www.example.com", false));
            // However it is cut, it never says anything wrong.
            for end in 0..bytes.len() {
                let found = read(&bytes[..end], false);
                assert!(
                    found == First::More || found == host("www.example.com", false),
                    "{end}: {found:?}"
                );
                assert_ne!(read(&bytes[..end], true), First::More);
            }
            assert_eq!(read(&bytes[..12], false), First::More);
        }
        assert_eq!(read(&records(&message(None), 900), false), First::Unnamed);
        let odd = records(&message(Some("a b")), 900);
        assert_eq!(read(&odd, false), First::Unnamed);
        // Another message, another version, and lengths that lie.
        assert_eq!(read(&[22, 3, 3, 0, 1, 2], false), First::Other);
        assert_eq!(read(&[22, 9, 3, 0, 1, 1], false), First::Other);
        let mut lying = records(&hello, 9999);
        for at in 5..lying.len().min(80) {
            let before = lying[at];
            lying[at] = 0xFF;
            read(&lying, false);
            read(&lying, true);
            lying[at] = before;
        }
    }

    #[test]
    fn plain_requests() {
        let ask = |text: &str| read(text.as_bytes(), false);
        let get = "GET /a?b=http://c.com/ HTTP/1.1\r\nAccept: */*\r\nhOst:  A.com:8080\r\n\r\n";
        assert_eq!(ask(get), host("a.com", false));
        for end in 0..get.len() - 4 {
            assert_eq!(ask(&get[..end]), First::More, "{end}");
        }
        let six = "GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n";
        assert_eq!(ask(six), host("2001:db8::1", false));
        assert_eq!(ask("GET / HTTP/1.0\r\n\r\n"), First::Unnamed);
        assert_eq!(ask("GET / HTTP/1.1\nHost: a.com\n\n"), host("a.com", false));
        let connect = "CONNECT a.com:443 HTTP/1.1\r\nHost: b.com\r\n\r\n";
        assert_eq!(ask(connect), host("a.com", true));
        let through = "POST http://me@a.com/x HTTP/1.1\r\nHost: b.com\r\n\r\n";
        assert_eq!(ask(through), host("a.com", true));
        assert_eq!(ask("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), First::Unnamed);
        for other in [
            "EHLO a.com\r\n",
            "SSH-2.0-OpenSSH_9\r\n",
            "USER\r\n",
            "get / HTTP/1.1\r\n",
            "\0\0\0\x54",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        ] {
            assert_eq!(ask(other), First::Other, "{other}");
        }
    }

    #[test]
    fn hosts_and_ports() {
        assert_eq!(split_port("a.com"), ("a.com", None));
        assert_eq!(split_port("a.com:81"), ("a.com", Some(81)));
        assert_eq!(split_port("::1"), ("::1", None));
        assert_eq!(split_port("[::1]:81"), ("[::1]", Some(81)));
        assert_eq!(split_port("[::1]"), ("[::1]", None));
        assert_eq!(place("https://a.com/b:9"), Some(("a.com", 443)));
        assert_eq!(place("HTTP://10.0.2.2:81"), Some(("10.0.2.2", 81)));
        assert_eq!(place("/a"), None);
    }
}
