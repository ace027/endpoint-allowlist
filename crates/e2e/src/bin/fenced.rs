//! A program for the tests of fences and of storage, network and web rules. It tries one thing and
//! exits with 0 if that worked or 5 if Windows refused it.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    let mut arguments: Vec<String> = std::env::args().skip(1).collect();
    // `when FILE` in front makes it wait for a file first.
    if arguments[0] == "when" {
        while !std::path::Path::new(&arguments[1]).exists() {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        arguments.drain(..2);
    }
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let code = match windows::attempt(&arguments) {
        Ok(code) => code,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => 5,
        Err(error) => {
            eprintln!("{arguments:?}: {error}");
            1
        }
    };
    std::process::ExitCode::from(code)
}

#[cfg(windows)]
mod windows {
    use std::{
        fs,
        io::{Error, ErrorKind, Read, Result, Write},
        net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
        os::windows::{
            fs::OpenOptionsExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        process::Command,
        ptr::{null, null_mut},
        time::{Duration, Instant},
    };

    use windows_sys::Win32::{
        Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE},
        Security::{
            ImpersonateLoggedOnUser, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT,
            LogonUserW,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_SHARE_READ,
            FileIdType, GetFileInformationByHandle, OpenFileById,
        },
        System::{
            LibraryLoader::LoadLibraryW,
            Registry::{HKEY_CURRENT_USER, REG_SZ, RegSetKeyValueW},
            RemoteDesktop::ProcessIdToSessionId,
            Threading::{
                CreateProcessW, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
                InitializeProcThreadAttributeList, OpenProcess,
                PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, PROCESS_CREATE_PROCESS, PROCESS_INFORMATION,
                PROCESS_TERMINATE, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
                WaitForSingleObject,
            },
        },
        UI::WindowsAndMessaging::FindWindowW,
    };

    /// Access forbidden.
    const WSAEACCES: i32 = 10013;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    fn check(done: bool) -> Result<()> {
        if done {
            Ok(())
        } else {
            Err(Error::last_os_error())
        }
    }

    fn open(process: &str, access: u32) -> Result<OwnedHandle> {
        // SAFETY: the handle is owned from here on.
        unsafe {
            let handle = OpenProcess(access, 0, process.parse().unwrap());
            check(!handle.is_null())?;
            Ok(OwnedHandle::from_raw_handle(handle))
        }
    }

    pub fn attempt(arguments: &[&str]) -> Result<u8> {
        match *arguments {
            ["read", path] => fs::read(path).map(drop)?,
            ["time", path] => {
                let started = Instant::now();
                for _ in 0..1000 {
                    fs::read(path)?;
                }
                println!("{:.0}", started.elapsed().as_secs_f32() * 1000.0);
            }
            ["read-by-number", path] => {
                // Without any access, so this alone reads nothing.
                let file = fs::OpenOptions::new().access_mode(0).open(path)?;
                // SAFETY: live handles, and a description that knows its size.
                unsafe {
                    let mut about = BY_HANDLE_FILE_INFORMATION::default();
                    check(GetFileInformationByHandle(file.as_raw_handle(), &mut about) != 0)?;
                    let number =
                        i64::from(about.nFileIndexHigh) << 32 | i64::from(about.nFileIndexLow);
                    let name = FILE_ID_DESCRIPTOR {
                        dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
                        Type: FileIdType,
                        Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: number },
                    };
                    let disk = file.as_raw_handle();
                    let handle =
                        OpenFileById(disk, &name, GENERIC_READ, FILE_SHARE_READ, null(), 0);
                    check(handle != INVALID_HANDLE_VALUE)?;
                    CloseHandle(handle);
                }
            }
            ["write", path] => fs::write(path, "changed")?,
            // For what cannot be read to its end, such as a pipe.
            ["open", path] => drop(fs::OpenOptions::new().read(true).write(true).open(path)?),
            ["list", path] => fs::read_dir(path).map(drop)?,
            ["folder", path] => fs::create_dir(path)?,
            // Does the rest as another user, but stays the same process.
            ["as", user, password, ref rest @ ..] => {
                // SAFETY: the texts end in zero, and the token is owned.
                unsafe {
                    let mut token = null_mut();
                    let done = LogonUserW(
                        wide(user).as_ptr(),
                        wide(".").as_ptr(),
                        wide(password).as_ptr(),
                        LOGON32_LOGON_INTERACTIVE,
                        LOGON32_PROVIDER_DEFAULT,
                        &mut token,
                    );
                    if done == 0 {
                        // Not to be taken for a refusal.
                        return Err(Error::other(Error::last_os_error().to_string()));
                    }
                    let token = OwnedHandle::from_raw_handle(token);
                    check(ImpersonateLoggedOnUser(token.as_raw_handle()) != 0)?;
                }
                return attempt(rest);
            }
            ["load", path] => {
                // SAFETY: the name ends in zero. The library stays until the end.
                check(!unsafe { LoadLibraryW(wide(path).as_ptr()) }.is_null())?;
            }
            ["delete", path] => fs::remove_file(path)?,
            ["move", from, to] => fs::rename(from, to)?,
            ["link", from, to] => fs::hard_link(from, to)?,
            ["key", path] => {
                let value = wide("changed");
                // SAFETY: the names end in zero, and the value is as long as
                // stated.
                let status = unsafe {
                    RegSetKeyValueW(
                        HKEY_CURRENT_USER,
                        wide(path).as_ptr(),
                        wide("value").as_ptr(),
                        REG_SZ,
                        value.as_ptr().cast(),
                        size_of_val(&value[..]) as u32,
                    )
                };
                if status != 0 {
                    return Err(Error::from_raw_os_error(status as i32));
                }
            }
            ["connect", address] => {
                let address: SocketAddr = address.parse().unwrap();
                TcpStream::connect_timeout(&address, Duration::from_secs(5)).map(drop)?;
            }
            // Refused unless whoever is there says the same back.
            ["talk", address] => {
                let mut stream = TcpStream::connect(address)?;
                stream.set_read_timeout(Some(Duration::from_secs(30)))?;
                let mut answer = [0; 5];
                let done = stream.write_all(b"hello");
                match done.and_then(|()| stream.read_exact(&mut answer)) {
                    Err(error) if error.kind() == ErrorKind::TimedOut => return Err(error),
                    Err(_) => return Ok(5),
                    Ok(()) => assert_eq!(&answer, b"hello"),
                }
            }
            ["send", address] => {
                let socket = UdpSocket::bind("127.0.0.1:0")?;
                socket.send_to(b"hello", address).map(drop)?;
            }
            // These go to a website, `-` being one without a name. Whether it likes
            // what it gets makes no difference, as long as it answers.
            ["tls", name, address] => return visit(address, &[&hello(name)]),
            ["tls-slow", name, address] => {
                let hello = hello(name);
                let (start, rest) = hello.split_at(30);
                let (middle, end) = rest.split_at(40);
                return visit(address, &[start, middle, end]);
            }
            ["http", name, address] => return visit(address, &[&get(name)]),
            // Tells how many got an answer.
            ["many", count, name, address] => {
                let started = Instant::now();
                let hello = hello(name);
                let answered = std::thread::scope(|scope| {
                    let one = || visit(address, &[&hello]);
                    let count = count.parse().unwrap();
                    let all: Vec<_> = (0..count).map(|_| scope.spawn(one)).collect();
                    let all = all.into_iter().map(|one| one.join().unwrap());
                    all.filter(|code| matches!(code, Ok(0))).count()
                });
                println!("{answered} {}", started.elapsed().as_millis());
            }
            // Asks twice over one connection, the second time once there is a file.
            ["keep", name, address, file] => {
                let mut stream = open_website(address)?;
                stream.write_all(&get(name))?;
                let mut answer = vec![0; 100_000];
                assert_ne!(stream.read(&mut answer)?, 0);
                println!("ready");
                while !std::path::Path::new(file).exists() {
                    std::thread::sleep(Duration::from_millis(100));
                }
                stream.write_all(&get(name))?;
                return Ok(if stream.read(&mut answer)? == 0 { 5 } else { 0 });
            }
            // Asks for a version of QUIC that no server has. It then says which ones
            // it does have.
            ["quic", address] => {
                let mut packet = vec![0xC0, 0x1A, 0x2A, 0x3A, 0x4A, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0];
                packet.resize(1200, 0);
                let socket = UdpSocket::bind("0.0.0.0:0")?;
                socket.connect(address)?;
                socket.set_read_timeout(Some(Duration::from_secs(1)))?;
                for _ in 0..3 {
                    // Refused packets can be an error or just disappear.
                    if socket.send(&packet).is_ok() && socket.recv(&mut [0; 1500]).is_ok() {
                        return Ok(0);
                    }
                }
                return Ok(5);
            }
            // Exits with 5 as well when nobody gets through to it.
            ["listen", address] => {
                let listener = TcpListener::bind(address)?;
                listener.set_nonblocking(true)?;
                let started = Instant::now();
                while let Err(error) = listener.accept() {
                    if error.kind() != ErrorKind::WouldBlock {
                        return Err(error);
                    }
                    if started.elapsed() > Duration::from_secs(5) {
                        return Ok(5);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            // Whether a window with this title comes up on the same screen.
            ["window", title] => {
                let title = wide(title);
                let started = Instant::now();
                // SAFETY: the title ends in zero.
                while unsafe { FindWindowW(null(), title.as_ptr()) }.is_null() {
                    if started.elapsed() > Duration::from_secs(5) {
                        return Ok(5);
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            ["session"] => {
                let mut session = 0;
                // SAFETY: plain numbers.
                check(unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } != 0)?;
                println!("{session}");
            }
            ["start", program, ref rest @ ..] => {
                return Ok(Command::new(program).args(rest).status()?.code().unwrap() as u8);
            }
            ["stop", process] => {
                let process = open(process, PROCESS_TERMINATE)?;
                // SAFETY: a live handle.
                check(unsafe { TerminateProcess(process.as_raw_handle(), 9) } != 0)?;
            }
            // Makes the new program look as if another process had started it.
            ["start-under", parent, line] => return start_under(parent, line),
            _ => panic!("unknown arguments"),
        }
        Ok(0)
    }

    fn open_website(address: &str) -> Result<TcpStream> {
        let address: SocketAddr = address.parse().unwrap();
        let stream = TcpStream::connect_timeout(&address, Duration::from_secs(10))?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        Ok(stream)
    }

    fn visit(address: &str, parts: &[&[u8]]) -> Result<u8> {
        let mut stream = open_website(address)?;
        let mut talk = || {
            for (number, part) in parts.iter().enumerate() {
                if number > 0 {
                    std::thread::sleep(Duration::from_millis(300));
                }
                stream.write_all(part)?;
            }
            stream.read(&mut [0; 100])
        };
        match talk() {
            Ok(0) => Ok(5),
            Ok(_) => Ok(0),
            Err(error) => match error.kind() {
                ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => Ok(5),
                // Seen once instead of a reset. Our conclusion, which Microsoft does not
                // document: the connection is open already, so only this computer can
                // forbid access now, and that is the driver ending it. A test that
                // expects an answer still fails.
                _ if error.raw_os_error() == Some(WSAEACCES) => Ok(5),
                // No answer at all is a mistake somewhere.
                _ => Err(Error::other(error.to_string())),
            },
        }
    }

    fn get(name: &str) -> Vec<u8> {
        format!("GET / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: test\r\n\r\n").into()
    }

    /// The start of an encrypted connection, in TLS 1.3 or 1.2. Our own server closes
    /// connections without a word if they cannot do 1.3.
    fn hello(name: &str) -> Vec<u8> {
        let long = |bytes: &[u8]| [&(bytes.len() as u16).to_be_bytes()[..], bytes].concat();
        let mut extensions = [
            &[0, 10][..],
            &long(&long(&[0, 29, 0, 23])),
            &[0, 11],
            &long(&[1, 0]),
            &[0, 13],
            &long(&long(&[4, 3, 8, 4, 4, 1])),
            &[0, 43],
            &long(&[4, 3, 4, 3, 3]),
            &[0, 51],
            &long(&long(&[&[0, 29][..], &long(&[9; 32])].concat())),
        ]
        .concat();
        if name != "-" {
            let entry = [&[0][..], &long(name.as_bytes())].concat();
            extensions.extend([&[0, 0][..], &long(&long(&entry))].concat());
        }
        let ciphers = [0x13, 1, 0xC0, 0x2B, 0xC0, 0x2F, 0xC0, 0x2C, 0xC0, 0x30];
        let body = [
            &[3, 3][..],
            &[7; 32],
            &[0],
            &long(&ciphers),
            &[1, 0],
            &long(&extensions),
        ]
        .concat();
        let message = [&[1, 0][..], &long(&body)].concat();
        [&[22, 3, 1][..], &long(&message)].concat()
    }

    fn start_under(parent: &str, line: &str) -> Result<u8> {
        let parent = open(parent, PROCESS_CREATE_PROCESS)?;
        let parent = parent.as_raw_handle();
        // SAFETY: the list is as long as Windows asks for, everything in it
        // outlives the call, and both handles that come back are closed.
        unsafe {
            let mut length = 0;
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut length);
            let mut list = vec![0u64; length.div_ceil(8)];
            let list = list.as_mut_ptr().cast();
            check(InitializeProcThreadAttributeList(list, 1, 0, &mut length) != 0)?;
            check(
                UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_PARENT_PROCESS as usize,
                    (&raw const parent).cast(),
                    size_of_val(&parent),
                    null_mut(),
                    null(),
                ) != 0,
            )?;
            let mut startup = STARTUPINFOEXW::default();
            startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            startup.lpAttributeList = list;
            let mut started = PROCESS_INFORMATION::default();
            check(
                CreateProcessW(
                    null(),
                    wide(line).as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    EXTENDED_STARTUPINFO_PRESENT,
                    null(),
                    null(),
                    &startup.StartupInfo,
                    &mut started,
                ) != 0,
            )?;
            WaitForSingleObject(started.hProcess, INFINITE);
            let mut code = 1;
            GetExitCodeProcess(started.hProcess, &mut code);
            CloseHandle(started.hThread);
            CloseHandle(started.hProcess);
            Ok(code as u8)
        }
    }
}
