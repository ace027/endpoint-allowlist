//! Starts programs with administrator rights for people who have none, if a rule says
//! so. Anyone who is signed in can ask, so nothing that they say is taken on trust.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Seek},
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::null_mut,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::Utc;
use proto::{
    elevation::{ElevationRule, MAX_ARGUMENTS, Start, Wanted, choose, is_account},
    fence::Identity,
    policy, random_hex,
    wire::ElevationEvent,
};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::{
    Security::{RevertToSelf, TOKEN_QUERY, TokenSessionId},
    Storage::FileSystem::{
        DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_DELETE_CHILD,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        GetFinalPathNameByHandleW, WRITE_DAC, WRITE_OWNER,
    },
    System::{
        Pipes::ImpersonateNamedPipeClient,
        SystemInformation::GetTickCount64,
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

use super::{
    people::{self, Accounts, Person, information},
    pipe,
    temporary::{self, Plan},
};
use crate::{
    judge::Judge,
    os::{self, Permissions, protect_folder},
    run::{Shared, lock, log},
    state::Agent,
    sync::request_access,
};

const NAME: &str = r"\\.\pipe\EndpointAllowlistRights";
/// Guesses. They keep one person from filling the disk or the memory.
const MAX_RUNNING: usize = 20;
const MAX_COPY: u64 = 2 << 30;
const MAX_REASON: usize = 500;
const ACCESS_DENIED: i32 = 5;

#[derive(Serialize, Deserialize)]
pub struct Question {
    pub program: PathBuf,
    pub arguments: String,
    pub reason: String,
}

#[derive(Default)]
pub struct Rights {
    accounts: Accounts,
    running: AtomicUsize,
}

pub fn ask(question: &Question) -> Result<String> {
    pipe::ask_at(NAME, question)?.context("the agent's service is not running")
}

pub fn serve(shared: &Arc<Shared>) -> Result<()> {
    if let Err(error) = clean_up() {
        log(format!("old elevated programs were not removed: {error:#}"));
    }
    // People who sit at the computer or are connected to its screen may read and write.
    let who = format!(
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;{:#x};;;IU)",
        pipe::READ_AND_WRITE
    );
    pipe::serve_at(shared, NAME, &Permissions::of(&who)?, answer)
}

/// While it lives, this thread is the one who asks.
struct Asker;

impl Asker {
    fn become_them(pipe: &File) -> Result<Self> {
        // SAFETY: a live pipe that has been read from, as Windows wants.
        let done = unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) };
        ensure!(done != 0, io::Error::last_os_error());
        Ok(Self)
    }

    /// Who it is and in which session, from Windows itself.
    fn who(&self) -> Result<(Person, u32)> {
        let mut token = null_mut();
        // SAFETY: the token is owned as soon as it is known to be good, and Windows
        // fills in a number.
        unsafe {
            let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
            ensure!(opened != 0, io::Error::last_os_error());
            let token = OwnedHandle::from_raw_handle(token);
            let token = token.as_raw_handle();
            let person = people::of_token(token).context("Windows does not say who asks")?;
            let session = information(token, TokenSessionId).context("no session")?;
            Ok((person, session[0] as u32))
        }
    }
}

impl Drop for Asker {
    fn drop(&mut self) {
        // SAFETY: a plain call. Going on as somebody else would be worse than ending.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// What the person pointed at, opened with the person's own rights. While it is open,
/// nobody can open it to write, rename it or delete it.
struct Found {
    file: File,
    path: PathBuf,
    /// Whether the person could change the program or what lies next to it.
    changeable: bool,
}

fn find(program: &Path) -> Result<Found> {
    ensure!(program.is_absolute(), "give the program's whole path");
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(program)
        .with_context(|| format!("open {}", program.display()))?;
    ensure!(file.metadata()?.is_file(), "that is not a file");
    let path = real_path(&file)?;
    let changeable = changeable(&path);
    Ok(Found {
        file,
        path,
        changeable,
    })
}

/// Where a file is, without links on the way.
fn real_path(file: &File) -> Result<PathBuf> {
    let mut name = vec![0u16; 32_768];
    // SAFETY: a live handle and a buffer of the stated size.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            name.as_mut_ptr(),
            name.len() as u32,
            0,
        )
    } as usize;
    ensure!(
        length > 0 && length < name.len(),
        io::Error::last_os_error()
    );
    let path = std::ffi::OsString::from_wide(&name[..length]);
    let path = path.to_str().context("the path is not text")?;
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    ensure!(
        path.as_bytes().get(1) == Some(&b':'),
        "copy the program to this computer first"
    );
    Ok(path.into())
}

/// Whether this thread's user has any of these rights. What cannot be told counts as a
/// yes.
fn may(path: &Path, rights: &[u32]) -> bool {
    rights.iter().any(|right| {
        let opened = OpenOptions::new()
            .access_mode(*right)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path);
        !opened.is_err_and(|error| error.raw_os_error() == Some(ACCESS_DENIED))
    })
}

fn changeable(path: &Path) -> bool {
    const TAKE_OVER: [u32; 3] = [DELETE, WRITE_DAC, WRITE_OWNER];
    let contents = [FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_ATTRIBUTES];
    if may(path, &TAKE_OVER) || may(path, &contents) {
        return true;
    }
    path.ancestors().skip(1).enumerate().any(|(above, folder)| {
        // A new file next to the program could be a library that it loads.
        let add = [FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY];
        let top = folder.parent().is_none();
        above == 0 && may(folder, &add)
            || may(folder, &[FILE_DELETE_CHILD])
            || !top && may(folder, &TAKE_OVER)
    })
}

fn answer(shared: &Arc<Shared>, pipe: &File, question: Question) -> Result<String> {
    let Question {
        program,
        arguments,
        reason,
    } = question;
    ensure!(
        arguments.len() <= MAX_ARGUMENTS && !arguments.contains('\0'),
        "the arguments are too long"
    );
    ensure!(reason.len() <= MAX_REASON, "the reason is too long");
    let reason = reason.trim();

    let asker = Asker::become_them(pipe)?;
    let (person, session) = asker.who()?;
    // Leaves out Windows' own accounts, and programs that this agent started.
    ensure!(is_account(&person.sid), "only people can ask for this");
    let found = find(&program)?;
    drop(asker);

    let agent = Agent::load(&shared.dir)?;
    ensure!(agent.state.lab, "this works only on lab computers");
    let request = Request {
        shared,
        judge: shared.judge(),
        computer: agent.state.device_id,
        arguments: &arguments,
        person: &person,
    };
    let name = shared.rights.accounts.name(&person.sid);
    let shown = found.path.display().to_string();
    let file = os::inspect(&found.path)?;
    let Some(rule) = request.rule(&file)? else {
        ensure!(
            !reason.is_empty(),
            "no rule gives {shown} administrator rights with these arguments. To ask for them, say why with --reason"
        );
        let wanted = Wanted {
            arguments: arguments.clone(),
            sid: person.sid.clone(),
        };
        let id = request_access(&shared.dir, &found.path, reason, &name, Some(wanted))?;
        return Ok(format!(
            "it was not started. Request {id} will be sent at the next check-in\n"
        ));
    };
    ensure!(
        !rule.ask_reason || !reason.is_empty(),
        "say why you need this with --reason"
    );

    let place = Place::take(shared)?;
    let (program, folder) = if found.changeable {
        let (folder, copy) = RunFolder::with(&found)?;
        // Only now can nobody change it any more, so this is the check that counts.
        let copied = os::inspect(&copy)?;
        let again = request.rule(&copied)?;
        ensure!(
            copied == file && again.is_some_and(|again| again.id == rule.id),
            "the program changed while it was being checked"
        );
        (copy, Some(folder))
    } else {
        (found.path.clone(), None)
    };
    let plan = Plan {
        program: &program,
        arguments: &arguments,
        session,
        sign_in: person
            .sign_in
            .as_deref()
            .context("you are not signed in to a desktop")?,
        children: rule.children,
    };
    let running = temporary::start(&plan)?;
    let own_name = found.path.file_name().unwrap_or_default();
    let own_name = own_name.to_string_lossy().into_owned();
    drop(found);

    log(format!(
        "started {shown} as an administrator for {name}, process {}",
        running.process
    ));
    lock(&shared.events).see_elevated(ElevationEvent {
        id: random_hex(12),
        rule_id: rule.id.clone(),
        program: shown.clone(),
        identity: Identity {
            name: own_name,
            file: Some(file),
        },
        arguments: arguments.clone(),
        person: name,
        sid: person.sid.clone(),
        reason: if rule.ask_reason { reason } else { "" }.into(),
        at: Utc::now(),
    });
    thread::spawn(move || {
        let code = running.wait();
        log(format!("process {} ended with {code:#x}", running.process));
        drop(running);
        drop(folder);
        drop(place);
    });
    Ok(format!("started {shown} with administrator rights\n"))
}

struct Request<'a> {
    shared: &'a Shared,
    judge: Arc<Judge>,
    computer: String,
    arguments: &'a str,
    person: &'a Person,
}

impl Request<'_> {
    /// The rule that gives this file the rights, if it may run at all.
    fn rule(&self, file: &policy::File) -> Result<Option<ElevationRule>> {
        let decision = self.judge.decide(file);
        let (run, _) = self.judge.outcome(&decision);
        // A rule against it counts here even while nothing is being blocked.
        if !run || !decision.allowed && decision.rule_id.is_some() {
            bail!("this program is not allowed to run here");
        }
        let Some(policy) = &self.judge.policy else {
            return Ok(None);
        };
        let accounts = &self.shared.rights.accounts;
        let people = policy.elevation.iter().flat_map(|rule| &rule.people);
        accounts.look_up(self.shared, people);
        let start = Start {
            file,
            arguments: self.arguments,
            computer: &self.computer,
            now: Utc::now(),
        };
        let is = |who: &str| accounts.is(Some(self.person), who);
        Ok(choose(&policy.elevation, &start, is).cloned())
    }
}

/// One of the few programs that can run this way at a time.
struct Place(Arc<Shared>);

impl Place {
    fn take(shared: &Arc<Shared>) -> Result<Self> {
        let before = shared.rights.running.fetch_add(1, Ordering::SeqCst);
        let place = Self(shared.clone());
        ensure!(
            before < MAX_RUNNING,
            "too many programs are running with administrator rights"
        );
        Ok(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.rights.running.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Holds the copies that run. Ordinary users cannot make or change anything in it, and
/// it is outside the agent's own folder, which the driver closes to everybody else.
fn copies() -> PathBuf {
    super::install::folder().with_file_name("EndpointAllowlist Elevated")
}

struct RunFolder(PathBuf);

impl RunFolder {
    /// A copy of the program alone, where the person cannot change it. What was next to
    /// it stays behind, because any of it could be there to be loaded.
    fn with(found: &Found) -> Result<(Self, PathBuf)> {
        let size = found.file.metadata()?.len();
        ensure!(
            size <= MAX_COPY,
            "the program is too large to be copied to a safe place"
        );
        let all = copies();
        if let Err(error) = fs::create_dir(&all)
            && error.kind() != ErrorKind::AlreadyExists
        {
            return Err(error).context("make a folder for the copy");
        }
        protect_folder(&all)?;
        let folder = Self(all.join(random_hex(12)));
        fs::create_dir(&folder.0)?;
        let name = found.path.file_name().ok_or_else(|| anyhow!("no name"))?;
        let copy = folder.0.join(name);
        let mut from = &found.file;
        from.rewind()?;
        io::copy(&mut from, &mut File::create_new(&copy)?).context("copy the program")?;
        Ok((folder, copy))
    }
}

impl Drop for RunFolder {
    fn drop(&mut self) {
        // Windows lets go of a program a moment after it ends.
        for _ in 0..20 {
            if fs::remove_dir_all(&self.0).is_ok() {
                return;
            }
            thread::sleep(Duration::from_millis(500));
        }
        log(format!("{} is still there", self.0.display()));
    }
}

/// Removes what programs left behind that were running when the computer went off. After
/// a restart of only this service they can still be running, so newer things stay.
fn clean_up() -> Result<()> {
    // SAFETY: a plain call.
    let up = Duration::from_millis(unsafe { GetTickCount64() });
    let started = SystemTime::now() - up;
    let old = |path: &Path| {
        let made = fs::metadata(path).and_then(|folder| folder.modified());
        made.is_ok_and(|made| made < started)
    };
    let folders = match fs::read_dir(copies()) {
        Err(error) if error.kind() == ErrorKind::NotFound => vec![],
        folders => folders?.collect::<io::Result<Vec<_>>>()?,
    };
    for folder in folders.iter().map(fs::DirEntry::path) {
        if old(&folder) {
            fs::remove_dir_all(folder)?;
        }
    }
    for (sid, folder) in temporary::profiles()? {
        if (old(&folder) || !folder.exists()) && !temporary::delete_profile(&sid) {
            log(format!("the temporary profile of {sid} is still there"));
        }
    }
    Ok(())
}
