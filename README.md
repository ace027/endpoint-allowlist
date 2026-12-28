# Endpoint allowlist

An in-house platform that lets computers run only approved programs. Everything
is written in Rust, including the Windows kernel driver.

**This is a first version for test computers. It cannot block anything on a real
computer, by design, and it is not ready to be installed on one.**

| Part | Folder | What it does |
| --- | --- | --- |
| Driver | `driver` | Windows kernel driver (a file system minifilter). Stops a program, library or script before it runs, and holds programs to their fences and to the storage, network and web rules. |
| Agent | `crates/agent` | Answers the driver from the signed policy, reports what ran, carries access requests. |
| Server | `crates/server` | Stores rules, signs policies, takes check-ins, serves the admin screen. Needs PostgreSQL. |
| Relay | `crates/relay` | Passes on connections for access without a VPN. Cannot read them. |
| Shared | `crates/proto`, `crates/driver-abi` | Policy rules, signatures, and the messages between the parts. |
| Tests | `crates/e2e` | Runs the real parts together, and measures load. |

## Clients

One server looks after many client companies. Each client has its own groups,
computers, rules, requests and audit log. A computer belongs to the client whose
enrollment token it used.

A person can look, approve or do everything, either for all clients or for the
ones you pick. To anyone without access to a client, it and all it has do not
exist. The People page is for admins of all clients, and `set-admin` makes one.

- The clients share one database and one signing key. The server keeps them
  apart, not the database.
- A client's own admin cannot add people yet.
- A client cannot be renamed or removed yet, and rules cannot be shared between
  clients.

## Modes

A group of computers is in one of three modes.

- **Learning** records programs and scripts that no rule covers. Nothing is blocked.
- **Audit** records what would have been blocked. Nothing is blocked.
- **Enforce** blocks everything without an allow rule.

Enforce needs four things to agree: the database only accepts it for a lab group,
only computers enrolled with `--lab` can join one, the agent ignores it
elsewhere, and the driver refuses it unless Windows is in test-signing mode.

## Programs without a rule

The page of a group lists what its computers ran or tried to run without an allow rule,
most widespread first. Search it by path, recorded name, publisher or hash. There are
three ways to approve something in it:

| Button | Allows |
| --- | --- |
| Approve file | exactly this file |
| Approve program | everything its publisher signed with the same recorded name, so also older and later versions |
| Approve publisher | everything its publisher signed |

"Approve program" first shows which files in the list it would allow. A name such as
`setup.exe` can stand for quite different programs of one publisher. Agents from before
these rules refuse the policy (see [Rules for Windows](#rules-for-windows)).

"Approve all" adds a rule for each file that the search found, up to 10,000 at a time.

**The list forgets.** When a computer has not reported a file for 180 days, the server
deletes that entry. `--keep-files-days` changes the time, and 0 keeps everything. Rules,
requests and the audit log stay. A file that runs again is listed again.

- Think of programs that run once a year before you switch a group to blocking.
- A program that never stopped in all that time counts as not reported, because a
  computer reports a program when it starts.

The list looks at the 50,000 most widespread files that have no rule of their own. With
2.6 million entries for 60,000 files it takes about three seconds.

## Scripts

A script needs approval too, by hash or by its signer. The driver has it checked
when one of these opens it:

| Program | Scripts |
| --- | --- |
| Command prompt | `.bat` `.cmd` |
| PowerShell 5 and 7, and its editor | `.ps1` `.psm1` `.psd1` `.ps1xml` `.cdxml` `.pssc` `.psrc` |
| Windows Script Host | `.vbs` `.vbe` `.js` `.jse` `.wsf` `.wsh` `.wsc` `.sct` |
| HTML applications (`mshta`) | the same, and `.hta` `.htm` `.html` |
| Python | `.py` `.pyw` `.pyc` `.pth` `._pth`, archives (`.pyz` `.pyzw` `.zip` `.egg` `.whl`), and programs with an archive at their end |
| Node | `.js` `.mjs` `.cjs` `.ts` `.mts` `.cts` `.wasm`, files without an ending, `package.json`, and everything below `node_modules` (also `.node_modules`, `.node_libraries` and `lib\node`) but other `.json` files |
| Java | classes, archives that hold classes (`.jar` and any other name), Java's own library, and `.java` |
| Ruby, Perl, PHP, R, Lua, Tcl, Julia, Bun, Deno, AutoHotkey and AutoIt | the usual endings of each, such as `.rb` `.pl` `.pm` `.php` `.r` `.lua` `.ts` `.ahk` `.au3`, and settings of PHP, R, Bun and Perl's debugger that can name code (`php.ini` `.user.ini` `.Rprofile` `.Renviron` `.RData` `bunfig.toml` and so on) |
| Windows Installer (`msiexec`) | packages and changes to packages (`.msi` `.msp` `.mst` and any other name) |
| Management console (`mmc`) | console files (`.msc` and any other name) |

Copying or renaming one of these programs does not help, because the agent goes
by the name inside the program.

- **PowerShell without a script** needs approval as well: `-Command`,
  `-EncodedCommand`, and an open prompt. Each command line is judged as a whole,
  so one that changes every time cannot be approved. Put the code in a script and
  use `-File`.
- **Windows Script Host and HTML applications** are refused when the command line
  names anything but one of the files above, such as a web address.
- Commands typed into the command prompt are not checked. The programs that they
  start are.
- These programs also cannot copy or show an unapproved script. Others can.
- Command lines are sent to the server. They can hold passwords.

**Python** loads many small files, its own library included, and each needs
approval. Record them in learning first. Besides that:

- `-c`, `-i` and an open prompt need approval like PowerShell without a script.
- `-m NAME` needs approval once for each module, whatever comes after the name.
- `python FOLDER`, and files with other endings, are refused.
- The compiled copies in `__pycache__` differ on every computer, so they are not
  used while programs are blocked. Python then reads the original, which is
  checked. It starts more slowly that way.
- Python runs archives with any name, so the agent looks into every file that
  Python reads. One with an archive in it that holds Python files needs approval,
  also when Python only wants to read it. The rest, documents included, does not.
- Files called `.zip`, `.egg` or `.whl` always need approval.
- A start is refused when `PYTHONINSPECT` is set.
- A program that carries its own Python inside counts as a program, and scripts
  that it loads are not checked.

**Node:**

- `-e`, `-p`, `-i` and an open prompt need approval like PowerShell without a script. So
  does every option that the agent does not know, together with the rest of the line.
- `node FILE` and `-r FILE` are refused when the file has another ending, such as `.txt`.
- Compiled copies (`node-compile-cache`) and what `npm` keeps in `_cacache` differ on
  every computer, so they are refused while programs are blocked. Node then uses the
  original. `npm install` does not work while programs are blocked.
- A start is refused when `NODE_OPTIONS` holds an option that the agent does not know.
- A start is refused when `NODE_PATH` is set. Some package managers, such as `pnpm`, set
  it for the programs that they start, and those do not run then.
- **A known way around this:** the agent goes by the names in the table, and Node runs a
  file with any name. So an approved script that asks for a module with a dot in its name,
  as in the common `require("socket.io")`, can be made to run unchecked code by anyone who
  can start it. They copy the script into a folder of their own and make `node_modules`
  there a link to another folder. Node then opens the file under that folder's name. The
  same goes for a script that loads a file with an unusual ending.

**Java:**

- The agent looks into every file that Java opens, whatever its name.
- `java CLASS` needs approval once for each class, whatever comes after its name, because
  some of Java's own classes run other code.
- `jshell`, `jrunscript` and `jcmd` need approval for the whole command line, because
  `jcmd` can open a running Java to others. Commands in a file (`-f FILE`) are refused.
- Options in a file (`@FILE`), and options in the environment that open Java to a
  debugger or to management from outside, are refused. On the command line of `java`,
  those two need approval.
- Every program that loads Java's library (`jvm.dll`) counts as Java from then on, such as
  `jar`, `jps` and the compiler, and also programs that bring their own Java. Such a
  program cannot load the library when it passes on one of the options above. An approved
  program with Java inside that keeps classes of its own on each computer needs those
  approved too.
- `jar` cannot list or unpack an archive with classes that has no approval.
- Developers compile new classes all the time, and each would need approval.

Programs that carry their own Node inside, such as Electron apps, count as programs. The
scripts that they load are not checked.

**The other languages** are checked more simply than Python, Node and Java:

- `ruby FILE.rb` and the like need approval for the script only. Any other command line needs
  approval as a whole, such as one with options or with a file of another ending. That approval
  does not cover what is in the file: after `ruby a.txt` is approved, `a.txt` can change.
- A start is refused when a setting in the environment names something to run first, such as
  `RUBYOPT` or `PERL5DB`.
- A program counts as Ruby, Perl, PHP, Lua or R by the name inside it or by the library that
  it loads. The others go by the name inside only. In a program that has another name inside
  and only uses one of these libraries, the scripts that it opens are checked, but not its
  command line.
- `php-cgi` does not start when the web server names the script in the environment (CGI). With
  FastCGI the web server names it later, and then only files with the usual endings are checked.
- R saves `.RData` when somebody leaves it and keeps the workspace. While programs are blocked,
  the new file needs approval before R reads it.
- An approved script can load a file with any name as code, and packages of R are not checked.
- Lua, Tcl, Julia, AutoHotkey and AutoIt have never been tried on a real Windows.

**Windows' own ways to run a script** without a script file:

- An installer package can hold scripts, so it needs approval, by hash or by its signer.
  Approval covers what the package does while it installs. The programs that it brings
  need approval too. A program that is not `msiexec` can still open a package itself.
  Changes that are inside a package (transforms) come with its approval. Patches inside a
  package have not been tried.
- While it installs, `msiexec` looks into the files that the package brings as if they were
  programs, even plain text. Without approval that is refused and reported, but they are
  installed all the same.
- `msiexec` keeps notes in `C:\Windows\Installer` that look like packages. They need no
  approval, because they lack the table that every package needs.
- The copies of console files that `mmc` keeps for each person hold their settings. They
  have no approval, so changed views are not kept while programs are blocked.
- `regsvr32`, `rundll32` and the part of Windows that runs scripts by itself after an event
  (`scrcons`) cannot load Windows' script libraries while programs are blocked. The library
  that turns scripts into components (`scrobj.dll`) loads only in Windows Script Host and
  in HTML applications. No rule can allow these. The admin screen shows them as a problem of
  the computer.

**Files on network shares** are opened with the rights of the person whose program uses
them, because the computer itself often has none there. If the agent cannot open a file
that way, for example because the program acts as yet another person, the file is refused
while programs are blocked. For Python and Java that means every file, even plain data.

**Not covered:** languages that are not in the table, scripts for `bash` and other shells that come with
Git, macros in Office one by
one (a group can turn them all off, see below), and approved programs that can
run other code. The rules for Windows below refuse the best known of those. An
approved script can also fetch and run other code.

## Macros in Office

A lab group can turn off Visual Basic macros in Office, for every person on its
computers. Office then runs none at all, not even signed ones. Access and add-ins
that are written as macros may stop working.

The agent does not check macros one by one. It sets Microsoft's policy "Disable
VBA for Office applications" (`VBAOff`) for Office 2013 and later, sets it again
within seconds if somebody changes it, and puts the old setting back when the group
turns this off or the agent is removed. Office reads the policy when a program
starts, so a program that is open keeps its macros until it is closed.

**Microsoft 365 Business Standard and Premium ignore this policy.** Microsoft supports
[policies for macros][office-policies] only in Microsoft 365 Apps for enterprise. So while
the group also blocks programs, the driver refuses `VBE7.DLL`, the library that runs the
macros, whatever the rules say.

- While the group only learns or watches, nothing is refused, so macros still run there
  in those editions.
- A program that has loaded the library already keeps it until it is closed.
- Other programs with Visual Basic macros, such as some for drawing and design, use the
  same library and lose their macros too.
- The group's page tells how often the library was refused and on how many computers, but
  not for which document.

[office-policies]: https://learn.microsoft.com/microsoft-365-apps/security/internet-macros-blocked

**Not tested with Office itself**, which is not on the test machines. The tests check the
policy, and refuse another library with the same name. What Office shows when it cannot
load the library is not known yet. The older Excel 4.0 macros do not need it. They have a
setting of their own in Office, which this leaves alone. Only the installed agent sets the
policy.

## Rules for Windows

"Add Windows rules" on a group's page offers ready-made rules
(`crates/server/src/windows_rules.json`). They do two things:

- **Allow Windows, Windows Defender and the shared Visual C++ libraries** by
  their signers. Most of Windows is signed in Windows' own catalogs, so the agent
  looks there as well as in the file. That keeps Microsoft's other programs, such
  as Office, out of these rules. Defender's virus definitions and the programs
  that update them are signed like Office, so they are allowed by signer and recorded
  name together.
- **Refuse tools that can run other people's code**, such as `msbuild`, `mshta`
  and `wmic`. Most are on [Microsoft's recommended block list][blocklist]. These
  rules go by the name recorded in the file, so a renamed copy is refused too. A
  signed file cannot change that name without losing its signature.

A deny rule always wins. To let people use one of these tools, remove its rule.

**Update the agents before you add these rules.** An agent from before the rules by
signer and recorded name refuses a policy that has one. It keeps its old policy, and gets
no other changes either until it is updated.

**What these rules leave to you:**

- Drivers from other makers, Store apps, Microsoft Edge, and a few libraries for
  Windows Defender's AI features. Learning mode lists them.
- `regsvr32` and `rundll32` stay allowed, because Windows needs them. The
  libraries that they load are checked, and they cannot run scripts (see above).
- .NET keeps ready-compiled copies of its libraries on each computer, unsigned and
  different everywhere. They are refused, and .NET then uses the signed originals.

[blocklist]: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/applications-that-can-bypass-appcontrol

## Fences

An approved program can still do harm, for example when Word opens a bad document.
A fence limits what chosen programs, and everything that they start, may do:

| Limit | Items |
| --- | --- |
| Programs it may start | recorded names such as `cmd.exe`, or hashes |
| Files it may read, files it may change | paths such as `C:\Users\*\Documents` or `*.pdf` |
| Registry keys it may change | keys such as `HKCU\Software\Vendor` |
| Addresses it may connect to or accept from | `10.0.0.0/8`, `10.1.2.3:443`; also for network shares |

Each limit is "only these" or "all but these". A star stands for anything, and a
folder covers everything below it. A program inside a fence also cannot take
control of a program outside it, unless it started that one itself.

A new fence only watches, and its page lists what it would have refused. A fence
refuses things only when watching is off and its group is in enforce mode.
A limit on what may be read must also allow Windows' own folders, and the
programs that it should be able to start.

**What a fence does not stop:**

- Asking a Windows service, such as Task Scheduler, WMI, BITS or name lookup, to
  do something for the program. A proxy on the same computer works the same way.
- Files, connections and handles that were already open when the fence began, and
  hard links that existed before.
- Creating a registry key without a value in it.
- Administrators who read or write the raw disk.
- Network use before Windows' own filtering service has started.
- After the agent restarts, programs whose starter has already ended may no
  longer count as started by it.

A computer reports at most 5,000 of these events an hour, and the server keeps
them for 30 days.

## USB drives and network shares

A storage rule refuses the use of files on drives that people plug in, or on
network shares:

- It refuses either changes only, or reading as well.
- It can be about certain drives (by serial number), shares, users or groups.
  Without any, it is about all of them.
- Exceptions name a drive or share, a person, a program, or any mix of these.

An act is refused if any one rule refuses it. A new rule only watches, like a
new fence. Its page lists what it would have refused, with the drive's serial
number, and a button there allows that drive.

USB drives of any kind, memory cards, and discs in a real disc drive count as
plugged in. So does a disk image that lies on one of them. The drive that Windows
runs from never does.

**What a storage rule does not stop:**

- Phones and cameras that show up without a drive letter, and network drives that
  use no file sharing, such as a cloud program's own folder.
- Drives in a case with a Thunderbolt or eSATA plug, which look built in.
- Seeing which files there are. Only their contents are guarded.
- Files that were already open when the rule began.
- Other computers that use a USB drive through a share on this one, and Windows'
  own drivers.
- Administrators who read or write the raw disk.
- A drive with a forged serial number. Cheap drives can also share a number.
- A listed share under another name for the same server, such as its address. To
  be safe, refuse all shares and list the good ones as exceptions.

A rule against all shares also covers the shares that Windows itself uses in a
domain, such as `SYSVOL` for group policy. Add exceptions for those.

## Which other computers a computer may talk to

A network rule refuses connections, whatever the program:

- It is about connections to other computers or about those from them.
- It can be about certain addresses and ports. Without any, it is about all. The
  port is always that of the computer that the connection goes to.
- Exceptions name an address, a program, or both. An exception for a program does
  not cover what that program starts.

A connection is refused if any one rule refuses it, and a new rule only watches.
Its page lists what it would have refused. A refused program sees "access
denied"; for a connection from outside, the other computer gets no answer.

**A bad rule must not cut a computer off for good.** So no rule touches
connections inside the computer, the agent's own connections, or what a computer
needs to get an address (DHCP) and to look up names (DNS). A computer may still
need something else to reach the server, such as a VPN program. So new rules have
ten minutes to show that the agent still gets through. If it does not, they only
watch, the computer says so once it is back, and then they get another ten
minutes.

**What a network rule does not stop:**

- Connections that were already open when the rule began.
- Data hidden in name lookups, because port 53 stays open for outgoing traffic.
- Anything other than TCP and UDP, such as ping.
- Virtual machines and Linux under Windows that have a network of their own.
- Connections through an allowed proxy or VPN server.

Rules go by address, not by name such as `example.com`.

A rule against everything also stops Windows from setting its clock (port 123) and
from getting updates. A wrong clock can break secure connections, so leave out
`*:123`.

## Administrator rights for single programs

On Windows, anyone who is signed in can type:

```
"C:\Program Files\EndpointAllowlist\allowlist-agent.exe" admin "C:\path\setup.exe" --arguments "/quiet" --reason "new printer"
```

If a rule covers it, the program starts. If not, and there is a reason, an admin gets a
request. There is no button or menu for this yet.

- **The person's own account never gets the rights.** The program runs as an account
  that is made for this one start and removed afterwards, with its own empty profile.
  So it does not see the person's settings, mapped drives or saved passwords.
- **It cannot start other programs** unless the rule says so, not even from an open or
  save window. Such a window can still rename, delete and save files as an
  administrator, so choose programs that have none, or that you trust people with.
- **It runs from a place that only administrators can change.** Unless Windows,
  the administrators' group or Windows' installer owns the program, the files next to
  it and all folders above, on Windows' own drive, and nobody else may change them, a
  copy of the program alone runs instead. The agent's log says why. A program that
  needs the files next to it then fails, and has to be installed properly first.
- Programs on network shares have to be copied to the computer first.

An elevation rule lets people start one program with administrator rights, without
having those rights themselves. A program is named by its SHA-256, or by its publisher
and recorded name together. Rules exist only in lab groups. Only admins make them;
approvers can remove them.

**People can ask** for a program that no rule covers. An admin sees the program, its
arguments, the account and the reason, and says yes for 24 hours or until somebody
removes the rule. Approvers can only say no. A yes covers:

- this exact file with these exact arguments,
- the account that asked, on the computer that it asked from,
- other programs that it starts only if the admin ticks that box.

Nobody can ask for a program whose work is to run other files, such as `msiexec`,
PowerShell, `cmd`, `rundll32` or Python (the list is in
`crates/proto/src/elevation.rs`). The file it is told to run could change after the
yes. Other programs can also open files that their arguments name, so the admin gets a
warning. A request is refused as well if its path or arguments hold characters that
hide or reorder text, or if the account is a built-in group such as Domain Users.
Groups that somebody made themselves cannot be told from accounts here.

The program must still be allowed to run. The computer reports who asks, so a computer
that somebody has taken over could name the wrong person. The rights then still count
on that computer only.

Each yes makes a rule for that computer, and only that computer gets it. A computer can
have 200 of these rules, together with the ones for its whole group.

## Which websites people may visit

A web rule blocks or allows sites by name, by category, or both:

- The most exact rule decides: `shop.example.com` before `example.com`, any name
  before a category, and `*` last. Between equals, blocking wins. So an admin's own
  rule for a site always wins over its category.
- A site without a category stays open, unless a rule blocks "unsorted sites".
  Computers and names inside the network never count as unsorted.
- If a rule names a category that an older agent does not know, that agent goes by the
  rest of the rule, treats such sites as unsorted and reports the problem. Everything
  else in the policy still applies.
- A new rule only watches. Blocking works only in lab groups, like all blocking.

**On Windows** the driver shows the agent the first thing that a program sends over
each new connection. That names the site, also when the rest is encrypted. The site's
answer is held back until the agent has decided, and a refused connection is cut. This
covers every program and every port, not only browsers.

- People see their browser's own error page, such as "the connection was reset", and a
  message from Windows that says which site is blocked, why, and what to do. A page of
  our own in the browser would mean breaking into encrypted connections.
- The message closes by itself after 30 seconds. There is one at a time, and at most one
  in ten minutes for each site. A rule can have its own text or no message at all.
- Nobody can tell a site that a person opened from one that a page brought along. So a
  rule that names such a site can cause messages out of nowhere: turn them off there.
  Rules for the categories advertising and infrastructure never show any.
- What the program sends first does go out, which for a site without encryption can be
  a filled-in form. Only the answer never arrives.
- While a rule refuses sites, HTTP/3 is stopped (QUIC, UDP port 443), because its
  packets cannot be held back until the agent has decided. Browsers then use an ordinary
  connection. Windows file shares over QUIC stop working.
- Rules that only watch leave HTTP/3 alone. The agent then reads the name from its first
  packets, for versions 1 and 2 of QUIC on port 443.
- A site without a name, or something unknown on port 80 or 443, counts as a visit to
  the address.

**A bad rule must not cut a computer off for good.** No web rule touches the agent's own
connections or anybody's visits to the agent's server. New rules also share the ten
minutes that new network rules have to show that the agent still gets through.

A rule against `*` also stops much of what Windows does by itself, such as updates and
asking whether a certificate was taken back. Allow those sites, or name people in the
rule: Windows' own services run as other accounts.

**What a web rule does not stop:**

- Connections that were already open when the rule began, and those made before the
  agent has connected to the driver after a start.
- Hidden names (Encrypted Client Hello). Only the name of the company in front shows,
  such as `cloudflare-ech.com`. Turn this off in browsers by policy
  (`EncryptedClientHelloEnabled` in Chrome and Edge).
- A program that lies about the name, or uses a connection for one site to reach another
  one behind the same address. Browsers do the latter for sites that share a
  certificate, and with a proxy for sites without encryption.
- Whatever goes through an allowed VPN, proxy or remote computer, and HTTP/3 on other
  ports than 443.
- Virtual machines and Linux under Windows that have a network of their own.

**Sorting sites into categories** is done by a Claude model, and only if the server
is started with `--sort-sites-with MODEL` and a key in `ANTHROPIC_API_KEY`. That
costs money. It has only been tested with a stand-in, so how good the categories are
is not known.

Three limits keep the cost down. `--sort-per-day` is the most sites that go out in a
day (5,000 unless set, so about 150,000 a month). `--sort-per-client` is the most that
one client may bring in on a day (1,000 unless set), and one computer may bring in 250.
Sites beyond that wait for another day and stay unsorted until then. Large
installations need higher limits.

- Only the registered name goes out, such as `example.com`: no full address, no page
  contents, nothing about the person, computer or client. Addresses and names that
  only work inside a network are never sent.
- Answers count only if they are on the fixed list in `crates/proto/src/web.rs`.
- A name alone says little about small sites, and nothing about whether a site is
  dangerous.

**Dangerous sites** are a category of their own. It comes from lists that others
publish, never from AI, and only if the server is started with `--dangerous-sites`
and the address of a list (more than one is fine). A list has one name on each line. A
name stands for everything under it too.

- The server downloads the whole list once an hour, or only asks whether it changed. So
  the list's owner never learns what anybody visits.
- Computers with a rule about dangerous sites get the list at their next check-in, and
  then only what changed. They decide on their own, so the first visit is blocked too.
  A list of 400,000 names takes about 3 MB on each.
- A site can be on the list and have another category as well. Rules for either count,
  and blocking wins. A rule that allows the site by its name still opens it.
- To put a mistake in a list right for all clients at once, allow the site on the page
  "Dangerous sites". Only staff who are admins for all clients can do that, and the
  service's audit log keeps who did it and why. It takes just that name off the list,
  with and without `www.`. Other names under it stay dangerous, and a client's own rule
  that blocks the site still does.
- Left out are addresses, and names that many others have their sites under, such as
  `github.io`.
- A list is not used if it is empty, is no list, or has over 2,000,000 names. If it
  suddenly loses half of its names or has twice as many, it has to stay that way for
  three days first.
- Whenever a list is not used or cannot be downloaded, the names from the last good one
  stay. The admin screen says how many there are, and when a list has not been updated
  for two days.
- A list only has what somebody found and reported. New traps are missing for hours or
  days, so this does not replace the protection in browsers and email.

Lists whose terms allowed use by a company for its clients in December 2026. Read them
again before you start, because terms change:

| List | Terms | Good to know |
| --- | --- | --- |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), "domains, active" | MIT license, keep its notice | Large. Reports come from volunteers, so expect mistakes. |
| [CERT Polska](https://cert.pl/en/warning-list/), `domains.txt` | Any purpose, also commercial | Checked by a national security team. Mostly traps for people in Poland. |

Both have one name on each line. The server has downloaded Phishing.Database, but no
computers have used it yet. On 2026-12-27 it had 387,704 usable names, and the server
used about 60 MB of memory. Of the million most visited sites (Tranco's list) it had 326
as a whole: none of the first 100, 4 of the first 1,000, 13 of the first 10,000 and 67 of
the first 100,000. Some may be there for good reason, but `nflxvideo.net` (Netflix) and
`amazon.ie` are plain mistakes, and it also has link shorteners such as `bit.ly`. So let a
rule only watch at first, and allow such sites for all clients. The lists of abuse.ch (URLhaus, ThreatFox) are free only for
uses that make no money.

**What is kept:** for a group with a web rule, which sites each computer visited and
how often, without who did. For what a rule blocked or would have blocked, also the
person and the program. Both go after 30 days. A group without web rules reports no
visits.

The sorted list is shared by all clients. Each client waits 15 minutes for the
category of a site that is new to it, whether the list has it or not. So nobody can
tell from it what another client visits, unless sorting is off or takes longer than
that.

## Access without a VPN

**It has not been tried over the internet or between two real computers yet.**

A remote access rule lets the computers of a lab group reach one service inside the
client's network from anywhere: a name such as `files.corp.example`, its TCP ports, and
the people it is for. No port is opened in a firewall. Another computer of the same
client, the gateway, makes the last step to the service. Both computers dial out to a
relay, which passes on what they send.

On the computer that wants to connect, the agent gives each host an address inside that
computer, such as `127.80.12.34`, and listens there on the rule's ports.
`allowlist-agent status` shows them. On Windows the installed agent also adds the names to
the hosts file, so people use the same names as in the office.

- **Every connection needs its own ticket** from the server. It is signed, names the
  exact host, port, gateway and the key of the computer that asked, works once and runs
  out after a minute.
- Only a rule of the computer's own group counts, and only a gateway of the same client.
- Only admins make these rules. Approvers can remove them. Going back to an older policy
  version does not bring back access that was taken away.
- The rule's page shows who connected from which computer, when, and how much was sent.
  The server writes this down itself when it gives out the ticket. The gateway only adds
  how the connection went. It is kept for a year.
- **Taking access away ends open connections**, usually within 40 seconds. Gateways report
  every half minute and learn then which ones have to end, because a rule was changed or
  removed, or a computer was removed. Changing a rule ends all its connections. A gateway
  that cannot reach the server for 4 minutes closes everything, so it never takes longer
  than 5 minutes.
- The gateway believes nobody but the server. It checks the ticket's signature, time,
  client, host and port and the caller's key, and takes each ticket once. It looks up the
  name itself. The caller accepts only the gateway whose key the server named.
- The network rules of both computers still count, each time a connection is made. A
  rule that starts to block later does not end a connection that is already open.
- Everybody on a computer can reach the addresses inside it. So the agent asks the
  system which program and person is behind each connection, and refuses if it cannot
  tell. On Windows it needs the driver for this.
- **Fences and network rules look at the service's real address**, not at the one inside
  the computer. What they refuse is reported as usual. A fence that allows only some
  addresses has to list both: the service's, and the one inside the computer that `status`
  shows. Rules for websites do not look at
  these connections again.
- The names never lead away from the allowlist server or a relay. The agent takes its
  lines out of the hosts file when it stops, when it is removed, and first of all when it
  starts again after a crash. Until then such a name leads nowhere, or to another program
  on that computer that has taken the address. A line that somebody else added for the
  same name stays.
- A name leads to its address only while the agent listens on all of the rule's ports for
  it. Other ports there are not protected: another program on that computer can listen on
  a port that no rule has, and people who open it by that name reach that program.
- A service that Windows does for programs, such as file shares, connects as the system.
  So a rule for certain people does not let them open shares.
- The computer says who asks. One that somebody has taken over could name the wrong
  person.
- A gateway never leads to services that only listen inside itself, nor to link-local
  addresses.
- TCP only. One computer can have 200 connections open.

### The relay

```sh
allowlist-server show-key                  # prints the server's public key
allowlist-relay --listen 0.0.0.0:443 --tls-cert CERT --tls-key KEY --server-key PUBLIC_KEY
allowlist-server serve --relay relay.example.com:443
```

It keeps nothing on disk and needs no database. It serves only computers with a pass that
the server signed for their key: a gateway's lasts 5 minutes and is renewed, and a
caller's is for one connection. It never connects one client to another.

- **What it sees:** which computer of which client talks to which gateway, from which
  addresses, when, and how much. It does not see the host, the port or the person, and it
  cannot read or change the data. The two computers encrypt that between themselves.
- **Limits:** 20,000 connections in all (`--connections`; each call takes two), 200 calls
  for a computer, 5,000 for a client, and 10 seconds for each step before a connection is
  made. These numbers are guesses, not measured. Somebody without a pass can still take up
  places for 10 seconds each, so a relay on the internet needs a limit in front of it.
- It reads its certificate only when it starts, and restarting it ends all connections.

## Try it without a driver

This works on Linux with PostgreSQL installed. `exec`, `visit` and `elevate`
stand in for the driver.

```sh
export DATABASE_URL=$(scripts/test-db.sh start)
cargo build --workspace
allowlist-server init-key
allowlist-server set-admin --name me        # prints an access token
allowlist-server serve --listen 127.0.0.1:8080
```

Open http://127.0.0.1:8080, sign in with the token, create a client and a lab
group, and create an enrollment token. Then, in another terminal:

```sh
allowlist-agent --dir /tmp/agent enroll --server http://127.0.0.1:8080 --lab --token TOKEN
allowlist-agent --dir /tmp/agent sync
allowlist-agent --dir /tmp/agent exec /usr/bin/true
allowlist-agent --dir /tmp/agent visit example.com   # needs a web rule
allowlist-agent --dir /tmp/agent elevate /usr/bin/true --sid S-1-5-21-1 --reason "a test"
```

## Install on a Windows test computer

Windows must be in test-signing mode and trust the certificate that signed the
driver. Put `allowlist.sys` next to `allowlist-agent.exe`, and run as an
administrator:

```
allowlist-agent install --server https://SERVER --lab --token TOKEN
allowlist-agent uninstall
```

The agent runs as a service, which Windows starts again after a crash. Its log is
`C:\Program Files\EndpointAllowlist\data\agent.log`.

## Tamper protection

A lab group can turn this on. Administrators of its computers then cannot stop,
change or remove the agent or the driver without a one-time code:

1. `allowlist-agent challenge` on the computer shows a challenge.
2. An admin turns it into an unlock code on the Computers page.
3. `allowlist-agent unlock CODE` switches protection off for an hour, or
   `allowlist-agent uninstall --code CODE` removes everything at once.

If a code is not possible, start Windows in Safe Mode, where neither the driver
nor the agent runs, and use `allowlist-agent uninstall`.

Blocking and protection begin when the agent connects to the driver, about nine
seconds after Windows starts in the test. Administrators can still read the
agent's files.

## While Windows starts

Windows looks up the signatures of most of its own files through a service that
starts after the agent, and that needs some of those files. So the agent keeps
the signers of every file it has checked in `data\signers.json`. Until the first
lookup works, or for ten minutes at most, it also lets files through that it
cannot check yet if they belong to TrustedInstaller, the account Windows updates
itself with. It logs each one and checks it afterwards.

## Tests

```sh
export DATABASE_URL=$(scripts/test-db.sh start)
cargo build --workspace && cargo test --workspace
```

The driver is built and tested by the `Driver` workflow, on a Windows machine
that GitHub throws away afterwards. It runs the test a second time under Driver
Verifier, Windows' own checker for driver mistakes. Never run
`scripts/load-test-driver.ps1` or the ignored driver test on a computer you care
about: they change which certificates it trusts and make it block programs.

Both `Driver` and `Restart` use Windows or run long, which costs money, so they only
run when somebody starts them, on any branch: `Actions`, the workflow, `Run workflow`,
or `gh workflow run driver.yml --ref <branch>`. Nothing turns red by itself if they were
forgotten. **Before a change to `driver/` or to agent code that only runs on Windows is
merged, both must have passed on the exact commit being merged.** The Linux tests run on
every push.

The `Restart` workflow starts Microsoft's evaluation copy of Windows Server 2022
in a virtual machine (`scripts/vm`), installs everything there, and restarts it
while it blocks, cuts its power, plugs in virtual USB drives, refuses all websites,
and removes everything from Safe Mode.

Started with `test: update`, it installs the newest cumulative updates for Windows and .NET
there instead, while programs are blocked and tamper protection is on. Allowed are the ready-made Windows rules, and what
the agent saw while Windows only looked for updates. That takes about an hour. During an update the agent logs driver files
"opened inside a transaction", which it cannot check and refuses. The updates went in all the
same.

The `Windows 11` workflow installs Microsoft's trial copy of Windows 11 in a virtual
machine, and tests administrator rights at its desktop. It takes about an hour.

The `Runtimes` workflow runs scripts with every version of Python, Node and Java that
GitHub's machine has, 32-bit and virtual environments included, and through `npm` and the
Java compiler. Start it after a change to how scripts are checked.

## If a policy blocks too much

1. Go back to an earlier version on the group's page. A rollback never makes a
   group stricter than it is.
2. If the computer cannot reach the server, run `allowlist-agent challenge` on it
   and give the challenge to an admin. They get a one-time code on the Computers
   page. `allowlist-agent recover CODE` turns blocking off until the next policy.
3. Stopping the agent stops all blocking. With tamper protection on, that needs
   an unlock code.

## The signing key

`allowlist-server init-key` makes the key that signs every policy. Whoever holds
it controls what every computer may run, and computers accept no other. Keep it
off shared disks and back it up. Changing it is not supported yet.
