# Endpoint allowlist

An in-house platform that lets computers run only approved programs. Everything
is written in Rust, including the Windows kernel driver.

**This is a first version for test computers. It cannot block anything on a real
computer, by design, and it is not ready to be installed on one.**

| Part | Folder | What it does |
| --- | --- | --- |
| Driver | `driver` | Windows kernel driver (a file system minifilter). Stops a program, library or script before it runs. |
| Agent | `crates/agent` | Answers the driver from the signed policy, reports what ran, carries access requests. |
| Server | `crates/server` | Stores rules, signs policies, takes check-ins, serves the admin screen. Needs PostgreSQL. |
| Shared | `crates/proto`, `crates/driver-abi` | Policy rules, signatures, and the messages between the parts. |
| Tests | `crates/e2e` | Runs the real parts together, and measures load. |

## Modes

A group of computers is in one of three modes.

- **Learning** records programs and scripts that no rule covers. Nothing is blocked.
- **Audit** records what would have been blocked. Nothing is blocked.
- **Enforce** blocks everything without an allow rule.

Enforce needs four things to agree: the database only accepts it for a lab group,
only computers enrolled with `--lab` can join one, the agent ignores it
elsewhere, and the driver refuses it unless Windows is in test-signing mode.

## Scripts

A script needs approval too, by hash or by its signer. The driver has it checked
when one of these opens it:

| Program | Scripts |
| --- | --- |
| Command prompt | `.bat` `.cmd` |
| PowerShell 5 and 7, and its editor | `.ps1` `.psm1` `.psd1` `.ps1xml` `.cdxml` `.pssc` `.psrc` |
| Windows Script Host | `.vbs` `.vbe` `.js` `.jse` `.wsf` `.wsh` `.wsc` `.sct` |
| HTML applications (`mshta`) | the same, and `.hta` `.htm` `.html` |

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

**Not covered:** other languages (Python, Node, Java and so on), Office macros,
and approved programs that can run other code, such as `msbuild`, `regsvr32`,
`rundll32` and `installutil`. Leave those without an allow rule, or add a deny
rule. An approved script can also fetch and run other code.

## Try it without a driver

This works on Linux with PostgreSQL installed. `exec` stands in for the driver.

```sh
export DATABASE_URL=$(scripts/test-db.sh start)
cargo build --workspace
allowlist-server init-key
allowlist-server set-admin --name me        # prints an access token
allowlist-server serve --listen 127.0.0.1:8080
```

Open http://127.0.0.1:8080, sign in with the token, create a lab group, and
create an enrollment token. Then, in another terminal:

```sh
allowlist-agent --dir /tmp/agent enroll --server http://127.0.0.1:8080 --lab --token TOKEN
allowlist-agent --dir /tmp/agent sync
allowlist-agent --dir /tmp/agent exec /usr/bin/true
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

The `Restart` workflow starts Microsoft's evaluation copy of Windows Server 2022
in a virtual machine (`scripts/vm`), installs everything there, and restarts it
while it blocks, cuts its power, and removes everything from Safe Mode.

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
