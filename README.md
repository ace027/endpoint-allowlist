# Endpoint allowlist

An in-house platform that lets computers run only approved programs. Everything
is written in Rust, including the Windows kernel driver.

**This is a first version for test computers. It cannot block anything on a real
computer, by design, and it is not ready to be installed on one.**

| Part | Folder | What it does |
| --- | --- | --- |
| Driver | `driver` | Windows kernel driver (a file system minifilter). Stops a program or library before Windows loads it. |
| Agent | `crates/agent` | Answers the driver from the signed policy, reports what ran, carries access requests. |
| Server | `crates/server` | Stores rules, signs policies, takes check-ins, serves the admin screen. Needs PostgreSQL. |
| Shared | `crates/proto`, `crates/driver-abi` | Policy rules, signatures, and the messages between the parts. |
| Tests | `crates/e2e` | Runs the real parts together, and measures load. |

## Modes

A group of computers is in one of three modes.

- **Learning** records programs that no rule covers. Nothing is blocked.
- **Audit** records what would have been blocked. Nothing is blocked.
- **Enforce** blocks everything without an allow rule.

Enforce needs four things to agree: the database only accepts it for a lab group,
only computers enrolled with `--lab` can join one, the agent ignores it
elsewhere, and the driver refuses it unless Windows is in test-signing mode.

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

## Tests

```sh
export DATABASE_URL=$(scripts/test-db.sh start)
cargo build --workspace && cargo test --workspace
```

The driver is built and tested by the `Driver` workflow, on a Windows machine
that GitHub throws away afterwards. It runs the test a second time under Driver
Verifier, Windows' own checker for driver mistakes. Never run `scripts/load-test-driver.ps1` or
the ignored driver test on a computer you care about: they change which
certificates it trusts and make it block programs.

## If a policy blocks too much

1. Go back to an earlier version on the group's page. A rollback never makes a
   group stricter than it is.
2. If the computer cannot reach the server, run `allowlist-agent challenge` on it
   and give the challenge to an admin. They get a one-time code on the Computers
   page. `allowlist-agent recover CODE` turns blocking off until the next policy.
3. Stopping the agent stops all blocking. The driver does not start with Windows,
   so a restart does too.

## The signing key

`allowlist-server init-key` makes the key that signs every policy. Whoever holds
it controls what every computer may run, and computers accept no other. Keep it
off shared disks and back it up. Changing it is not supported yet.
