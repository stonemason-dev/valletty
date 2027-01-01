# [Stonemason Valletty](https://github.com/stonemason-dev/valletty)

Protect git credentials and .env files from nosy AI agents.

I was tired of rotating my credentials every time an AI agent leaked my API tokens or .env files in the session.

Valletty encrypts the credentials and .env files and gives you flexibility on how you unlock the vault.

Valletty is a Stonemason tool. See more on [stonemason.dev](https://stonemason.dev).

## Unlocking the vault

1. Unlock for one credential

  - Every `git push` asks the vault password
  - No persistent grant, the next request asks again
  - All vault writes and `valletty list` require the vault passphrase

2. Unlock the current shell process and descendants

  - Run `valletty unlock` then `git push` from the same shell will not ask for the vault password
  - Times out after 1 year, reboot, shell exit, `valletty lock`, or a vault write
  - Grants authorize read-only secret lookups

3. Unlock for any shell or process of the same user

  - Run `valletty unlock --allow-all` then `git push` will not ask for the vault password
  - Times out after 15 minutes, reboot, `valletty lock`, or a vault write
  - Grants authorize read-only secret lookups

## Build and install

1. Build and install with zig (needs [zig v0.17.1](https://ziglang.org/download/#release-0.17.1))

```sh
zig build install
```

Or download the pre-built in the [releases](https://github.com/stonemason-dev/valletty/releases)
and put in `$HOME/.local/bin/` (%USERPROFILE%/.local/bin/ on Windows)

## Using with git

1. Create a vault

```sh
valletty init
```

2. Configure git to use Valletty

```sh
# Linux
git config --global credential.helper $HOME/.local/bin/valletty
git config --global credential.useHttpPath true

# Windows
git config --global credential.helper %USERPROFILE%/.local/bin/valletty.exe
git config --global credential.useHttpPath true
```

3. Done

When you fetch/pull/push git tries to read the vault.

If the vault does not have the credentials then git will ask you and store them in the vault.

The same vault unlock rules apply for `git fetch/pull/push`.

## Using with .env

1. Create a vault (if you haven't already)

```sh
valletty init
```

2. Encrypt the .env

```sh
valletty enc .env
```

By default `enc` generates a random per-file age password, stores it in the
vault, and removes the plaintext `.env`.

3. Done

Run the command that needs the environment variables using Valletty

```sh
valletty env <COMMAND>
```

The same vault unlock rules apply for `valletty env`.

## Support and compatibility

We are pre v1.0.0, so we might change the CLI interface.

We will always support writing the most recent version of the file formats.

All the released vault and age file formats will be readable in future
versions (including the v0.1.0 formats). When the file formats evolve
they will be upgraded automatically on the first write/list operation.

In other words: you will not lose your credentials when you upgrade.

## Help

Run `valletty --help` for the full help text, including the vault format,
protocol behavior, and security limits. `valletty` also accepts the `help`
command.

### Options

- `--vault PATH` - vault file path
- `--passphrase-file FILE` - read the master passphrase from `FILE`
- `--version` - show version
- `-h`, `--help` - show help

### Commands

- `init [--scrypt-log-n N]` - create an empty version 5 vault (default
  `logN=18`)
- `set --url URL --username USER [--password-stdin]` - add or replace a
  credential
- `list` - list entries without showing passwords
- `remove --url URL --username USER` - delete one credential
- `enc [--manual-password] [--scrypt-log-n N] [--force] FILE` - encrypt `FILE`
  to `FILE.age` (age v1 scrypt); generate a random age password in the vault
  and remove `FILE` by default; `--manual-password` prompts and allows
  keep/delete without a key
- `dec [--force] FILE.age` - decrypt `FILE.age` to `FILE` (keeps `FILE.age`)
- `env [FILE.age] [--] COMMAND [ARG...]` - run `COMMAND` with decrypted
  `.env.age` vars
- `edit FILE.age` - edit encrypted env in `$VISUAL`/`$EDITOR`
- `edit --vault FILE` - edit vault plaintext in `$VISUAL`/`$EDITOR`
- `get | store | erase` - git credential helper protocol
- `unlock [--allow-all] [--timeout SECONDS]` - unlock the shared agent; plain
  unlock grants the current shell process and its descendants for 1 year;
  `--allow-all` grants any process of the same user for 15 minutes; `--timeout`
  overrides; each grant has a fixed deadline that requests never extend; grants
  authorize read-only secret lookups only
- `lock` - stop the shared agent, clear all grants, wipe decrypted material, and
  wait for it to stop; needs no passphrase or grant

### Environment

- `VALLETTY_VAULT` - default vault path
- `VALLETTY_PASSPHRASE` - non-interactive passphrase
- `XDG_RUNTIME_DIR` - agent socket/lock directory

## Details

### Vault location and lifecycle

Valletty keeps everything in one encrypted vault file. Without `--vault` or
`VALLETTY_VAULT`, the path is:

- Linux and FreeBSD: `$XDG_CONFIG_HOME/valletty/vault` when
  `XDG_CONFIG_HOME` is set, otherwise `$HOME/.config/valletty/vault`
- Windows: `%USERPROFILE%/.config/valletty/vault`

The parent directory is created with mode `0700` if missing, and the vault is
written atomically with mode `0600`.

The master passphrase is never stored. If it is forgotten, the vault cannot be
recovered. There is no rekey or passphrase-change command: create a new vault,
copy or re-encrypt the entries you need, and delete the old vault and its
backups. Every write derives fresh keys and salt and atomically replaces the
vault, but an old copy of the vault remains decryptable with the same master
passphrase, so rotation does not revoke a leaked backup.

A vault can hold up to 128 entries, and its serialized plaintext is limited to
1 MiB. Passwords, usernames, hosts, and paths have per-field length limits
enforced when entries are added.

### Passphrase prompts

Interactive vault passphrase prompts show the operation and, for a credential
or file operation, the request context (`PROTOCOL=...`, `URL=...`, and
`USER=...` when a username applies; file operations have no username).
Passwords are never included in prompts or context lines.

- A wrong vault passphrase entered interactively prints an error and
  re-prompts. An explicit source (`VALLETTY_PASSPHRASE` or
  `--passphrase-file`) is not retried and fails immediately when wrong.
- Pressing Enter on a vault passphrase prompt cancels the vault operation
  without changing the vault. For `dec`, `env`, `edit FILE.age`, and
  `enc --manual-password`, an empty vault passphrase skips the vault and
  continues with the separate age password instead. Default `enc` cannot skip
  the vault: it requires an initialized vault and a non-empty passphrase (or
  an active grant) to store or retrieve the generated age password.
- `init` asks for the new master passphrase twice and re-prompts if they do
  not match; an empty passphrase cancels vault creation.
- `set` asks for the credential password twice and re-prompts on mismatch
  unless `--password-stdin` is used; empty credential passwords are rejected.

### Git credentials

The credential helper covers HTTP(S) Git credentials; SSH keys are not handled.
Matching uses the normalized scheme, host (case-insensitive), username (when
Git supplies one), and URL path. With `credential.useHttpPath true`, a stored
entry matches a request when its path is a component prefix of the request
path; the most specific path wins. Without `useHttpPath`, the path is ignored
and one credential covers the whole host, which is why enabling it is
recommended.

Git invokes the helper as `get`, `store`, or `erase`:

- `get` returns the best matching stored credential. If none matches, Git asks
  the user and then calls `store` to save it. If authentication fails, Git may
  call `erase` to remove the rejected credential.
- With an active unlock grant, `get` is served passwordlessly by the agent.
- Without a grant, `get` asks for the vault passphrase directly and decrypts
  locally; it does not start or contact an agent and leaves no reusable grant.
- `store` and `erase` that actually change the vault ask for the vault
  passphrase explicitly, even when an unlock grant exists. A repeated
  identical `store` or matching no-op `erase` can complete without a prompt,
  but changing a credential always writes and therefore stops the agent.
- Agent-served lookups (including file-key lookups for `env`/`dec`/`edit`/`enc`)
  and `store`/`erase` print a one-line request context record to stderr, such
  as `valletty: get: PROTOCOL=https URL=https://example.com/repo USER=alice`;
  file lookups omit `USER`. It contains no password and does not interfere with
  the credential helper protocol on stdout.

`valletty set`, `list`, and `remove` manage the same vault directly, without
Git. `list` never prints passwords and shows encrypted-file key entries as
`file://...` with an empty username (legacy `username=env` file entries are
accepted and normalized to empty). A vault write (including changing
`store`/`erase`) stops any running agent and clears all grants.

### Encrypted files and `.env`

`enc` and `dec` work on any regular file; `.env` is just the common use case.
`enc FILE` writes `FILE.age` next to the canonical input path, refuses symlink
inputs and inputs already ending in `.age`, and refuses to overwrite an
existing `.age` without `--force`. Input files are limited to 16 MiB.
`FILE.age` is a standard age v1 file using only the scrypt password recipient.
Each file has its own age password, separate from the master vault passphrase.

By default `enc` generates a random 256-bit age password (43-character
base64url) and stores it in the vault for the canonical `.age` path, then
removes the plaintext `FILE`. It requires an initialized vault and a non-empty
vault passphrase or an active unlock grant; a missing or uninitialized vault,
an empty vault passphrase, or a random-generator failure aborts without
writing `.age` or removing the source. If a stored entry already exists for
that path, its age password is reused instead of generating a new one. The
generated password is stored before `FILE.age` is written, so after a failed
write the source remains and a retry for the same path reuses the stored
password without rewriting the vault.

`enc --manual-password` prompts for an age password twice instead of
generating one. If a stored entry already exists it is reused. Otherwise the
vault passphrase is requested first (empty input skips storing the password),
then the age password is prompted and confirmed. If the vault passphrase was
entered, the age password is stored in the vault and the original plaintext is
removed; if no key is stored, `enc --manual-password` asks whether to keep or
delete the original file.

`env`, `dec`, and `edit FILE.age` do not generate passwords. An active unlock
grant or the vault passphrase finds the stored password for that canonical
path; if no entry exists, they prompt once for the age password and can store
it when a vault passphrase is provided. File keys are tied to the canonical
path of the `.age` file. Moving or renaming `.env.age` makes the stored entry
unreachable: move it back to restore access, or enter the age password for the
new path if it is known (for example when it was set with
`--manual-password`). A default-generated age password is random and not
shown, so keep default-encrypted files at their original path; moving one
requires restoring it to the path stored in the vault.

`valletty env` without a file argument walks from the current directory toward
the filesystem root and uses the nearest `.env.age`. An explicit file argument
must end in `.age`; `--` separates it from the command. The command receives
the inherited environment with dotenv values overriding existing names
(case-insensitively on Windows), is executed directly without a shell, and its
exit status becomes Valletty's exit status. The dotenv parser accepts blank
lines, `#` comments, an optional `export ` prefix, `KEY=VALUE` with keys
matching `[A-Za-z_][A-Za-z0-9_]*`, single-quoted literal values, double-quoted
values with `\n`, `\r`, `\t`, `\"`, and `\\` escapes, and unquoted values with
surrounding whitespace and ` #` comments stripped. Duplicate keys, invalid
keys, unterminated quotes, or trailing data after quoted values are errors. A
file may contain at most 1024 variables.

`dec FILE.age` writes plaintext `FILE` with mode `0600`, keeps `FILE.age`, and
requires `--force` to overwrite an existing output file.

`edit FILE.age` writes
plaintext to a temporary `<FILE>.age.edit...` file next to the target, runs
`$VISUAL` (or `$EDITOR`), re-encrypts only if the contents changed, and wipes
and removes the temporary file afterward. If the process is killed or crashes
while the editor is open, the temporary plaintext may remain on disk.
`edit --vault FILE` similarly edits the plaintext representation of a vault and
writes it back encrypted if changed. Both `edit` forms check that
`$VISUAL`/`$EDITOR` is available before prompting for the passphrase. Neither
`edit` nor `dec` can make plaintext disappear from copies, backups, filesystem
journals, or SSD snapshots created before it is removed.

```
EDITOR=nano valletty edit FILE.age
EDITOR=notepate valletty.exe edit FILE.age
```

### Unlocking in practice

The agent is a per-user background process started by `unlock`. It holds its
own copy of the derived encryption key, never the master passphrase. It is
shared by processes that satisfy a grant, and it disappears on reboot or
`valletty lock`.

Plain `unlock` anchors its grant to the immediate parent shell of the
`valletty unlock` invocation (or the shell behind a transient Git Bash proxy on
Windows) and to that shell's descendants. Unlocking in one terminal does not
unlock another terminal. Closing the anchored shell, exceeding the timeout, any
successful vault write, or `valletty lock` ends the grant. Requests never extend
a deadline; each grant has a fixed expiry.

`unlock --allow-all` creates only a global grant, with no shell anchor, for any
process running as the same user (including another session on Windows). It
survives the shell exiting, and lasts 15 minutes by default. `--timeout`
overrides either default up to one year. Grants authorize only read-only secret
lookups against the bound vault; they never authorize listing, writing, or
management commands.

`valletty lock` needs neither the passphrase nor a grant. It stops the agent,
clears all grants, wipes its decrypted material, and waits for it to exit. Use
it immediately if you used `--allow-all` or shared a shell with untrusted
tools.

### Security model and limits

Valletty is meant to reduce accidental exposure: credentials and `.env` data
are not stored as plaintext files, and an AI agent or shell tool without a
grant cannot extract them through the Git helper or the `"env"` commands. It is
not a boundary against a malicious process running as the same user:

- While a grant is active, any process in its grant scope can fetch secrets via
  read-only lookups. `--allow-all` exposes them to every same-UID process until
  the timeout expires.
- Same-user processes, root, the kernel, debuggers, swap, and hibernation can
  read decrypted memory or files from your user session.
- `VALLETTY_PASSPHRASE` and passphrase files are readable by same-user
  processes that can see the environment or open the file. A passphrase file
  must be a regular, non-group/world-readable file on POSIX (`0600`); on
  Windows the OS ACL applies. Prefer interactive prompts when an untrusted
  same-user agent is running, and do not put the passphrase in shell history
  or an environment inherited by that agent.
- Old vault backups remain decryptable with the same passphrase. The Git state
  token contains an offline-checkable verifier for one credential, and schema
  rollback or tampered backups are outside the tool's protection.
- On Windows, plain-unlock shell ancestry is best effort: a deliberate same-user
  process can spoof ancestry or reuse handles. On all platforms, the agent's
  promise is convenience against accidental exposure, not isolation from a
  hostile same-user actor.

### Build, test and platforms

Supported targets are Linux (the default native build is a static-pie musl
executable), FreeBSD, and Windows. macOS is not configured as a supported
target (no hardware available to test it).

`zig build` writes to `zig-out/bin/valletty`; `zig build install` also
copies it to `$HOME/.local/bin` (or `%USERPROFILE%\.local\bin` on Windows) on
native builds. The binary embeds a version derived from `build.zig.zon` and the
current git commit when available.

Development commands are `zig build test` for the unit and crypto tests and
`zig build fuzz` for the parser fuzz targets. On Linux GNU hosts, sanitized
development builds (`zig build fuzz` by default, or `zig build test
-Dsanitize=true`) need a host `cc`, `gcc`, or `clang` driver with the
ASan/UBSan runtime libraries (`libasan.so` and `libubsan.so`) installed; the
build invokes it only to locate and copy those runtimes, not to compile
Valletty. Plain `zig build`, `zig build install`, and `zig build test` without
`-Dsanitize=true` do not need a host C compiler. Valletty is MIT licensed.

## Technical details

Vault version 5 uses a ChaCha20-Poly1305 payload and derives K_enc and K_auth
with HKDF-SHA-256 from a scrypt master and a fresh visible salt per write; the
header stores scrypt logN/r/p (default logN=18; `init --scrypt-log-n` chooses).
The agent holds only K_enc and its bound salt identity, never the master
passphrase or K_auth, and serves one selected credential per granted request.
K_auth is held only by passphrase-holding clients. Every successful write
rotates the salt, nonce, and both keys, saves atomically, and stops/locks any
running agent. Only version 5 vaults are supported. There is no rekey or
passphrase-change command: create a new vault to change the passphrase.

`list`, `set`, `remove`, `store`, and `erase` run client-side and never use the
passphrase agent. `list`, `set`, `remove`, and `store`/`erase` when they must
compare or write require an explicit passphrase; `list` is read-only on version
5, while `set`, `remove`, and changing `store`/`erase` writes rotate the salt,
nonce, and keys, save atomically, and stop/lock any running agent.

When Git negotiates `capability[]=state`, `get` emits `capability[]=state`
before any dependent field and returns a `vlh1` state token in `state[]`;
without negotiation the output is unchanged. A valid matched token makes store
of that exact credential (same normalized context, username, and password) exit
0 with no output, passphrase, vault read/write, rekey, agent contact, or grant
change, including when get matched a shorter path prefix, so no duplicate entry
is added. A local passphrase get plus the same store asks one passphrase total;
a passwordless agent-grant get plus the same store asks zero. A valid no-match
token makes erase with the same request context exit 0 similarly (a no-username
token covers any erase username; a named username must match or falls back).
Valid matched erase takes the normal explicit-passphrase remove/rekey/lock path.
A valid no-match token never suppresses store; a changed password, username, or
URL/context writes normally. Missing, malformed, wrong-prefix, or non-matching
state falls back to one explicit passphrase comparison (never the agent); a
same-credential store or no-match erase exits 0 without writing, rekeying, or
locking the agent, while a change reuses that passphrase for one normal write.

The state token is neither a credential nor an authorization and is not secret
or authenticated. Its salted password verifier permits offline guessing of that
one credential if the token is observed; a forged token can only suppress a
store/erase no-op decision, never authorize secrets, writes, grants, or agent
requests; and no vault hash or concurrent-change revalidation occurs on the fast
path.

Grants use mutual challenge-response authentication and authorize only
one-credential get requests. A get with an explicit passphrase source or without
an active grant prompts for the passphrase and decrypts locally; it never sends
a one-shot request to an agent, never spawns an agent, and leaves no reusable
authorization, so a second request asks again.

Honest limits: a compromised/host process or memory disclosure of K_enc affects
only that vault version until the next write/lock while old backups remain
decryptable; a passwordless grant client cannot cryptographically verify a fake
agent and relies on OS peer checks (a fake can deny service, observe metadata,
or forge a credential, but cannot fetch stored tokens through the get-only
protocol); same-UID/root/kernel/session/hibernation, passphrase
file/environment readers, and rollback to an old valid vault remain outside the
tool.

Windows shares the same v5 vault, ChaCha20-Poly1305 split-key, get-only policy,
client-side management, and full binary protocol with mutual agent
authentication over a per-user local named pipe. The pipe name is derived from
the current user SID, its DACL allows only the current user, it rejects remote
clients, the first instance uses `FILE_FLAG_FIRST_PIPE_INSTANCE`, and at most 32
overlapped bounded connections are served. Peer identity comes from the kernel
`GetNamedPipeClientProcessId` and `GetNamedPipeServerProcessId` process IDs plus
token owner SID, integrity level >= the daemon, and session checks (shell grants
require the daemon/anchor session; `--allow-all` accepts any same-UID session).
The loopback listener, runtime info token/PID file, and client-reported PID are
removed; only `agent.lock` remains as the startup/replacement mutex. Lock
connects, sends LOCK, and waits for the kernel-identified server process to
exit.

Plain unlock on Windows creates a best-effort shell grant for the immediate
parent shell (skipping a transient MSYS fork proxy on Git Bash) and ordinary
descendants (process snapshot ancestry with creation-time monotonic checks,
depth 64, anchor liveness including exited/signaled state, session match, 1 year
default). It is an accidental-exposure restriction, not a strong same-user
security boundary and not Linux-equivalent: a deliberate same-UID process can
spoof ancestry with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` or handle rights, and
the kernel client PID identifies the pipe opener, not necessarily a later
handle user. These are accepted honest limits; OutsideIn or dedicated protected
shells are future/out of scope.
