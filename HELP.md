# MaelstromSSH — Help & Reference

A Rust SSH/SFTP client with three front-ends (`maelstromssh` CLI, `maelstromssh-gui`
graphical UI, `maelstromssh-web` browser UI, which replaces the former
`maelstromssh-tui` terminal UI) all driven by one UI-agnostic engine
(`maelstromssh-core`).

- Workspace: the repository root (`maelstromssh/`)
- Crates: `core/` (library), `cli/`, `gui/`, `web/` (binaries)
- Config dir: `~/.config/maelstromssh/profiles/*.toml`

---

## 1. Build

```bash
cd maelstromssh
cargo build --release            # builds all three binaries
cargo test --workspace           # run the test suite
```

Binaries end up in `target/release/` (or `target/debug/` after `cargo build`).

Install and packaging (see the `Makefile`):

| Command | Result |
|---|---|
| `make` | `cargo build --release --locked` |
| `sudo make install` | binaries, `.desktop` entry, icons, docs and licenses under `/usr/local` (`PREFIX=`, `DESTDIR=` supported) |
| `make uninstall` | removes what `install` copied (same `PREFIX`) |
| `make dist` | `dist/maelstromssh-<ver>-<arch>-linux.tar.gz` + `.sha256` |
| `make deb` | `dist/maelstromssh_<ver>-1_<arch>.deb` (needs `cargo install cargo-deb`) |

`packaging/aur/PKGBUILD` builds an Arch package from a release tag
(`cd packaging/aur && makepkg -si`). The repository is private, so it clones
the tag over SSH and needs your GitHub key; it is not suitable for the AUR.

CI (`.github/workflows/ci.yml`) runs `cargo fmt --check`, clippy with
`-D warnings`, the tests and `cargo audit` on every push to `main` and every
pull request.
Pushing a `v*` tag that matches the `Cargo.toml` version
(`.github/workflows/release.yml`) publishes a GitHub release with the
tarball and the `.deb`.

Releasing:

1. Bump `version` in the root `Cargo.toml`, run `cargo build` to update
   `Cargo.lock`, add a `## X.Y.Z — date` section to `CHANGELOG.md` (it
   becomes the release notes), and commit.
2. `git tag vX.Y.Z && git push origin main vX.Y.Z`.
3. Update `pkgver` in `packaging/aur/PKGBUILD`, then run
   `makepkg --printsrcinfo > .SRCINFO`.

---

## 2. Authentication methods

Every front-end shares the same `--auth` selection. The value applies per
connection; a profile stores it for reuse.

| `--auth` value | Meaning |
|---|---|
| `auto` | Like OpenSSH: `ssh-agent` keys, then key files, then keyboard-interactive or a password prompt (whatever the server accepts). |
| `password` | Prompt for a password (never stored in a profile). Up to 3 attempts. |
| `key` | Public-key auth; needs `-i/--identity <PATH>` (OpenSSH format). Prompts for a passphrase if the key is encrypted. |
| `agent` | Delegate to a running `ssh-agent` (via `$SSH_AUTH_SOCK`); every identity is tried. |
| `keyboard-interactive` | Server-driven prompts, e.g. password followed by a 2FA/OTP code. |

The **default** is `auto`. Without `-i` it tries the agent, then the default
keys `~/.ssh/id_ed25519`, `~/.ssh/id_ecdsa` and `~/.ssh/id_rsa`. With `-i` that
key is tried first, then the agent. The same key is never offered twice, and
a key's passphrase is only asked for once the server accepts the key. An empty
passphrase (or three wrong ones) skips that key and moves on, like OpenSSH. Use
`--auth key` to try *only* the given key. When everything fails, the error
lists what was tried and which methods the server accepts.

Host keys are verified against `~/.ssh/known_hosts` (trust-on-first-use with a
confirmation prompt; a *changed* key is always rejected). Host certificates
are not supported yet and are rejected with an explanation.

---

### `~/.ssh/config`

When connecting to a `TARGET` (not `--profile`), `~/.ssh/config` and then
`/etc/ssh/ssh_config` are read, as OpenSSH does, so host aliases work:

```
Host web
    HostName 10.0.0.5
    User deploy
    Port 2222
    IdentityFile ~/.ssh/web_key
```

`maelstromssh connect web` then connects to `deploy@10.0.0.5:2222` with that key.

- Supported: `Host` (with `*`, `?` and `!` patterns), `Match` (`all`, `host`,
  `originalhost`, `user`, `localuser`, `final`; others never match),
  `Include` (with globs), `HostName`, `User`, `Port`, `ProxyJump` (single or
  comma-separated multi-hop chains, plus `ProxyJump none`), and `IdentityFile`
  (with `~` and the `%h %n %r %u %p %d %%` tokens).
- The first value found wins; `IdentityFile`s add up. `IdentityFile`s that
  don't exist are skipped.
- Command-line `user@`, `-p`, `-i`, `-J` and `--auth` take priority.
- `ProxyCommand` and `CertificateFile` are not supported. You get a warning
  when they apply. Other keywords are ignored silently.
- A malformed file is an error that names the file and line.

---

## 3. CLI — `maelstromssh`

```
maelstromssh <SUBCOMMAND>
```

### `connect` — open an interactive shell

```
maelstromssh connect [TARGET] [OPTIONS]
```

| Argument / flag | Description |
|---|---|
| `TARGET` | `user@host`, or just `host` (defaults to `$USER`). Omit when using `--profile`. |
| `-p, --port <PORT>` | Port (default `22`). |
| `-i, --identity <PATH>` | Private key to try first (`~` is expanded). |
| `--profile <NAME>` | Load settings from a saved profile (conflicts with `TARGET`). |
| `--auth <AUTH>` | Auth method (default `auto`, see §2). |
| `-L, --local-forward <SPEC>` | Local forward `[bind:]port:host:hostport` (repeatable). |
| `-R, --remote-forward <SPEC>` | Remote forward `[bind:]port:host:hostport` (repeatable). |
| `-D, --dynamic-forward <SPEC>` | SOCKS5 forward `[bind:]port` (repeatable). |
| `--log <FILE>` | Save the session output to `FILE` (see *Session logs* below). |

```bash
maelstromssh connect user@example.com
maelstromssh connect -i ~/.ssh/id_ed25519 git@github.com
maelstromssh connect --profile prod-web

# Port forwarding
maelstromssh connect -L 8080:localhost:80 user@example.com        # local
maelstromssh connect -R 9000:db.internal:5432 user@example.com    # remote
maelstromssh connect -D 1080 user@example.com                     # SOCKS5 proxy
maelstromssh connect -L 127.0.0.1:8080:localhost:80 user@host     # bind a specific local addr
```

With a serial, Telnet or raw profile, `connect --profile NAME` opens that
instead (see `serial`, `telnet` and `raw` below); port forwards are refused
there.

#### Session logs

`connect`, `serial`, `telnet` and `raw` take `--log FILE`: everything the
session prints (what you see on screen, including the echo of what you
type) is appended to `FILE`, between a line saying what was connected and
when, and a line saying when it ended. Escape sequences (colors, cursor
moves) are kept, so `cat` or `less -R` shows the log much as it looked.
Telnet negotiation is not logged.

- If `FILE` is a folder, the log is named `HOST-YYYYMMDD-HHMMSS.log` in it.
- As in PuTTY, `&H` (host, or the device name for serial), `&P` (port),
  `&Y`, `&M`, `&D` (date) and `&T` (time, `HHMMSS`) in the name are filled
  in; `&&` is a `&`.
- New files are readable only by you (mode 600). The log can contain
  anything shown on screen; passwords you type are usually not echoed
  and so are not logged, but Telnet servers may echo what you type.

```bash
maelstromssh connect user@host --log session.log
maelstromssh serial /dev/ttyUSB0 -b 115200 --log ~/logs              # ~/logs/ttyUSB0-20261024-101500.log
maelstromssh telnet switch.lan --log '~/logs/&H-&Y&M&D.log'          # one file per switch per day
```

### `serial` — open a serial (COM) port

```
maelstromssh serial <DEVICE> [OPTIONS]
maelstromssh serial --list
```

| Argument / flag | Description |
|---|---|
| `DEVICE` | The port, e.g. `/dev/ttyUSB0` (USB adapters), `/dev/ttyACM0` (USB CDC, many dev boards), `/dev/ttyS0` (built-in). |
| `-b, --baud <BAUD>` | Speed (default `9600`). |
| `--data-bits <5-8>` | Default `8`. |
| `--parity <none\|odd\|even>` | Default `none`. |
| `--stop-bits <1\|2>` | Default `1`. |
| `--flow <none\|software\|hardware>` | Flow control: XON/XOFF or RTS/CTS (default `none`). |
| `-l, --list` | List this machine's serial ports and exit. |

While connected, **Ctrl-]** is the escape key: **Ctrl-] q** quits,
**Ctrl-] b** sends a break (e.g. to enter a router's ROM monitor), and
**Ctrl-] Ctrl-]** sends a Ctrl-] to the device. The port is opened
exclusively, so a second program can't open it at the same time.

```bash
maelstromssh serial --list
maelstromssh serial /dev/ttyUSB0 -b 115200
maelstromssh serial /dev/ttyS0 -b 9600 --parity even --stop-bits 2 --flow hardware
```

"Permission denied" means you are not in the group that owns the device
(`ls -l /dev/ttyUSB0`): `uucp` on Arch/CachyOS, `dialout` on Debian, Ubuntu
and Fedora. Add yourself with `sudo usermod -aG uucp $USER`, then log out
and back in. To try it without hardware, make a virtual cable with
`socat -d -d pty,raw,echo=0 pty,raw,echo=0` and open one of the two
`/dev/pts/N` devices it prints, e.g. with `maelstromssh serial`, and the
other one with a second program.

### `telnet` and `raw` — Telnet and raw TCP connections

```
maelstromssh telnet <HOST> [PORT]     # PORT defaults to 23
maelstromssh raw <HOST> <PORT>
```

`telnet` speaks the Telnet protocol: it asks the server to echo and to work
a character at a time, sends the window size (and updates it when the
terminal is resized) and the terminal type (`$TERM`), and escapes the
bytes it sends. `raw` passes bytes both ways unchanged, e.g. for
serial-over-IP adapters or testing a service.

The keys are the same as for `serial`: **Ctrl-] q** quits, **Ctrl-] b**
sends a break (Telnet `IAC BREAK`; raw has none), **Ctrl-] Ctrl-]** sends
Ctrl-].

Telnet is **not encrypted**: anyone on the network path can read the
session, passwords included. Use it only for equipment that has nothing
else, on a network you trust.

```bash
maelstromssh telnet 192.168.1.1
maelstromssh telnet switch.lan 2323
maelstromssh raw 192.168.1.50 4001
```

### `profile` — manage saved profiles

```
maelstromssh profile add <NAME> <TARGET> [OPTIONS]
maelstromssh profile list
maelstromssh profile show <NAME>
maelstromssh profile rm <NAME>
```

`add` options: `-u, --user <USER>`, `-p, --port <PORT>`, `--auth <AUTH>`,
`-i, --identity <PATH>`, `-L`/`-R`/`-D` (forward specs, repeatable).
With `--serial`, `TARGET` is a device and the line is set with the
`serial` flags (`-b`, `--data-bits`, `--parity`, `--stop-bits`, `--flow`).
With `--telnet` (port 23 unless `-p` is given) or `--raw` (`-p` required),
`TARGET` is a host name or address.

```bash
maelstromssh profile add mybox user@10.0.0.5 -p 2222 -i ~/.ssh/id_ed25519
maelstromssh profile add switch /dev/ttyUSB0 --serial -b 9600
maelstromssh profile add oldrouter 192.168.1.1 --telnet
maelstromssh profile add ser2net 192.168.1.50 --raw -p 4001
maelstromssh profile list
maelstromssh profile show mybox
maelstromssh profile rm mybox
```

### `keygen` — generate an SSH keypair

```
maelstromssh keygen [OPTIONS]
```

| Flag | Description |
|---|---|
| `-o, --output <PATH>` | Private key path; the public key is written to `<path>.pub` (default `id_ed25519` / `id_rsa` by type). |
| `-c, --comment <COMMENT>` | Key comment (default empty). |
| `-t, --type <ed25519\|rsa>` | Key type (default `ed25519`). |
| `-b, --bits <BITS>` | RSA modulus size in bits (default `3072`; ignored for ed25519). |

```bash
maelstromssh keygen                               # ed25519 -> id_ed25519
maelstromssh keygen -t rsa                        # rsa (3072) -> id_rsa
maelstromssh keygen -t rsa -b 4096 -o ~/.ssh/id_rsa -c "me@host"
```

### `known-hosts` — inspect and remove trusted server fingerprints

```bash
maelstromssh known-hosts list
maelstromssh known-hosts remove example.com
maelstromssh known-hosts remove "[example.com]:2222"
maelstromssh known-hosts remove 12                # by 1-based line number
```

### `sftp` — transfer files

One-shot (scriptable) or interactive. Shares the `--port`/`--identity`/
`--profile`/`--auth` options with `connect`.

```bash
maelstromssh sftp user@host                      # interactive shell
maelstromssh sftp user@host get app.log          # download to ./app.log
maelstromssh sftp user@host get -c app.log       # resume partial download
maelstromssh sftp user@host get app.log /tmp/a   # download to a specific path
maelstromssh sftp user@host put ./app.log app.log
maelstromssh sftp user@host put -c ./app.log     # resume partial upload
maelstromssh sftp user@host ls /var/log
maelstromssh sftp user@host rm app.log
maelstromssh sftp user@host mkdir backups
maelstromssh sftp user@host rename old.txt new.txt
```

One-shot subcommands: `get [-c|--resume] <remote> [local]`, `put [-c|--resume] <local> [remote]`,
`ls [path]`, `rm <path>`, `mkdir <path>`, `rename <from> <to>`.

Interactive shell commands:

| Command | Description |
|---|---|
| `get [-c|--resume] <remote> [local]` | download a file (optional resume) |
| `put [-c|--resume] <local> [remote]` | upload a file (optional resume) |
| `ls [path]` / `cd <path>` / `pwd` | remote listing/navigation |
| `rm` / `mkdir` / `rmdir` / `rename` | remote mutations |
| `lls [path]` / `lcd <path>` / `lpwd` | local listing/navigation |
| `help` / `exit` | help / quit |

Transfers stream in 64 KiB chunks (no whole-file buffering); single files
only (recursive directory transfer is not implemented yet). When running
interactively on a terminal, live transfer progress (bytes transferred, total,
percentage, and speed) is printed to stderr.

---

## 4. GUI — `maelstromssh-gui`

Graphical window (`egui`/`eframe`). Authentication (password/passphrase/2FA
prompts and host-key confirmation) happens **inside the window**, so it can be
launched from a desktop menu without a terminal.

```
maelstromssh-gui [TARGET] [OPTIONS]
```

| Argument / flag | Description |
|---|---|
| `TARGET` | `user@host`, `host`, or serial device path with `--serial`. |
| `-p, --port <PORT>` | Port (default `22` for SSH, `23` for Telnet). |
| `-i, --identity <PATH>` | Private key to try first (`~` is expanded). |
| `-J, --jump <JUMP>` | Jump host(s) (`[user@]host[:port][,...]`). |
| `--profile <NAME>` | Load a saved profile (SSH, serial, Telnet or raw TCP). |
| `--auth <AUTH>` | Auth method (default `auto`, see §2). |
| `--serial` | Open `TARGET` as a serial port (`-b`, `--data-bits`, `--parity`, `--stop-bits`, `--flow`). |
| `--telnet` | Connect over Telnet. |
| `--raw` | Open a raw TCP connection (requires `-p`). |
| `--log <FILE>` | Save all session output to `FILE` (or a dated file inside a folder). |
| `-L/-R/-D <SPEC>` | Port forwards, same syntax as `connect` (SSH only, repeatable). |

```bash
maelstromssh-gui                      # opens the connect form
maelstromssh-gui user@example.com
maelstromssh-gui -i ~/.ssh/id_ed25519 git@github.com
maelstromssh-gui --profile mybox
maelstromssh-gui --serial /dev/ttyUSB0 -b 115200 --log ~/logs
```

Without a `TARGET` or `--profile`, the window opens on a **connect form**. Choose
**SSH**, **Serial**, **Telnet**, or **Raw TCP** (or pick a saved profile),
optionally tick **Save output** to log the session, and click **Connect**.
Detected serial ports and `~/.ssh/config` aliases are offered as one-click
buttons. To keep the filled-in fields, type a name next to **Save as profile**
and click **Save**. With a profile selected, **Delete profile** removes it
(click **Confirm delete** to finish). While connected to a serial port or Telnet server, the status bar has
a **Send break** button. When a connection fails, **Change…** returns to the
form, prefilled.

On SSH connections the status bar has three buttons:

- **Files (SFTP)** — browse folders, download, upload to the current folder,
  rename, delete and create folders. Transfers run asynchronously in a non-blocking
  transfer queue with live progress bars, speed metrics, cancel, and resume
  support. If a partial target file is detected when starting a transfer, a one-click
  Resume option is provided. The status bar button updates with the active transfer
  count: `Files (SFTP) (N)`.
- **Forwards** — add `-L`/`-R`/`-D` forwards (same syntax as the CLI) and stop
  them while connected. `-L/-R/-D` on the command line and a profile's
  forwards start on connect.
- **Keys** — open the *SSH keys* manager while connected.

The connect form includes **SSH keys…** and **Known hosts…** buttons to open floating management windows. The **SSH keys** window lists public keys found in `~/.ssh`, copies public keys to the clipboard, and generates new Ed25519 or 3072-bit RSA keypairs. The **Known hosts** window lists trusted server fingerprints in `~/.ssh/known_hosts` and lets you remove outdated host entries with two-click confirmation.

Command snippets (the same `~/.config/maelstromssh/snippets.toml` the web UI uses) are in the **Snippets** window: **Snippets…** on the connect form or **Snippets** in the status bar while connected. Click a snippet's name to paste it into the active tab; snippets marked *Press Enter after pasting* run straight away. Add, edit and delete snippets in the same window (deleting takes a second click).

Multiple sessions run in tabs within the single window. The top tab bar shows a tab for each session with a colored status dot (green for connected, yellow for connecting or waiting for input, red for failed, gray for setup), an attention badge (`!`) when an authentication prompt is waiting in an inactive tab, the session title, and a `×` close button. The `+` button opens a new connection tab. Closing a running connection prompts for confirmation before disconnecting; closing the last remaining tab quits the application.

In-window controls:

| Action | How |
|---|---|
| Type / run commands | normal typing |
| Interrupt / EOF | `Ctrl+C` · `Ctrl+D` |
| Paste | `Ctrl+V` or `Ctrl+Shift+V` |
| New tab | `Ctrl+Shift+T` (or `+` on the tab bar) |
| Close tab | `Ctrl+Shift+W` (or `×` on the tab pill) |
| Next / previous tab | `Ctrl+PageDown` / `Ctrl+PageUp` |
| Scroll back | mouse wheel, or `Shift`+`↑/↓`/`PgUp`/`PgDn` |
| Quit | `Ctrl+Shift+Q` (or close the window) |
| Resize remote terminal | resize the window |

Arrows / Home / End / F-keys / `Alt`+key are forwarded; mouse reporting
(vim/tmux) and bracketed paste are supported.

---

## 5. Web UI — `maelstromssh-web`

A small local web server; the browser is the screen (replaces the former
`maelstromssh-tui` terminal UI).

```
maelstromssh-web [TARGET] [OPTIONS]
```

| Argument / flag | Description |
|---|---|
| `TARGET` | Optional `user@host`, `host`, `~/.ssh/config` alias, or serial device with `--serial`. Opens in the first tab (or a new tab in a running `--app` instance). |
| `-p, --port <PORT>` | Local HTTP listen port on `127.0.0.1` (default `8022`, or any free port if taken). |
| `--no-browser` | Print the login link without opening a browser. |
| `--app` | Launch as a desktop app: reuse a running `--app` instance and exit 60 seconds after its last tab closes. |
| `--profile <NAME>` | Load a saved profile (SSH, serial, Telnet or raw TCP). |
| `--target-port <PORT>` | Remote SSH, Telnet or raw TCP port (default `22` for SSH, `23` for Telnet; required for `--raw`). |
| `-i, --identity <PATH>` | Private key to try first (`~` is expanded). |
| `-J, --jump <JUMP>` | Jump host(s) (`[user@]host[:port][,...]`). |
| `--auth <AUTH>` | Auth method (default `auto`, see §2). |
| `--serial` | Open `TARGET` as a serial port (`-b/--baud`, `--data-bits`, `--parity`, `--stop-bits`, `--flow`). |
| `--telnet` | Connect over Telnet. |
| `--raw` | Open a raw TCP connection (requires `--target-port`). |
| `-L/-R/-D <SPEC>` | Port forwards, same syntax as `connect` (SSH only, repeatable). |
| `--log <FILE>` | Save all session output to `FILE` (or a dated file inside a folder; `&H/&P/&Y/&M/&D/&T` placeholders supported). |

It listens on **127.0.0.1 only** (port 8022, or a free port if that is
taken), prints a login link with a random token, and opens it in your
browser as normal browser tabs until you stop it with `Ctrl-C`. The page
remembers the token in that browser; restarting the server makes old links
invalid, and the page then asks for the new one. When started without a
`TARGET` or `--profile`, it opens on the welcome screen.

- **Optional app mode (`--app`)**: `maelstromssh-web --app` (also launched
  from the **MaelstromSSH Web** desktop menu entry) is opt-in for desktop
  use. If an `--app` instance is already running for your user, launching
  `maelstromssh-web --app` again hands off to that server over a private
  Unix socket in `$XDG_RUNTIME_DIR/maelstromssh` instead of starting another
  one (and refuses a conflicting `--port`). An `--app` server exits
  automatically 60 seconds after its last browser tab is closed. Without
  `--app`, no runtime directory, lock, control socket, or idle timer is
  created and the server never auto-exits.

- **Connect**: *New connection* (`user@host` or an ssh_config alias, optional
  port, key file, auth method, jump host, and initial `-L`/`-R`/`-D`
  forwards), a saved profile, or a `~/.ssh/config` alias from the sidebar.
  Each connection is a tab. Login prompts (passphrase, password, 2FA,
  unknown host key) appear as dialogs, and closing a live tab asks for
  confirmation. On narrow windows, the `☰` button in the tab bar opens the
  sidebar.
- **Serial ports**: choose *Serial* in *New connection* or in a profile, or
  pass `--serial` on the command line. The device field suggests the ports
  found on this machine; set speed, data bits, parity, stop bits and flow
  control. Serial tabs have a *Send break* button instead of Files and Port
  forwards.
- **Telnet and raw TCP**: choose *Telnet* or *Raw* (or pass `--telnet` /
  `--raw`) and enter the host and port (Telnet defaults to 23). Telnet tabs
  have *Send break*; neither has Files or Port forwards.
- **Terminal & shortcuts**: `xterm.js`, resized with the window. Closed
  connections show a *Reconnect* button. `Ctrl+Shift+C` copies the active
  terminal selection, and `Ctrl+Alt+S` opens the searchable snippet picker.
  The browser tab title tracks the active connection and its state (`⟳`
  connecting, `✕` closed), inactive tabs show an activity dot on new output,
  and a terminal bell while unfocused adds `🔔` to the page title until the
  tab is focused. Pasting multi-line text into a live terminal shows a
  preview and asks for confirmation unless bracketed paste mode is active
  (clicking snippets does not prompt). Use the toolbar `−` / `14px` / `+`
  buttons or `Ctrl+Alt+-` / `Ctrl+Alt+0` / `Ctrl+Alt+=` to change the
  terminal font size (8–32 px, saved in the browser).
- **Server restart / disconnect**: if the local `maelstromssh-web` server
  stops answering, an overlay explains how to start it again from the menu
  or terminal and offers a *Try again* button for a single check.
- **Session logs**: tick *Save a log of the session output* in *New
  connection* to log into `~/.local/share/maelstromssh/logs/`
  (`HOST-YYYYMMDD-HHMMSS.log`, mode 600), or pass `--log <FILE>` on the
  command line for a custom path; the tab shows *Logging*, with the file's
  path when you hover over it.
- **Files**: browse, upload (button or drag and drop, showing bytes/percentage/speed
  and a per-file `×` cancel button), download, rename, delete, new folder.
  Transfers stream over the same SSH connection. SFTP transfer resume is not
  supported in the browser (browser limitation — browsers cannot read or
  append to arbitrary local file paths; use `maelstromssh sftp` or
  `maelstromssh-gui` when you need resume).
- **Port forwards**: add `-L`/`-R`/`-D` forwards on connect or while
  connected, and stop them while connected. A profile's forwards start on
  connect.
- **Profiles**: `+` creates one (SSH, serial, Telnet or raw, including auth
  method and forwards), the ✎ button edits or deletes one. Forwards are
  entered one per line, e.g. `-L 8080:localhost:80`.
- **Snippets**: saved commands in the sidebar (`~/.config/maelstromssh/snippets.toml`).
  Clicking one pastes it into the active terminal, or runs it if *Run
  immediately* is ticked. Press `Ctrl+Alt+S` or click *Snippets…* in the
  toolbar to filter and send a snippet with the keyboard (`↑`/`↓`, `Enter`,
  `Esc`).
- **SSH keys** and **Known hosts** (sidebar footer): list the public keys in
  `~/.ssh`, generate a new Ed25519 or RSA keypair, and view or remove trusted
  server fingerprints.

Security: every request must carry the token and name this server in `Host`
(blocks DNS rebinding); WebSockets and changes must come from the app's
own page (`Origin` check). The browser is opened through a private (0600)
redirect file, so the token never appears in a process list. In `--app` mode
the token is never printed to standard output or stored in a persistent
instance file, and the page keeps the token in per-tab `sessionStorage`
instead of `localStorage`. Passwords are never stored. Threat model: other
local users are kept out; programs running as the same user are trusted (as
they can read `~/.ssh` anyway).

The token travels in a request header, never in a cookie: browsers send
cookies for 127.0.0.1 to every port, so other programs there could read it.
In the link it sits after `#`, a part browsers never send to a server.
Downloads use one-time links that expire after a minute.

---

## 6. Profiles (file format)

Profiles are TOML files at `~/.config/maelstromssh/profiles/<name>.toml`.

```toml
name = "mybox"
host = "10.0.0.5"
port = 2222
user = "admin"
auth = { method = "public_key", key_path = "/home/me/.ssh/id_ed25519" }

# optional:
forwards = [
  { kind = "local", bind_host = "127.0.0.1", bind_port = 8080, dest_host = "localhost", dest_port = 80 },
]
terminal = { term_type = "xterm-256color", scrollback_lines = 10000 }
```

`auth` methods serialize as `auto` (with optional `identities`), `password`,
`public_key` (with `key_path`), `agent`, or `keyboard_interactive`. `auth`,
`forwards` and `terminal` are optional; a missing `auth` means `auto`.

A serial profile has `protocol = "serial"` and the device as `host`:

```toml
name = "switch"
protocol = "serial"
host = "/dev/ttyUSB0"
serial = { baud = 9600, data_bits = 8, parity = "none", stop_bits = 1, flow_control = "none" }
```

`protocol` defaults to `"ssh"`. Every `serial` field is optional (9600 8N1,
no flow control); `parity` is `none`, `odd` or `even`, `flow_control` is
`none`, `software` (XON/XOFF) or `hardware` (RTS/CTS).

Telnet and raw profiles have `protocol = "telnet"` or `"raw"`, a `host` and a
`port`:

```toml
name = "oldrouter"
protocol = "telnet"
host = "192.168.1.1"
port = 23
```

---

## 7. Core library (`maelstromssh-core`) — functions

The engine every front-end uses. No UI/rendering code lives here.

### `config` — persisted profiles

- `Profile { name, protocol, host, port, user, auth, forwards, serial, terminal }`; `Profile::new(name)` for defaults
- `Protocol::{ Ssh, Serial, Telnet, Raw }` (`name()`, `is_tcp()`, `default_port()`); `SerialSettings { baud, data_bits, parity, stop_bits, flow_control }` (`check()`, displays as `9600 8N1`), `Parity`, `FlowControl`
- `AuthMethod::{ Auto{identities}, Password, PublicKey{key_path}, Agent, KeyboardInteractive }` (default `Auto` with no identities)
- `ForwardRule { kind, bind_host, bind_port, dest_host, dest_port }` / `ForwardKind::{ Local, Remote, Dynamic }`
- `TerminalSettings { term_type, scrollback_lines, color_scheme }`
- `ProfileStore` — `new(dir)`, `default_location()`, `list()`, `load(name)`, `save(&profile)`, `delete(name)`
- `check_profile_name(name)` — names are letters, digits, `.`, `_`, `-` (no leading dot)
- `parse_forward(spec, kind) -> ForwardRule` / `forward_spec(&rule) -> String` — `-L/-R/-D` spec syntax

### `keys` — key generation & import/export

- `generate(KeyKind, comment) -> PrivateKey`
- `load_openssh(path, passphrase) -> PrivateKey`
- `save_openssh(&PrivateKey, path)`
- `KeyKind::{ Ed25519, Rsa{bits} }` (RSA min 2048 bits)
- `HashAlg::{ Sha256, ... }` (re-exported)
- `keys::agent` — `connect_env()`, `list_identities(agent)` for `ssh-agent` (`$SSH_AUTH_SOCK`)

### `target` / `prompt` — shared front-end plumbing

- `TargetArgs { target, port, identity, profile, auth }` (`clap::Args` with the
  `clap` feature) → `resolve() -> Target { protocol, host, port, user, auth, forwards, serial, warnings }`
  (`resolve_with(&ProfileStore, &SshConfig)` for explicit sources). These
  refuse non-SSH profiles; `resolve_any()` / `resolve_any_with()` accept them.
  `Target::serial(device, settings)` and `Target::tcp(protocol, host, port)`
  build the other kinds.
- `SshConfig` — `load_default()`, `from_file(path, base)`, `parse(text, base)`,
  `lookup(host, user) -> HostConfig { hostname, user, port, identity_files, unsupported }`,
  `host_aliases()`
- `Prompter` trait — `secret`, `confirm_host_key`, `keyboard_interactive`;
  `TtyPrompter` (terminal, `tty` feature) and `NoPrompt`

### `serial` — serial ports

- `list_ports() -> Vec<PortInfo { path, description }>` (empty built-in `ttyS*` slots are skipped)
- `open(path, &SerialSettings) -> SerialStream` (tokio `AsyncRead + AsyncWrite`, exclusive)
- `Line::open(path, &settings) -> Line { reader, writer, breaker }`; `Breaker::send()` sends a break (blocks ~0.25 s)

### `tcp` / `telnet` / `net` — Telnet and raw TCP

- `TcpLine::connect(protocol, host, port, term_type, (cols, rows)) -> TcpLine { reader, writer, filter }`
- `Filter::{ Raw, Telnet }` — `receive(input, &mut data, &mut reply)`, `encode(typed)`, `resize(cols, rows)`, `brk()`
- `telnet::Telnet` — the RFC 854 state machine (ECHO, SGA, BINARY, NAWS, TERMINAL-TYPE; everything else refused)
- `net::connect(host, port, service) -> TcpStream` — with readable errors (shared with SSH)

### `session_log` — session logs

- `SessionLog::create(path, label, host, port)` — append to `path` (a folder gets a dated name; PuTTY's `&H &P &Y &M &D &T` are filled in), mode 600, with a header line
- `SessionLog::create_default(label, host, port)` — in `default_dir()` (`~/.local/share/maelstromssh/logs`)
- `write(bytes)`, `path()`, `take_error()` (a failed write is reported once; logging then stops, the session goes on); the end line is written on drop
- `expand_name(template, host, port, time)`

### `ssh` — transport & sessions

- `Session::connect(host, port, user, &AuthMethod, prompter, verifier) -> Session`
- `Session::open_shell(term_type, cols, rows) -> Channel` (PTY + shell)
- `Session::open_exec(command) -> Channel` (one-shot, no PTY)
- `Session::open_subsystem(name) -> Channel` (e.g. `"sftp"`)
- `Session::disconnect()`, `Session::is_closed()`
- Channel methods take `&self`, so one session can serve a shell, SFTP and forwards at once
- `HostKeyVerifier` trait — `verify(&self, host, port, key) -> Result<bool>`
- `KnownHosts { prompter }` (TOFU + known_hosts), `AcceptAll` (tests only)
- `ServerEvent::{ ForwardedTcpIp{..} }`
- Re-exports: `Channel`, `ChannelMsg`, `Msg` (so front-ends never touch `russh`)

### `sftp` — file transfer

- `open(&Session) -> SftpSession` — opens the subsystem channel.
- `get(sftp, remote, local) -> Result<u64>` — streaming download (64 KiB chunks).
- `get_with(sftp, remote, local, opts, cancel) -> Result<u64>` — streaming download with resume and progress callback.
- `put(sftp, local, remote) -> Result<u64>` — streaming upload.
- `put_with(sftp, local, remote, opts, cancel) -> Result<u64>` — streaming upload with resume and progress callback.
- `TransferOptions` — `{ resume: bool, offset: u64, on_progress: Option<Box<dyn FnMut(u64, u64) + Send>> }`.
- `CancelToken` — cooperatively cancel transfers (`CancelToken::new()`, `.cancel()`, `.is_cancelled()`).
- `list(sftp, path) -> Result<Vec<DirEntry>>` — sorted directory listing
  (`DirEntry { name, is_dir, is_symlink, size, modified, permissions }`;
  symlinks to directories count as directories).
- `open_read`, `open_write` -> `File` (async read/write, for streaming), `file_size`
- `replace(sftp, temp, dest)` — move a finished upload over `dest` without ever
  leaving it missing or half-written (keeps its permissions, follows symlinks)
- `canonicalize`, `remove_file`, `remove_dir`, `create_dir`, `rename`
- Re-exports `SftpSession` so front-ends can name the type.

### `term` — terminal emulation (the renderer-agnostic core)

- `Terminal::new(cols, rows)` / `Terminal::with_scrollback(cols, rows, max)`
- `resize(cols, rows)` — reflows on width change, VTE-style height adjust
- `feed(&[u8])` — push host output through the VT parser
- `take_responses() -> Vec<u8>` — DA/DSR/CPR responses owed to the host
- `cols()`, `rows()`, `cursor_position()`, `cursor_visible()`
- `viewport_line(i) -> &Line`, `viewport_offset()`, `scrollback_len()`
- `scroll_up(n)`, `scroll_down(n)`, `scroll_to_bottom()`
- `title() -> Option<&str>` (OSC 0/2)
- Mode getters for front-ends: `application_cursor_keys()`, `application_keypad()`,
  `mouse_reporting()`, `mouse_sgr()`, `bracketed_paste()`
- `generation()` — bumped on change, for skipping redundant redraws
- Supporting types: `Cell { ch, attrs, wide, continuation }`,
  `Attrs { fg, bg, bold, faint, italic, underline, blink, reverse, hidden, strikethrough }`,
  `Color::{ Default, Indexed(u8), Rgb(u8,u8,u8) }`, `Line`, `Grid`, `MouseMode`, `DEFAULT_SCROLLBACK`

Supported sequences include: SGR (256-color + truecolor), cursor movement,
ED/EL/ECH/ICH/DCH, IL/DL, SU/SD, DECSTBM scroll regions, DECOM origin mode,
alternate screen (`?1049`), RIS, DECSTR, REP, DECCKM/DECPAM, mouse modes
(1000/1002/1003/1006), bracketed paste (2004), and OSC titles.

### `tunnel` — port forwarding

- `start_all(&mut Session, &[ForwardRule]) -> Result<Vec<ForwardInfo>>` — starts
  local, remote, and dynamic (SOCKS5) forwards; returns a printable summary per
  forward.
- `forward_local(handle, bind_host, bind_port, dest_host, dest_port)` — bind a
  local listener, relay each connection over `direct-tcpip`.
- `forward_dynamic(handle, bind_host, bind_port)` — local SOCKS5 proxy.
- `Forwarder::new(&mut Session)` → `start(&rule) -> ActiveForward { info, .. }`;
  `ActiveForward::stop()` ends one forward (remote forwards are cancelled on
  the server). An empty bind address means 127.0.0.1.
- `ForwardInfo::{ Local, Remote, Dynamic }` (implements `Display`).
- `parse_socks_addr(&[u8])` — pure SOCKS5 address parser (unit-tested).

The `ssh` module adds `ClientHandle` (a shareable `Arc` of the channel-opening
handle) and `Session::handle()` / `Session::take_events()` for background
forwarding tasks.

### `error`

- `Result<T>` = `std::result::Result<T, Error>`
- `Error::{ Ssh, Sftp, Key, RusshKey, AgentAuth, Io, Config, Connect, HostKeyVerification, HostKeyRejected, AuthFailed, Cancelled, Other }`

---

## 8. Data flow (how the front-ends use the core)

1. Resolve connection settings (CLI args or a `Profile`).
2. `Session::connect(...)`, which asks the front-end's `Prompter` for secrets,
   2FA answers and host-key confirmation only when the server needs them.
3. `open_shell(term_type, cols, rows)`.
4. Loop: read `ChannelMsg::Data` → `Terminal::feed(&data)` → drain
   `take_responses()` → write back via `channel.data(...)`; send local input
   via `channel.data(...)`; forward resizes via `channel.window_change(...)`.
5. Render by walking `Terminal::viewport_line(i)` and mapping `Cell`/`Attrs` to
   each front-end's styling model (egui `Color32`, …).

The GUI runs the SSH I/O on a background tokio task and keeps the `Terminal`
on the UI thread; the CLI drives it directly in an async loop.
