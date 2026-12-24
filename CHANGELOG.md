# Changelog

## Unreleased

### Added

- Desktop window: save the connect form as a profile and delete saved
  profiles.
- Desktop window: *Snippets* window to paste or run saved commands in the
  active tab, and to add, edit and delete them.
- Browser UI: optional app mode (`--app`) with a menu entry; reuses a running
  instance and quits after its last tab is closed. Without `--app`,
  behaviour is unchanged.
- Browser UI: launch directly into a target or profile from the command line
  (`maelstromssh-web [TARGET]`, `--profile`, `--target-port`, `-i`, `-J`,
  `--auth`, `--serial`, `--telnet`, `--raw`, `-L`/`-R`/`-D`, `--log`).
- Browser UI: authentication method selection in the connect and profile
  dialogs, initial `-L`/`-R`/`-D` forwards in the connect dialog, per-file
  upload progress/speed and cancel button, searchable snippet picker
  (`Ctrl+Alt+S` and *Snippets…* button), `Ctrl+Shift+C` copy selection,
  confirmation before closing a live tab, and a sidebar toggle on narrow
  windows.
- Browser UI: browser tab title shows the active connection name and state
  (`⟳` connecting, `✕` closed); inactive tabs show a small dot when new
  output arrives, and a terminal bell in an inactive or hidden tab adds `🔔`
  to the browser tab title until focused.
- Browser UI: confirmation dialog with a preview before pasting multi-line
  text into a live terminal (skipped when bracketed paste mode is active or
  when sending snippets).
- Browser UI: terminal font size buttons (`−`, reset, `+`) and shortcuts
  (`Ctrl+Alt+-`, `Ctrl+Alt+0`, `Ctrl+Alt+=`) saved in the browser, plus a
  server-unavailable overlay with a *Try again* button when the local
  server stops or restarts.

### Changed

- Removed leftover references to the retired terminal UI from core
  documentation comments.

- Browser UI (`--app` mode): hardened single-instance discovery, launch
  hand-off, tab presence tracking, idle shutdown, and token handling.
- Browser UI: preserved authentication and jump-host credentials when
  reconnecting command-line launches, rejected combining `--app` with
  `--no-browser`, tightened runtime directory permission checks, and improved
  presence recovery, bell focus tracking, upload cancellation, and
  default-mode login handling.
- Updated dependencies to their latest compatible versions.
- Updated the SFTP library to version 4.
- Updated the desktop GUI toolkit (egui/eframe) to 0.38.
- Updated the SSH library and key-parsing dependencies (russh 0.67, ssh-key 0.7),
  adding host-key verification on rekey, rejecting unsolicited server-initiated
  channels and legacy SHA-1 RSA user authentication by default, tightening
  private key file permissions and known-hosts algorithm-change checks, and
  removing large fixed Diffie-Hellman groups (15–18) from the default
  key-exchange list.
- Hardened remote port-forwarding confirmation, cancellation, and duplicate
  handling, and ensured a declined ssh-agent key still falls back to a
  matching local key file.

### Removed

- The full-screen terminal UI (`maelstromssh-tui`); use the browser UI
  (`maelstromssh-web`) instead.

### Security

- Updated serde_json, curve25519-dalek and p521 to versions that fix
  RUSTSEC-2026-0620, -0649, -0650, -0659 and -0662.

## 0.6.0 — 2026-11-25

### Added

- Desktop window: several sessions in tabs. `Ctrl+Shift+T` opens a tab,
  `Ctrl+Shift+W` closes it, `Ctrl+PageUp`/`Ctrl+PageDown` switch. Each tab
  shows its status, background tabs keep running, a `!` marks a tab waiting
  for a password or host-key answer, and closing a connected tab asks first.
- SFTP transfer queue with progress, speed, cancel and resume in the
  desktop window and terminal UI (`c`/`Esc` cancels, `Tab` toggles resume).
  The CLI `sftp get`/`put` gain `-c`/`--resume` and a progress line.
- Desktop window: *SSH keys* (list, copy, generate) and *Known hosts*
  (view, remove) windows, opened from the connect form.

## 0.5.0 — 2026-11-25

### Added

- Jump hosts: `-J [user@]host[:port][,...]` and `ProxyJump` from
  `~/.ssh/config`, in profiles and in every front-end.
- Terminal UI and desktop window: serial ports, Telnet, raw TCP and session
  logging (`--log`, or *Save output* in the desktop window's connect form).
- Terminal UI and desktop window: SFTP file browser and port forwards
  (`-L`/`-R`/`-D`), added and stopped while connected (`F12` in the terminal
  UI, *Files (SFTP)* / *Forwards* in the desktop window).
- Known-hosts manager: `maelstromssh known-hosts list|remove`, and a
  *Known hosts* dialog in the web UI. Failed connections show troubleshooting
  hints.
- Web UI: SSH key list and key generator.
- Web UI: command snippets in the sidebar (`snippets.toml`).

### Changed

- Rust 2024 edition; dependencies upgraded (russh 0.65, egui/eframe 0.37,
  ratatui 0.30, crossterm 0.29, toml 1).
- Desktop window: `Ctrl+Shift+V` pastes, like `Ctrl+V`.
- CI runs `cargo audit`.

### Security

- russh 0.65.4 fixes RUSTSEC-2026-0495 (agent server ignored
  confirm-before-use constraints).
- rsa 0.10.0 fixes RUSTSEC-2023-0071 (Marvin timing side channel).
- url 2.5.9 fixes RUSTSEC-2026-0592.

### Removed

- The one-time migration of old `vortexssh` folders.

## 0.4.0 — 2026-10-24

- Renamed from VortexSSH to MaelstromSSH; `mssh` alias.
