//! CLI connection arguments and one-time server-side launch specs.
//!
//! Resolving the target, forwards, and optional `--log` path on the server
//! keeps secrets and arbitrary filesystem paths out of URLs and WebSocket
//! payloads.

use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Result, bail};
use maelstromssh_core::config::{
    AuthMethod, FlowControl, ForwardKind, ForwardRule, Parity, ProfileStore, Protocol,
    SerialSettings, SshConfig, forward_spec, parse_forward,
};
use maelstromssh_core::paths::expand_tilde;
use maelstromssh_core::target::{JumpHost, Target, TargetArgs};
use serde::{Deserialize, Serialize};

use crate::Args;

/// Serial line settings. The defaults are 9600 8N1 without flow control.
#[derive(clap::Args, Clone, Copy, Debug)]
pub struct LineArgs {
    /// Baud rate.
    #[arg(short, long, default_value_t = 9600)]
    pub baud: u32,
    /// Data bits (5-8).
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u8).range(5..=8))]
    pub data_bits: u8,
    #[arg(long, value_enum, default_value = "none")]
    pub parity: Parity,
    /// Stop bits (1 or 2).
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=2))]
    pub stop_bits: u8,
    /// Flow control: none, software (XON/XOFF) or hardware (RTS/CTS).
    #[arg(long, value_enum, default_value = "none")]
    pub flow: FlowControl,
}

impl From<LineArgs> for SerialSettings {
    fn from(a: LineArgs) -> Self {
        SerialSettings {
            baud: a.baud,
            data_bits: a.data_bits,
            parity: a.parity,
            stop_bits: a.stop_bits,
            flow_control: a.flow,
        }
    }
}

/// Serializable jump host entry inside [`LaunchSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchJump {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: AuthMethod,
}

impl From<JumpHost> for LaunchJump {
    fn from(j: JumpHost) -> Self {
        Self {
            host: j.host,
            port: j.port,
            user: j.user,
            auth: j.auth,
        }
    }
}

impl From<LaunchJump> for JumpHost {
    fn from(j: LaunchJump) -> Self {
        Self {
            host: j.host,
            port: j.port,
            user: j.user,
            auth: j.auth,
        }
    }
}

/// Fully resolved connection request (plus optional `--log` path) held
/// server-side for a single tab startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchSpec {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: AuthMethod,
    pub jump: Vec<LaunchJump>,
    pub forwards: Vec<ForwardRule>,
    pub serial: Option<SerialSettings>,
    pub warnings: Vec<String>,
    pub log: Option<PathBuf>,
}

/// Public connection parameters returned when `ConnectLaunch` consumes a
/// launch id, so the browser's Reconnect button can reconnect without seeing
/// local filesystem paths (such as `--identity` or custom `--log`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublicLaunchParams {
    pub protocol: Protocol,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<crate::api::WebAuthChoice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jump: Option<String>,
    pub forwards: Vec<LaunchForwardParam>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<SerialSettings>,
    pub log: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LaunchForwardParam {
    pub kind: ForwardKind,
    pub spec: String,
}

impl LaunchSpec {
    pub fn from_target(target: Target, log: Option<PathBuf>) -> Self {
        Self {
            protocol: target.protocol,
            host: target.host,
            port: target.port,
            user: target.user,
            auth: target.auth,
            jump: target.jump.into_iter().map(Into::into).collect(),
            forwards: target.forwards,
            serial: target.serial,
            warnings: target.warnings,
            log,
        }
    }

    pub fn into_parts(self) -> (Target, Option<PathBuf>) {
        let target = Target {
            protocol: self.protocol,
            host: self.host,
            port: self.port,
            user: self.user,
            auth: self.auth,
            jump: self.jump.into_iter().map(Into::into).collect(),
            forwards: self.forwards,
            serial: self.serial,
            warnings: self.warnings,
        };
        (target, self.log)
    }

    pub fn label(&self) -> String {
        Target {
            protocol: self.protocol,
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            auth: self.auth.clone(),
            jump: Vec::new(),
            forwards: Vec::new(),
            serial: self.serial,
            warnings: Vec::new(),
        }
        .label()
    }

    /// Public parameters safe to send to the browser for Reconnect.
    /// Custom `--log` paths are collapsed to `log: true` (default log folder
    /// on reconnect) and `--identity` paths are omitted.
    pub fn public_params(&self) -> PublicLaunchParams {
        let log = self.log.is_some();
        if self.protocol == Protocol::Serial {
            return PublicLaunchParams {
                protocol: Protocol::Serial,
                target: self.host.clone(),
                port: None,
                auth: None,
                jump: None,
                forwards: Vec::new(),
                serial: self.serial,
                log,
            };
        }
        if self.protocol.is_tcp() {
            return PublicLaunchParams {
                protocol: self.protocol,
                target: self.host.clone(),
                port: Some(self.port),
                auth: None,
                jump: None,
                forwards: Vec::new(),
                serial: None,
                log,
            };
        }
        let auth = match self.auth {
            AuthMethod::Password => Some(crate::api::WebAuthChoice::Password),
            AuthMethod::Agent => Some(crate::api::WebAuthChoice::Agent),
            AuthMethod::KeyboardInteractive => Some(crate::api::WebAuthChoice::KeyboardInteractive),
            AuthMethod::Auto { .. } | AuthMethod::PublicKey { .. } => None,
        };
        let jump = (!self.jump.is_empty()).then(|| {
            self.jump
                .iter()
                .map(|j| format!("{}@{}:{}", j.user, j.host, j.port))
                .collect::<Vec<_>>()
                .join(",")
        });
        let forwards = self
            .forwards
            .iter()
            .map(|f| LaunchForwardParam {
                kind: f.kind,
                spec: forward_spec(f),
            })
            .collect();
        PublicLaunchParams {
            protocol: Protocol::Ssh,
            target: format!("{}@{}", self.user, self.host),
            port: Some(self.port),
            auth,
            jump,
            forwards,
            serial: None,
            log,
        }
    }
}

/// One-time launch entry stored in `App.launches`.
pub struct LaunchEntry {
    pub spec: LaunchSpec,
    pub title: String,
    pub expires: Instant,
}

/// Resolves CLI connection flags against the default profile store and SSH config,
/// resolving relative `--identity` and `--log` paths against the current working directory.
/// Returns `Ok(None)` when no connection flags were passed.
pub fn resolve_launch_spec(args: &Args) -> Result<Option<LaunchSpec>> {
    if !has_connection_args(args) {
        return Ok(None);
    }
    let store = ProfileStore::default_location()?;
    let ssh_config = SshConfig::load_default()?;
    let cwd = std::env::current_dir().ok();
    resolve_launch_spec_in(args, &store, &ssh_config, cwd.as_deref())
}

/// Resolves CLI connection flags against an explicit profile store and SSH config,
/// using the current working directory for relative paths.
#[cfg(test)]
pub fn resolve_launch_spec_with(
    args: &Args,
    store: &ProfileStore,
    ssh_config: &SshConfig,
) -> Result<Option<LaunchSpec>> {
    let cwd = std::env::current_dir().ok();
    resolve_launch_spec_in(args, store, ssh_config, cwd.as_deref())
}

/// Resolves CLI connection flags against an explicit profile store, SSH config,
/// and working directory (for relative `--identity` and `--log` paths).
pub fn resolve_launch_spec_in(
    args: &Args,
    store: &ProfileStore,
    ssh_config: &SshConfig,
    cwd: Option<&Path>,
) -> Result<Option<LaunchSpec>> {
    if !has_connection_args(args) {
        return Ok(None);
    }
    let identity = args
        .identity
        .as_deref()
        .map(|p| absolutize_arg_path(p, cwd));
    let log = args.log.as_deref().map(|p| absolutize_arg_path(p, cwd));

    let target = if args.serial {
        let Some(ref dev) = args.target else {
            bail!("provide a serial device path (e.g. /dev/ttyUSB0)");
        };
        Target::serial(dev, args.line.into())
    } else if args.telnet || args.raw {
        let Some(ref host) = args.target else {
            bail!("provide a host");
        };
        let protocol = if args.telnet {
            Protocol::Telnet
        } else {
            Protocol::Raw
        };
        let port = args
            .target_port
            .or_else(|| protocol.default_port())
            .unwrap_or(0);
        Target::tcp(protocol, host, port)
    } else {
        let mut target = TargetArgs {
            target: args.target.clone(),
            port: args.target_port,
            identity,
            profile: args.profile.clone(),
            auth: args.auth,
            jump: args.jump.clone(),
        }
        .resolve_any_with(store, ssh_config)?;
        let mut forwards: Vec<ForwardRule> =
            Vec::with_capacity(args.local.len() + args.remote.len() + args.dynamic.len());
        for spec in &args.local {
            forwards.push(parse_forward(spec, ForwardKind::Local)?);
        }
        for spec in &args.remote {
            forwards.push(parse_forward(spec, ForwardKind::Remote)?);
        }
        for spec in &args.dynamic {
            forwards.push(parse_forward(spec, ForwardKind::Dynamic)?);
        }
        if !forwards.is_empty() && target.protocol != Protocol::Ssh {
            bail!("port forwards need an SSH connection");
        }
        target.forwards.extend(forwards);
        target
    };
    Ok(Some(LaunchSpec::from_target(target, log)))
}

fn absolutize_arg_path(path: &Path, cwd: Option<&Path>) -> PathBuf {
    let expanded = expand_tilde(path);
    if expanded.is_absolute() {
        return expanded;
    }
    match cwd {
        Some(dir) => dir.join(expanded),
        None => expanded,
    }
}

fn has_connection_args(args: &Args) -> bool {
    args.target.is_some()
        || args.profile.is_some()
        || args.serial
        || args.telnet
        || args.raw
        || args.target_port.is_some()
        || args.identity.is_some()
        || args.auth.is_some()
        || args.jump.is_some()
        || !args.local.is_empty()
        || !args.remote.is_empty()
        || !args.dynamic.is_empty()
        || args.log.is_some()
}
