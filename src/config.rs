// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//! TOML configuration loader, CAN ID+mask matching, and validation.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use clap::ValueEnum;
use quinn::IdleTimeout;
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use serde_with::{DisplayFromStr, OneOrMany, serde_as};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{PrivateKey, PublicKey};
use crate::wire::{DEFAULT_MAX_FLOWS, EXT_ID_MAX, STD_ID_MAX};

/// Maximum Linux network interface name length (`IFNAMSIZ - 1`).
const MAX_IFNAME_LEN: usize = 15;

/// Default UDP listen and endpoint port.
pub const DEFAULT_LISTEN_PORT: u16 = 51821;

/// Default QUIC idle timeout in milliseconds.
pub const DEFAULT_IDLE_TIMEOUT_MS: u64 = 5_000;

/// Default QUIC keep-alive interval in milliseconds.
pub const DEFAULT_KEEP_ALIVE_MS: u64 = 1_000;

/// Default QUIC max ACK delay in milliseconds.
pub const DEFAULT_MAX_ACK_DELAY_MS: u64 = 2;

/// Operating mode of a CANwire instance.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Server,
    Client,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Server => f.write_str("server"),
            Self::Client => f.write_str("client"),
        }
    }
}

/// Sender-side QUIC transport mode for frames matching a rule.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SendMode {
    /// Dedicated per-flow unidirectional QUIC stream (lossless, ordered within flow).
    #[default]
    Reliable,
    /// QUIC datagrams (zero retransmit delay, subject to receiver `RecvPolicy`).
    Unreliable,
}

/// Receiver-side handling policy for incoming frames matching a rule.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecvPolicy {
    /// Deliver every received frame immediately, even if out of order.
    #[default]
    Pass,
    /// Enforce RFC 1982 serial comparison per sender `flow_id` and drop stale frames.
    DropOld,
}

/// QUIC congestion controller selection.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CongestionControl {
    #[default]
    Bbr,
    #[serde(alias = "newreno")]
    NewReno,
    Cubic,
}

/// DiffServ Code Point (6-bit DSCP value, `0..=63`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Dscp(u8);

impl Dscp {
    /// Convert to an IPv4 `IP_TOS` / IPv6 `IPV6_TCLASS` byte (`dscp << 2`, ECN bits clear).
    #[must_use]
    pub const fn to_tos_byte(self) -> u8 {
        self.0 << 2
    }

    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    #[must_use]
    pub fn from_raw(val: u8) -> Option<Self> {
        if val <= 63 { Some(Self(val)) } else { None }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let upper = s.trim().to_ascii_uppercase();
        let val = match upper.as_str() {
            "CS0" | "BE" | "DF" => 0,
            "CS1" => 8,
            "AF11" => 10,
            "AF12" => 12,
            "AF13" => 14,
            "CS2" => 16,
            "AF21" => 18,
            "AF22" => 20,
            "AF23" => 22,
            "CS3" => 24,
            "AF31" => 26,
            "AF32" => 28,
            "AF33" => 30,
            "CS4" => 32,
            "AF41" => 34,
            "AF42" => 36,
            "AF43" => 38,
            "CS5" => 40,
            "EF" => 46,
            "CS6" => 48,
            "CS7" => 56,
            _ => {
                let num = parse_u32_auto(&upper)?;
                u8::try_from(num).ok()?
            }
        };
        Self::from_raw(val)
    }
}

impl<'de> Deserialize<'de> for Dscp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawDscp {
            Name(String),
            Num(u8),
        }
        match RawDscp::deserialize(deserializer)? {
            RawDscp::Name(s) => Self::parse(&s)
                .ok_or_else(|| de::Error::custom(format!("unrecognized DSCP value '{s}'"))),
            RawDscp::Num(n) => Self::from_raw(n)
                .ok_or_else(|| de::Error::custom(format!("DSCP value {n} out of range 0..=63"))),
        }
    }
}

/// CAN identifier filter with distinct 11-bit (`std:`) and 29-bit (`ext:`) namespaces.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CanFilter {
    /// Matches any standard or extended CAN frame (`*`).
    Any,
    /// Matches 11-bit standard CAN frames where `(can_id & mask) == id`.
    Std { id: u32, mask: u32 },
    /// Matches 29-bit extended CAN frames where `(can_id & mask) == id`.
    Ext { id: u32, mask: u32 },
}

impl CanFilter {
    /// Parse a single filter specification:
    /// - `*`
    /// - `std:*`, `std:<id>`, `std:<id>/<mask>`
    /// - `ext:*`, `ext:<id>`, `ext:<id>/<mask>`
    pub fn parse(spec: &str) -> Result<Self, String> {
        let spec = spec.trim();
        if spec == "*" {
            return Ok(Self::Any);
        }

        let (prefix, rest) = spec.split_once(':').ok_or_else(|| {
            format!("invalid CAN filter '{spec}': expected '*', 'std:...', or 'ext:...'")
        })?;

        let (is_ext, max_id) = match prefix.to_ascii_lowercase().as_str() {
            "std" => (false, STD_ID_MAX),
            "ext" => (true, EXT_ID_MAX),
            _ => {
                return Err(format!(
                    "invalid CAN filter prefix '{prefix}' in '{spec}': expected 'std' or 'ext'"
                ));
            }
        };

        let (id, mask) = if rest == "*" {
            (0, 0)
        } else if let Some((id_str, mask_str)) = rest.split_once('/') {
            let id = parse_u32_auto(id_str)
                .ok_or_else(|| format!("invalid CAN ID '{id_str}' in '{spec}'"))?;
            let mask = parse_u32_auto(mask_str)
                .ok_or_else(|| format!("invalid CAN mask '{mask_str}' in '{spec}'"))?;
            if id > max_id {
                return Err(format!("CAN ID 0x{id:x} in '{spec}' exceeds 0x{max_id:x}"));
            }
            if mask > max_id {
                return Err(format!(
                    "CAN mask 0x{mask:x} in '{spec}' exceeds 0x{max_id:x}"
                ));
            }
            if (id & !mask) != 0 {
                return Err(format!(
                    "CAN filter '{spec}' has ID bits set outside mask (0x{id:x} & !0x{mask:x} != 0)"
                ));
            }
            (id, mask)
        } else {
            let id = parse_u32_auto(rest)
                .ok_or_else(|| format!("invalid CAN ID '{rest}' in '{spec}'"))?;
            if id > max_id {
                return Err(format!("CAN ID 0x{id:x} in '{spec}' exceeds 0x{max_id:x}"));
            }
            (id, max_id)
        };

        if is_ext {
            Ok(Self::Ext { id, mask })
        } else {
            Ok(Self::Std { id, mask })
        }
    }

    /// Return `true` if a frame with `(is_ext, can_id)` matches this filter.
    #[inline]
    #[must_use]
    pub fn matches(&self, is_ext: bool, can_id: u32) -> bool {
        match *self {
            Self::Any => true,
            Self::Std { id, mask } => !is_ext && (can_id & mask) == id,
            Self::Ext { id, mask } => is_ext && (can_id & mask) == id,
        }
    }
}

impl FromStr for CanFilter {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Client target endpoint (`ip:port`, `[ipv6]:port`, or `hostname:port`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointAddr {
    Socket(SocketAddr),
    Host { host: String, port: u16 },
}

impl EndpointAddr {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let spec = spec.trim();
        if let Ok(addr) = spec.parse::<SocketAddr>() {
            if addr.port() == 0 {
                return Err(format!("endpoint port must be non-zero in '{spec}'"));
            }
            return Ok(Self::Socket(addr));
        }

        if let Ok(ip) = spec.parse::<IpAddr>() {
            return Ok(Self::Socket(SocketAddr::new(ip, DEFAULT_LISTEN_PORT)));
        }

        if let Some(inner) = spec.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
            && let Ok(v6) = inner.parse::<Ipv6Addr>()
        {
            return Ok(Self::Socket(SocketAddr::new(
                IpAddr::V6(v6),
                DEFAULT_LISTEN_PORT,
            )));
        }

        let (host, port) = if let Some((host, port_str)) = spec.rsplit_once(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|e| format!("invalid endpoint port '{port_str}' in '{spec}': {e}"))?;
            if port == 0 {
                return Err(format!("endpoint port must be non-zero in '{spec}'"));
            }
            (host, port)
        } else {
            (spec, DEFAULT_LISTEN_PORT)
        };

        if host.is_empty()
            || host.contains('[')
            || host.contains(']')
            || host.contains(':')
            || host.chars().any(char::is_whitespace)
        {
            return Err(format!("invalid endpoint host '{host}' in '{spec}'"));
        }

        Ok(Self::Host {
            host: host.to_string(),
            port,
        })
    }
}

impl fmt::Display for EndpointAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socket(addr) => write!(f, "{addr}"),
            Self::Host { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

impl FromStr for EndpointAddr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn default_listen_addrs() -> Vec<IpAddr> {
    vec![
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    ]
}

const fn default_idle_timeout_ms() -> NonZeroU64 {
    NonZeroU64::new(DEFAULT_IDLE_TIMEOUT_MS).unwrap()
}

const fn default_keep_alive_ms() -> u64 {
    DEFAULT_KEEP_ALIVE_MS
}

const fn default_max_ack_delay_ms() -> u64 {
    DEFAULT_MAX_ACK_DELAY_MS
}

const fn default_max_flows() -> NonZeroUsize {
    NonZeroUsize::new(DEFAULT_MAX_FLOWS).unwrap()
}

/// `[interface]` section configuration.
#[serde_as]
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    pub mode: Mode,
    pub interface: String,
    #[serde(default)]
    pub create_interface: bool,
    pub tx_queue_len: Option<NonZeroU32>,
    #[serde(default = "default_listen_addrs", alias = "listen_addr")]
    #[serde_as(as = "OneOrMany<_>")]
    pub listen_addrs: Vec<IpAddr>,
    pub listen_port: Option<u16>,
    #[serde_as(as = "DisplayFromStr")]
    pub private_key: PrivateKey,
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: NonZeroU64,
    #[serde(default = "default_keep_alive_ms")]
    pub keep_alive_ms: u64,
    #[serde(default = "default_max_ack_delay_ms")]
    pub max_ack_delay_ms: u64,
    #[serde(default)]
    pub congestion_control: CongestionControl,
    pub dscp: Option<Dscp>,
    pub socket_priority: Option<u32>,
    #[serde(default = "default_max_flows")]
    pub max_flows: NonZeroUsize,
    pub stats_interval_secs: Option<NonZeroU64>,
}

impl InterfaceConfig {
    /// Effective server listen port (`listen_port` or [`DEFAULT_LISTEN_PORT`]).
    #[must_use]
    pub fn effective_listen_port(&self) -> u16 {
        self.listen_port.unwrap_or(DEFAULT_LISTEN_PORT)
    }

    /// Server bind addresses (`listen_addrs` paired with [`Self::effective_listen_port`]).
    #[must_use]
    pub fn bind_addrs(&self) -> Vec<SocketAddr> {
        if self.mode != Mode::Server {
            return Vec::new();
        }
        let port = self.effective_listen_port();
        self.listen_addrs
            .iter()
            .map(|&ip| SocketAddr::new(ip, port))
            .collect()
    }
}

/// `[[peer]]` section configuration.
#[serde_as]
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub name: Option<String>,
    #[serde_as(as = "DisplayFromStr")]
    pub public_key: PublicKey,
    #[serde_as(as = "Option<DisplayFromStr>")]
    pub endpoint: Option<EndpointAddr>,
    #[serde(default)]
    pub send_mode: SendMode,
    #[serde(default)]
    pub recv_policy: RecvPolicy,
    #[serde(default)]
    pub priority: i32,
    pub group_mask: Option<u32>,
    pub max_age_ms: Option<NonZeroU64>,
}

impl PeerConfig {
    /// Fallback rule applied to frames that do not match any `[[rule]]`.
    #[must_use]
    pub const fn default_rule(&self) -> MatchedRule {
        MatchedRule {
            index: None,
            send_mode: self.send_mode,
            recv_policy: self.recv_policy,
            priority: self.priority,
            group_mask: self.group_mask,
            max_age_ms: self.max_age_ms,
        }
    }
}

/// `[[rule]]` section configuration.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    #[serde(rename = "match")]
    #[serde_as(as = "OneOrMany<DisplayFromStr>")]
    pub match_filters: Vec<CanFilter>,
    #[serde(default)]
    pub send_mode: SendMode,
    #[serde(default)]
    pub recv_policy: RecvPolicy,
    #[serde(default)]
    pub priority: i32,
    pub group_mask: Option<u32>,
    pub max_age_ms: Option<NonZeroU64>,
}

impl RuleConfig {
    #[must_use]
    pub fn matches(&self, is_ext: bool, can_id: u32) -> bool {
        self.match_filters.iter().any(|f| f.matches(is_ext, can_id))
    }
}

/// Result of matching a frame against configured `[[rule]]` sections.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct MatchedRule {
    /// Index of the matched rule, or `None` when the fallback default applies.
    pub index: Option<usize>,
    pub send_mode: SendMode,
    pub recv_policy: RecvPolicy,
    pub priority: i32,
    pub group_mask: Option<u32>,
    pub max_age_ms: Option<NonZeroU64>,
}

/// Complete validated CANwire configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub interface: InterfaceConfig,
    #[serde(default, rename = "peer")]
    pub peers: Vec<PeerConfig>,
    #[serde(default, rename = "rule")]
    pub rules: Vec<RuleConfig>,
}

/// Errors produced when reading, parsing, or validating a configuration file.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid TOML configuration: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("configuration validation error: {0}")]
    Validation(String),
}

impl Config {
    /// Load and validate a TOML configuration file from disk.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse_str(&content)
    }

    /// Parse and validate a TOML configuration from a string.
    pub fn parse_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Look up a configured `[[peer]]` by its Ed25519 public key.
    #[must_use]
    pub fn peer_by_key(&self, public_key: &PublicKey) -> Option<&PeerConfig> {
        self.peers.iter().find(|p| p.public_key == *public_key)
    }

    /// Evaluate `[[rule]]` sections top-to-bottom (first match wins) with the built-in default.
    #[must_use]
    pub fn match_rule(&self, is_ext: bool, can_id: u32) -> MatchedRule {
        self.match_rule_or(MatchedRule::default(), is_ext, can_id)
    }

    /// Evaluate `[[rule]]` sections top-to-bottom, falling back to `peer`'s per-peer defaults.
    #[must_use]
    pub fn match_rule_for_peer(&self, peer: &PeerConfig, is_ext: bool, can_id: u32) -> MatchedRule {
        self.match_rule_or(peer.default_rule(), is_ext, can_id)
    }

    /// Evaluate `[[rule]]` sections top-to-bottom, falling back to `fallback`.
    #[must_use]
    pub fn match_rule_or(&self, fallback: MatchedRule, is_ext: bool, can_id: u32) -> MatchedRule {
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.matches(is_ext, can_id) {
                return MatchedRule {
                    index: Some(idx),
                    send_mode: rule.send_mode,
                    recv_policy: rule.recv_policy,
                    priority: rule.priority,
                    group_mask: rule.group_mask,
                    max_age_ms: rule.max_age_ms,
                };
            }
        }
        fallback
    }

    /// Generate a minimal starter TOML config with `[interface]` and `private_key`.
    ///
    /// When `interface` is `None`, defaults to `"can0"` in server mode and `"vcan0"` in client mode.
    pub fn init_toml(
        mode: Mode,
        interface: Option<&str>,
        private_key: &PrivateKey,
    ) -> Result<Zeroizing<String>, ConfigError> {
        #[derive(Serialize)]
        struct InitDoc<'a> {
            interface: InitInterface<'a>,
        }
        #[derive(Serialize)]
        struct InitInterface<'a> {
            mode: Mode,
            interface: &'a str,
            private_key: &'a str,
        }

        let iface = interface.unwrap_or(match mode {
            Mode::Server => "can0",
            Mode::Client => "vcan0",
        });
        validate_interface_name(iface)?;
        let key_b64 = private_key.to_base64();
        let doc = InitDoc {
            interface: InitInterface {
                mode,
                interface: iface,
                private_key: key_b64.as_str(),
            },
        };
        let rendered = toml::to_string(&doc).map_err(|e| {
            ConfigError::Validation(format!("failed to serialize starter TOML: {e}"))
        })?;
        Ok(Zeroizing::new(rendered))
    }

    /// Parse a config file and generate the `[[peer]]` block for the opposite side.
    ///
    /// Unlike [`Self::from_file`], this does not require `[[peer]]` entries to already be
    /// present so freshly initialized configs can bootstrap each other.
    pub fn generate_peer_from_file(path: &Path) -> Result<String, ConfigError> {
        let content = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::generate_peer_from_str(&content)
    }

    /// Parse a TOML config string and generate the `[[peer]]` block for the opposite side.
    pub fn generate_peer_from_str(input: &str) -> Result<String, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate_interface()?;
        Ok(cfg.generate_peer_config())
    }

    /// Generate the `[[peer]]` TOML block for the opposite side (`server` ↔ `client`).
    ///
    /// Required directives that cannot be determined from this config are emitted as
    /// commented-out placeholders for the user to fill in.
    #[must_use]
    pub fn generate_peer_config(&self) -> String {
        use std::fmt::Write as _;

        #[derive(Serialize)]
        struct PeerDoc {
            peer: [PeerEntry; 1],
        }
        #[derive(Serialize)]
        struct PeerEntry {
            public_key: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            endpoint: Option<String>,
        }

        let iface = &self.interface;
        let mut endpoint = None;
        let mut endpoint_comment = None;

        if iface.mode == Mode::Server {
            let port = iface.effective_listen_port();
            let concrete: Vec<IpAddr> = iface
                .listen_addrs
                .iter()
                .copied()
                .filter(|ip| !ip.is_unspecified())
                .collect();

            if port == 0 {
                endpoint_comment = Some("# endpoint = \"<host>:<port>\"".to_string());
            } else if concrete.len() == 1 {
                let ip = concrete[0];
                endpoint = Some(if port == DEFAULT_LISTEN_PORT {
                    ip.to_string()
                } else {
                    SocketAddr::new(ip, port).to_string()
                });
            } else if port == DEFAULT_LISTEN_PORT {
                endpoint_comment = Some("# endpoint = \"<host>\"".to_string());
            } else {
                endpoint_comment = Some(format!("# endpoint = \"<host>:{port}\""));
            }
        }

        let mut out = toml::to_string(&PeerDoc {
            peer: [PeerEntry {
                public_key: iface.private_key.public_key().to_base64(),
                endpoint,
            }],
        })
        .expect("peer TOML serialization is infallible");
        if let Some(comment) = endpoint_comment {
            let _ = writeln!(out, "{comment}");
        }
        out
    }

    fn validate_interface(&self) -> Result<(), ConfigError> {
        let iface = &self.interface;
        validate_interface_name(&iface.interface)?;

        let idle_ms = iface.idle_timeout_ms.get();
        IdleTimeout::try_from(Duration::from_millis(idle_ms)).map_err(|e| {
            ConfigError::Validation(format!(
                "idle_timeout_ms ({idle_ms}) out of QUIC range: {e}"
            ))
        })?;

        if iface.keep_alive_ms >= idle_ms {
            return Err(ConfigError::Validation(format!(
                "keep_alive_ms ({}) must be smaller than idle_timeout_ms ({idle_ms})",
                iface.keep_alive_ms
            )));
        }

        if iface.max_ack_delay_ms > 1_000 {
            return Err(ConfigError::Validation(
                "max_ack_delay_ms must be <= 1000".into(),
            ));
        }

        if iface.max_flows.get() > usize::from(u16::MAX) {
            return Err(ConfigError::Validation(format!(
                "max_flows ({}) must be <= {}",
                iface.max_flows,
                u16::MAX
            )));
        }

        match iface.mode {
            Mode::Server => {
                if iface.listen_addrs.is_empty() {
                    return Err(ConfigError::Validation(
                        "listen_addrs must not be empty in server mode".into(),
                    ));
                }
                let mut seen_addrs = HashSet::new();
                for &addr in &iface.listen_addrs {
                    if !seen_addrs.insert(addr) {
                        return Err(ConfigError::Validation(format!(
                            "duplicate listen address '{addr}' in [interface]"
                        )));
                    }
                }
                if iface.create_interface {
                    return Err(ConfigError::Validation(
                        "create_interface = true is only valid in client mode".into(),
                    ));
                }
            }
            Mode::Client => {
                if iface.listen_port.is_some() {
                    return Err(ConfigError::Validation(
                        "listen_port in [interface] is only valid in server mode".into(),
                    ));
                }
            }
        }

        Ok(())
    }

    fn validate(&self) -> Result<(), ConfigError> {
        self.validate_interface()?;

        let mut seen_keys = HashSet::new();
        for (idx, peer) in self.peers.iter().enumerate() {
            if !seen_keys.insert(peer.public_key) {
                return Err(ConfigError::Validation(format!(
                    "duplicate [[peer]] public_key {}",
                    peer.public_key
                )));
            }
            if let Some(mask) = peer.group_mask
                && mask > EXT_ID_MAX
            {
                return Err(ConfigError::Validation(format!(
                    "[[peer]] #{idx}: group_mask 0x{mask:x} exceeds 0x{EXT_ID_MAX:x}"
                )));
            }
        }

        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.match_filters.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "[[rule]] #{idx}: match must not be empty"
                )));
            }
            if let Some(mask) = rule.group_mask {
                if mask > EXT_ID_MAX {
                    return Err(ConfigError::Validation(format!(
                        "[[rule]] #{idx}: group_mask 0x{mask:x} exceeds 0x{EXT_ID_MAX:x}"
                    )));
                }
                let all_std = rule
                    .match_filters
                    .iter()
                    .all(|f| matches!(f, CanFilter::Std { .. }));
                if all_std && mask > STD_ID_MAX {
                    return Err(ConfigError::Validation(format!(
                        "[[rule]] #{idx}: group_mask 0x{mask:x} exceeds 11-bit standard CAN ID range 0x{STD_ID_MAX:x}"
                    )));
                }
            }
        }

        match self.interface.mode {
            Mode::Server => {
                if self.peers.is_empty() {
                    return Err(ConfigError::Validation(
                        "server mode requires at least one [[peer]] section".into(),
                    ));
                }
                for peer in &self.peers {
                    if peer.endpoint.is_some() {
                        return Err(ConfigError::Validation(
                            "endpoint in [[peer]] is only valid in client mode".into(),
                        ));
                    }
                }
            }
            Mode::Client => {
                if self.peers.len() != 1 {
                    return Err(ConfigError::Validation(format!(
                        "client mode requires exactly one [[peer]] section, found {}",
                        self.peers.len()
                    )));
                }
                if self.peers[0].endpoint.is_none() {
                    return Err(ConfigError::Validation(
                        "client mode requires endpoint in [[peer]]".into(),
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Check config file permissions on Unix, returning a warning if group- or world-accessible.
///
/// Systemd `LoadCredential=` mounts credentials mode `0440` with a per-service ACL inside
/// `$CREDENTIALS_DIRECTORY`, so read-only group bits are accepted under that directory.
pub fn check_file_permissions(path: &Path) -> Result<Option<String>, ConfigError> {
    let cred_dir = std::env::var_os("CREDENTIALS_DIRECTORY").map(std::path::PathBuf::from);
    check_file_permissions_with_cred_dir(path, cred_dir.as_deref())
}

fn check_file_permissions_with_cred_dir(
    path: &Path,
    cred_dir: Option<&Path>,
) -> Result<Option<String>, ConfigError> {
    use std::os::unix::fs::PermissionsExt as _;

    let meta = fs::metadata(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;

    let mode = meta.permissions().mode() & 0o777;
    let in_cred_dir = cred_dir.is_some_and(|dir| {
        !dir.as_os_str().is_empty()
            && fs::canonicalize(path)
                .ok()
                .zip(fs::canonicalize(dir).ok())
                .is_some_and(|(canon_path, canon_dir)| {
                    canon_path.parent() == Some(canon_dir.as_path())
                })
    });
    let disallowed_mask = if in_cred_dir { 0o037 } else { 0o077 };
    if (mode & disallowed_mask) != 0 {
        return Ok(Some(format!(
            "config file '{}' has permissive mode {:04o}; recommend chmod 600 to protect private_key",
            path.display(),
            mode
        )));
    }

    Ok(None)
}

fn validate_interface_name(name: &str) -> Result<(), ConfigError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > MAX_IFNAME_LEN
        || !name.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
    {
        return Err(ConfigError::Validation(format!(
            "invalid CAN interface name '{name}'"
        )));
    }
    Ok(())
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_filter_namespaces_and_masks() {
        let std_exact = CanFilter::parse("std:0x100").unwrap();
        let ext_exact = CanFilter::parse("ext:0x100").unwrap();

        // Standard and extended IDs are distinct namespaces
        assert!(std_exact.matches(false, 0x100));
        assert!(!std_exact.matches(true, 0x100));
        assert!(ext_exact.matches(true, 0x100));
        assert!(!ext_exact.matches(false, 0x100));

        // Masked matching
        let std_masked = CanFilter::parse("std:0x100/0x700").unwrap();
        assert!(std_masked.matches(false, 0x100));
        assert!(std_masked.matches(false, 0x1FF));
        assert!(!std_masked.matches(false, 0x200));
        assert!(!std_masked.matches(true, 0x100));

        let ext_masked = CanFilter::parse("ext:0x1FFCC000/0x1FFFC000").unwrap();
        assert!(ext_masked.matches(true, 0x1FFC_C000));
        assert!(ext_masked.matches(true, 0x1FFC_FFFF));
        assert!(!ext_masked.matches(true, 0x1FFC_8000));

        // Wildcards
        let any = CanFilter::parse("*").unwrap();
        assert!(any.matches(false, 0));
        assert!(any.matches(true, EXT_ID_MAX));
        assert!(CanFilter::parse("std:*").unwrap().matches(false, 0x7FF));
        assert!(!CanFilter::parse("std:*").unwrap().matches(true, 0x7FF));

        // Validation rejects out-of-range and unmasked ID bits
        assert!(CanFilter::parse("std:0x800").is_err());
        assert!(CanFilter::parse("ext:0x20000000").is_err());
        assert!(CanFilter::parse("std:0x101/0x700").is_err());
        assert!(CanFilter::parse("0x100").is_err());
    }

    #[test]
    fn parse_valid_server_config_and_rule_matching() {
        let server_sk = PrivateKey::generate().unwrap();
        let peer1_pk = PrivateKey::generate().unwrap().public_key();
        let peer2_pk = PrivateKey::generate().unwrap().public_key();

        let doc = format!(
            r#"
# Server configuration
[interface]
mode = "server"
interface = "can0"
tx_queue_len = 128
listen_port = 51821
private_key = "{}"
idle_timeout_ms = 5000
keep_alive_ms = 1000
max_ack_delay_ms = 2
congestion_control = "bbr"
dscp = "EF" # Expedited Forwarding

[[peer]]
name = "controller"
public_key = "{}"

[[peer]]
name = "monitor"
public_key = "{}"

[[rule]]
match = "std:*"
send_mode = "reliable"
recv_policy = "pass"
priority = 100

[[rule]]
match = ["ext:0x1FFCC000/0x1FFFC000"]
send_mode = "unreliable"
recv_policy = "drop-old"
group_mask = 0x1FFF_FFFE
max_age_ms = 20
priority = 10
"#,
            server_sk.to_base64().as_str(),
            peer1_pk.to_base64(),
            peer2_pk.to_base64(),
        );

        let cfg = Config::parse_str(&doc).unwrap();
        assert_eq!(cfg.interface.mode, Mode::Server);
        assert_eq!(cfg.interface.interface, "can0");
        assert_eq!(cfg.interface.tx_queue_len.map(NonZeroU32::get), Some(128));
        assert_eq!(
            cfg.interface.listen_addrs,
            vec![
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ]
        );
        assert_eq!(cfg.interface.listen_port, Some(51821));
        assert_eq!(cfg.interface.dscp.unwrap().to_tos_byte(), 46 << 2);
        assert_eq!(cfg.peers.len(), 2);

        // First-match rule evaluation
        let r0 = cfg.match_rule(false, 0x100);
        assert_eq!(r0.index, Some(0));
        assert_eq!(r0.send_mode, SendMode::Reliable);
        assert_eq!(r0.priority, 100);

        let r1 = cfg.match_rule(true, 0x1FFC_C123);
        assert_eq!(r1.index, Some(1));
        assert_eq!(r1.send_mode, SendMode::Unreliable);
        assert_eq!(r1.recv_policy, RecvPolicy::DropOld);
        assert_eq!(r1.group_mask, Some(0x1FFF_FFFE));
        assert_eq!(r1.max_age_ms.map(NonZeroU64::get), Some(20));

        // Fallback default when no rule matches
        let fallback = cfg.match_rule(true, 0x12345);
        assert_eq!(fallback.index, None);
        assert_eq!(fallback.send_mode, SendMode::Reliable);
        assert_eq!(fallback.recv_policy, RecvPolicy::Pass);
        assert_eq!(fallback.priority, 0);
    }

    #[test]
    fn parse_valid_client_config_with_numeric_dscp() {
        let client_sk = PrivateKey::generate().unwrap();
        let server_pk = PrivateKey::generate().unwrap().public_key();

        let doc = format!(
            r#"
[interface]
mode = "client"
interface = "vcan0"
create_interface = true
tx_queue_len = 128
private_key = "{}"
dscp = 46
stats_interval_secs = 30

[[peer]]
public_key = "{}"
endpoint = "127.0.0.1:51821"
"#,
            client_sk.to_base64().as_str(),
            server_pk.to_base64(),
        );

        let cfg = Config::parse_str(&doc).unwrap();
        assert_eq!(cfg.interface.mode, Mode::Client);
        assert!(cfg.interface.create_interface);
        assert_eq!(cfg.interface.dscp.unwrap().raw(), 46);
        assert_eq!(
            cfg.interface.stats_interval_secs.map(NonZeroU64::get),
            Some(30)
        );
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(
            cfg.peers[0].endpoint,
            Some(EndpointAddr::Socket("127.0.0.1:51821".parse().unwrap()))
        );

        // IPv6 literal, hostname, and omitted-port endpoints (default port 51821)
        assert_eq!(
            EndpointAddr::parse("[::1]:51821").unwrap(),
            EndpointAddr::Socket("[::1]:51821".parse().unwrap())
        );
        assert_eq!(
            EndpointAddr::parse("192.168.1.50").unwrap(),
            EndpointAddr::Socket("192.168.1.50:51821".parse().unwrap())
        );
        assert_eq!(
            EndpointAddr::parse("::1").unwrap(),
            EndpointAddr::Socket("[::1]:51821".parse().unwrap())
        );
        assert_eq!(
            EndpointAddr::parse("[::1]").unwrap(),
            EndpointAddr::Socket("[::1]:51821".parse().unwrap())
        );
        assert_eq!(
            EndpointAddr::parse("can-host.local:51822").unwrap(),
            EndpointAddr::Host {
                host: "can-host.local".into(),
                port: 51822,
            }
        );
        assert_eq!(
            EndpointAddr::parse("can-host.local").unwrap(),
            EndpointAddr::Host {
                host: "can-host.local".into(),
                port: DEFAULT_LISTEN_PORT,
            }
        );
        assert!(EndpointAddr::parse("[::1]:0").is_err());
        assert!(EndpointAddr::parse("host:badport").is_err());
        assert!(EndpointAddr::parse("").is_err());
    }

    #[test]
    fn minimal_server_uses_sensible_and_per_peer_defaults() {
        let srv_sk = PrivateKey::generate().unwrap();
        let peer_a_pk = PrivateKey::generate().unwrap().public_key();
        let peer_b_pk = PrivateKey::generate().unwrap().public_key();

        let doc = format!(
            r#"
[interface]
mode = "server"
interface = "can0"
private_key = "{}"

[[peer]]
name = "default-peer"
public_key = "{}"

[[peer]]
name = "telemetry-peer"
public_key = "{}"
send_mode = "unreliable"
recv_policy = "drop-old"
priority = 20
max_age_ms = 25
"#,
            srv_sk.to_base64().as_str(),
            peer_a_pk.to_base64(),
            peer_b_pk.to_base64(),
        );

        let cfg = Config::parse_str(&doc).unwrap();
        assert_eq!(cfg.interface.effective_listen_port(), DEFAULT_LISTEN_PORT);
        assert_eq!(cfg.interface.bind_addrs().len(), 2);

        let peer_a = cfg.peer_by_key(&peer_a_pk).unwrap();
        let ra = cfg.match_rule_for_peer(peer_a, false, 0x123);
        assert_eq!(ra.index, None);
        assert_eq!(ra.send_mode, SendMode::Reliable);
        assert_eq!(ra.recv_policy, RecvPolicy::Pass);
        assert_eq!(ra.priority, 0);

        let peer_b = cfg.peer_by_key(&peer_b_pk).unwrap();
        let rb = cfg.match_rule_for_peer(peer_b, false, 0x123);
        assert_eq!(rb.index, None);
        assert_eq!(rb.send_mode, SendMode::Unreliable);
        assert_eq!(rb.recv_policy, RecvPolicy::DropOld);
        assert_eq!(rb.priority, 20);
        assert_eq!(rb.max_age_ms.map(NonZeroU64::get), Some(25));
    }

    #[test]
    fn config_rejects_invalid_combinations_and_typos() {
        let sk = PrivateKey::generate().unwrap();
        let pk = PrivateKey::generate().unwrap().public_key();

        // Unknown key typo rejected by deny_unknown_fields
        let bad_key = format!(
            r#"
[interface]
mode = "client"
interface = "vcan0"
private_key = "{}"
unknown_opt = 1

[[peer]]
public_key = "{}"
endpoint = "127.0.0.1:51821"
"#,
            sk.to_base64().as_str(),
            pk.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&bad_key),
            Err(ConfigError::Toml(_))
        ));

        // stats_interval_secs = 0 rejected by NonZeroU64 deserialization
        let zero_stats = format!(
            r#"
[interface]
mode = "client"
interface = "vcan0"
private_key = "{}"
stats_interval_secs = 0

[[peer]]
public_key = "{}"
endpoint = "127.0.0.1:51821"
"#,
            sk.to_base64().as_str(),
            pk.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&zero_stats),
            Err(ConfigError::Toml(_))
        ));

        // Server cannot use create_interface = true
        let bad_server = format!(
            r#"
[interface]
mode = "server"
interface = "can0"
create_interface = true
listen_port = 51821
private_key = "{}"

[[peer]]
public_key = "{}"
"#,
            sk.to_base64().as_str(),
            pk.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&bad_server),
            Err(ConfigError::Validation(_))
        ));

        // Client with multiple peers rejected
        let pk2 = PrivateKey::generate().unwrap().public_key();
        let two_peers = format!(
            r#"
[interface]
mode = "client"
interface = "vcan0"
private_key = "{}"

[[peer]]
public_key = "{}"
endpoint = "127.0.0.1:51821"

[[peer]]
public_key = "{}"
endpoint = "127.0.0.1:51822"
"#,
            sk.to_base64().as_str(),
            pk.to_base64(),
            pk2.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&two_peers),
            Err(ConfigError::Validation(_))
        ));

        // keep_alive_ms >= idle_timeout_ms rejected
        let bad_timers = format!(
            r#"
[interface]
mode = "client"
interface = "vcan0"
private_key = "{}"
idle_timeout_ms = 1000
keep_alive_ms = 1000

[[peer]]
public_key = "{}"
endpoint = "127.0.0.1:51821"
"#,
            sk.to_base64().as_str(),
            pk.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&bad_timers),
            Err(ConfigError::Validation(_))
        ));

        // Peer max_age_ms = 0 rejected by NonZeroU64 deserialization
        let bad_peer_age = format!(
            r#"
[interface]
mode = "client"
interface = "vcan0"
private_key = "{}"

[[peer]]
public_key = "{}"
endpoint = "127.0.0.1"
max_age_ms = 0
"#,
            sk.to_base64().as_str(),
            pk.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&bad_peer_age),
            Err(ConfigError::Toml(_))
        ));

        // idle_timeout_ms exceeding QUIC VarInt::MAX rejected by validate()
        let huge_idle = format!(
            r#"
[interface]
mode = "client"
interface = "vcan0"
private_key = "{}"
idle_timeout_ms = 5000000000000000000

[[peer]]
public_key = "{}"
endpoint = "127.0.0.1:51821"
"#,
            sk.to_base64().as_str(),
            pk.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&huge_idle),
            Err(ConfigError::Validation(_))
        ));

        // max_flows > u16::MAX rejected by validate()
        let huge_flows = format!(
            r#"
[interface]
mode = "client"
interface = "vcan0"
private_key = "{}"
max_flows = 65536

[[peer]]
public_key = "{}"
endpoint = "127.0.0.1:51821"
"#,
            sk.to_base64().as_str(),
            pk.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&huge_flows),
            Err(ConfigError::Validation(_))
        ));
    }

    #[test]
    fn example_configs_parse_and_validate() {
        let srv_sk = PrivateKey::generate().unwrap();
        let cli_sk = PrivateKey::generate().unwrap();
        let mon_sk = PrivateKey::generate().unwrap();

        let server_toml = include_str!("../examples/server.toml")
            .replace("<SERVER_PRIVATE_KEY>", srv_sk.to_base64().as_str())
            .replace("<CONTROLLER_PUBLIC_KEY>", &cli_sk.public_key().to_base64())
            .replace("<MONITOR_PUBLIC_KEY>", &mon_sk.public_key().to_base64());
        let srv_cfg = Config::parse_str(&server_toml).expect("valid server example");
        assert_eq!(srv_cfg.interface.mode, Mode::Server);
        assert_eq!(srv_cfg.peers.len(), 2);

        let client_toml = include_str!("../examples/client.toml")
            .replace("<CLIENT_PRIVATE_KEY>", cli_sk.to_base64().as_str())
            .replace("<SERVER_PUBLIC_KEY>", &srv_sk.public_key().to_base64());
        let cli_cfg = Config::parse_str(&client_toml).expect("valid client example");
        assert_eq!(cli_cfg.interface.mode, Mode::Client);
        assert_eq!(cli_cfg.peers.len(), 1);
    }

    #[test]
    fn generate_peer_config_emits_minimal_peer_blocks() {
        let srv_sk = PrivateKey::generate().unwrap();
        let cli_sk = PrivateKey::generate().unwrap();

        // 1) Server with wildcard listen_addrs and non-default port -> commented endpoint
        let srv_wildcard = Config::parse_str(&format!(
            r#"
[interface]
mode = "server"
interface = "can0"
listen_port = 55555
private_key = "{}"

[[peer]]
public_key = "{}"
"#,
            srv_sk.to_base64().as_str(),
            cli_sk.public_key().to_base64(),
        ))
        .unwrap();
        assert_eq!(
            srv_wildcard.generate_peer_config(),
            format!(
                "[[peer]]\npublic_key = \"{}\"\n# endpoint = \"<host>:55555\"\n",
                srv_sk.public_key()
            )
        );

        // 2) Server with a single concrete listen_addr fills endpoint automatically
        let srv_concrete = Config::parse_str(&format!(
            r#"
[interface]
mode = "server"
interface = "can0"
listen_addrs = ["192.168.1.50"]
private_key = "{}"

[[peer]]
public_key = "{}"
"#,
            srv_sk.to_base64().as_str(),
            cli_sk.public_key().to_base64(),
        ))
        .unwrap();
        let peer_for_client = srv_concrete.generate_peer_config();
        assert_eq!(
            peer_for_client,
            format!(
                "[[peer]]\npublic_key = \"{}\"\nendpoint = \"192.168.1.50\"\n",
                srv_sk.public_key()
            )
        );

        // Pasting the generated block into a client config produces a valid config
        let cli_cfg = Config::parse_str(&format!(
            "[interface]\nmode = \"client\"\ninterface = \"vcan0\"\nprivate_key = \"{}\"\n\n{peer_for_client}",
            cli_sk.to_base64().as_str(),
        ))
        .expect("valid client config with generated [[peer]]");
        assert_eq!(cli_cfg.peers[0].public_key, srv_sk.public_key());

        // 3) Client -> Server [[peer]] block
        let peer_for_server = cli_cfg.generate_peer_config();
        assert_eq!(
            peer_for_server,
            format!("[[peer]]\npublic_key = \"{}\"\n", cli_sk.public_key())
        );

        let srv_cfg = Config::parse_str(&format!(
            "[interface]\nmode = \"server\"\ninterface = \"can0\"\nprivate_key = \"{}\"\n\n{peer_for_server}",
            srv_sk.to_base64().as_str(),
        ))
        .expect("valid server config with generated [[peer]]");
        assert_eq!(srv_cfg.peers[0].public_key, cli_sk.public_key());
    }

    #[test]
    fn init_and_genpeer_bootstrap_without_existing_peers() {
        let srv_sk = PrivateKey::generate().unwrap();
        let cli_sk = PrivateKey::generate().unwrap();

        let srv_init = Config::init_toml(Mode::Server, None, &srv_sk).unwrap();
        let cli_init = Config::init_toml(Mode::Client, Some("vcan1"), &cli_sk).unwrap();
        assert!(Config::init_toml(Mode::Server, Some("bad/if"), &srv_sk).is_err());
        assert!(Config::init_toml(Mode::Server, Some("."), &srv_sk).is_err());
        assert!(Config::init_toml(Mode::Server, Some(".."), &srv_sk).is_err());

        // Interface names containing quotes or backslashes produce valid escaped TOML
        let quoted_init = Config::init_toml(Mode::Client, Some(r#"vcan"0\1"#), &cli_sk).unwrap();
        let parsed_quoted: Config = toml::from_str(&quoted_init).unwrap();
        assert_eq!(parsed_quoted.interface.interface, r#"vcan"0\1"#);

        // genpeer succeeds on freshly initialized configs that have no [[peer]] yet
        let peer_for_client = Config::generate_peer_from_str(&srv_init)
            .unwrap()
            .replace("# endpoint = \"<host>\"", "endpoint = \"192.168.1.50\"");
        let peer_for_server = Config::generate_peer_from_str(&cli_init).unwrap();

        let full_srv = Config::parse_str(&format!("{}\n{peer_for_server}", srv_init.as_str()))
            .expect("bootstrapped server config");
        let full_cli = Config::parse_str(&format!("{}\n{peer_for_client}", cli_init.as_str()))
            .expect("bootstrapped client config");

        assert_eq!(full_srv.interface.interface, "can0");
        assert_eq!(full_cli.interface.interface, "vcan1");
        assert_eq!(full_srv.peers[0].public_key, cli_sk.public_key());
        assert_eq!(full_cli.peers[0].public_key, srv_sk.public_key());
    }

    #[test]
    fn check_file_permissions_warns_only_when_group_or_world_accessible() {
        use std::os::unix::fs::PermissionsExt as _;

        let path =
            std::env::temp_dir().join(format!("canwire-perm-test-{}.toml", std::process::id()));
        fs::write(&path, "").unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            check_file_permissions_with_cred_dir(&path, None).unwrap(),
            None
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o440)).unwrap();
        assert!(
            check_file_permissions_with_cred_dir(&path, None)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            check_file_permissions_with_cred_dir(&path, path.parent()).unwrap(),
            None
        );

        let fake_cred_dir =
            std::env::temp_dir().join(format!("canwire-cred-dir-test-{}", std::process::id()));
        fs::create_dir_all(&fake_cred_dir).unwrap();
        let escaped_path = fake_cred_dir.join("..").join(path.file_name().unwrap());
        assert!(
            check_file_permissions_with_cred_dir(&escaped_path, Some(&fake_cred_dir))
                .unwrap()
                .is_some()
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o460)).unwrap();
        assert!(
            check_file_permissions_with_cred_dir(&path, path.parent())
                .unwrap()
                .is_some()
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            check_file_permissions_with_cred_dir(&path, None)
                .unwrap()
                .is_some()
        );
        assert!(
            check_file_permissions_with_cred_dir(&path, path.parent())
                .unwrap()
                .is_some()
        );

        let _ = fs::remove_dir(&fake_cred_dir);
        let _ = fs::remove_file(&path);
    }
}
