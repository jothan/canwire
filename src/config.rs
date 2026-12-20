// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//! TOML configuration loader, CAN ID+mask matching, and validation.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use serde::Deserialize;
use serde::de::{self, Deserializer};
use thiserror::Error;

use crate::crypto::{PrivateKey, PublicKey};
use crate::wire::{DEFAULT_MAX_FLOWS, EXT_ID_MAX, STD_ID_MAX};

/// Maximum Linux network interface name length (`IFNAMSIZ - 1`).
const MAX_IFNAME_LEN: usize = 15;

/// Default QUIC idle timeout in milliseconds.
pub const DEFAULT_IDLE_TIMEOUT_MS: u64 = 5_000;

/// Default QUIC keep-alive interval in milliseconds.
pub const DEFAULT_KEEP_ALIVE_MS: u64 = 1_000;

/// Default QUIC max ACK delay in milliseconds.
pub const DEFAULT_MAX_ACK_DELAY_MS: u64 = 2;

/// Operating mode of a CANwire instance.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Deserialize)]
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
    pub const fn to_tos_byte(self) -> u8 {
        self.0 << 2
    }

    pub const fn raw(self) -> u8 {
        self.0
    }

    pub fn from_raw(val: u8) -> Option<Self> {
        if val <= 63 { Some(Self(val)) } else { None }
    }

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
    pub fn matches(&self, is_ext: bool, can_id: u32) -> bool {
        match *self {
            Self::Any => true,
            Self::Std { id, mask } => !is_ext && (can_id & mask) == id,
            Self::Ext { id, mask } => is_ext && (can_id & mask) == id,
        }
    }
}

impl<'de> Deserialize<'de> for CanFilter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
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

        let (host, port_str) = spec.rsplit_once(':').ok_or_else(|| {
            format!("invalid endpoint '{spec}': expected 'host:port' or '[ipv6]:port'")
        })?;
        if host.is_empty()
            || host.contains('[')
            || host.contains(']')
            || host.chars().any(char::is_whitespace)
        {
            return Err(format!("invalid endpoint host '{host}' in '{spec}'"));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|e| format!("invalid endpoint port '{port_str}' in '{spec}': {e}"))?;
        if port == 0 {
            return Err(format!("endpoint port must be non-zero in '{spec}'"));
        }
        Ok(Self::Host {
            host: host.to_string(),
            port,
        })
    }

    pub fn host_str(&self) -> String {
        match self {
            Self::Socket(addr) => addr.ip().to_string(),
            Self::Host { host, .. } => host.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Socket(addr) => addr.port(),
            Self::Host { port, .. } => *port,
        }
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

impl<'de> Deserialize<'de> for EndpointAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

fn default_listen_addrs() -> Vec<IpAddr> {
    vec![
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    ]
}

fn deserialize_ip_one_or_many<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<IpAddr>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(IpAddr),
        Many(Vec<IpAddr>),
    }
    match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(ip) => Ok(vec![ip]),
        OneOrMany::Many(ips) => Ok(ips),
    }
}

fn default_idle_timeout_ms() -> u64 {
    DEFAULT_IDLE_TIMEOUT_MS
}

fn default_keep_alive_ms() -> u64 {
    DEFAULT_KEEP_ALIVE_MS
}

fn default_max_ack_delay_ms() -> u64 {
    DEFAULT_MAX_ACK_DELAY_MS
}

fn default_max_flows() -> usize {
    DEFAULT_MAX_FLOWS
}

fn default_allow_all() -> Vec<CanFilter> {
    vec![CanFilter::Any]
}

fn deserialize_private_key<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<PrivateKey, D::Error> {
    let s = String::deserialize(deserializer)?;
    PrivateKey::from_base64(&s).map_err(de::Error::custom)
}

fn deserialize_public_key<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<PublicKey, D::Error> {
    let s = String::deserialize(deserializer)?;
    PublicKey::from_base64(&s).map_err(de::Error::custom)
}

fn deserialize_filter_one_or_many<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<CanFilter>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(CanFilter),
        Many(Vec<CanFilter>),
    }
    match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(f) => Ok(vec![f]),
        OneOrMany::Many(v) => Ok(v),
    }
}

/// `[interface]` section configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    pub mode: Mode,
    pub interface: String,
    #[serde(default)]
    pub create_interface: bool,
    pub tx_queue_len: Option<u32>,
    #[serde(
        default = "default_listen_addrs",
        alias = "listen_addr",
        deserialize_with = "deserialize_ip_one_or_many"
    )]
    pub listen_addrs: Vec<IpAddr>,
    pub listen_port: Option<u16>,
    #[serde(deserialize_with = "deserialize_private_key")]
    pub private_key: PrivateKey,
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
    #[serde(default = "default_keep_alive_ms")]
    pub keep_alive_ms: u64,
    #[serde(default = "default_max_ack_delay_ms")]
    pub max_ack_delay_ms: u64,
    #[serde(default)]
    pub congestion_control: CongestionControl,
    pub dscp: Option<Dscp>,
    pub socket_priority: Option<u32>,
    #[serde(default = "default_max_flows")]
    pub max_flows: usize,
}

impl InterfaceConfig {
    /// Server bind addresses (`listen_addrs` paired with `listen_port`).
    pub fn bind_addrs(&self) -> Vec<SocketAddr> {
        let Some(port) = self.listen_port else {
            return Vec::new();
        };
        self.listen_addrs
            .iter()
            .map(|&ip| SocketAddr::new(ip, port))
            .collect()
    }
}

/// `[[peer]]` section configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub name: Option<String>,
    #[serde(deserialize_with = "deserialize_public_key")]
    pub public_key: PublicKey,
    pub endpoint: Option<EndpointAddr>,
    #[serde(
        default = "default_allow_all",
        deserialize_with = "deserialize_filter_one_or_many"
    )]
    pub allow_tx: Vec<CanFilter>,
    #[serde(
        default = "default_allow_all",
        deserialize_with = "deserialize_filter_one_or_many"
    )]
    pub allow_rx: Vec<CanFilter>,
}

impl PeerConfig {
    /// Check whether this peer is permitted to transmit `(is_ext, can_id)`.
    pub fn allows_tx(&self, is_ext: bool, can_id: u32) -> bool {
        self.allow_tx.iter().any(|f| f.matches(is_ext, can_id))
    }

    /// Check whether this peer is permitted to receive `(is_ext, can_id)`.
    pub fn allows_rx(&self, is_ext: bool, can_id: u32) -> bool {
        self.allow_rx.iter().any(|f| f.matches(is_ext, can_id))
    }
}

/// `[[rule]]` section configuration.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    #[serde(rename = "match", deserialize_with = "deserialize_filter_one_or_many")]
    pub match_filters: Vec<CanFilter>,
    #[serde(default)]
    pub send_mode: SendMode,
    #[serde(default)]
    pub recv_policy: RecvPolicy,
    #[serde(default)]
    pub priority: i32,
    pub group_mask: Option<u32>,
    pub max_age_ms: Option<u64>,
}

impl RuleConfig {
    pub fn matches(&self, is_ext: bool, can_id: u32) -> bool {
        self.match_filters.iter().any(|f| f.matches(is_ext, can_id))
    }
}

/// Result of matching a frame against configured `[[rule]]` sections.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MatchedRule<'a> {
    /// Index of the matched rule, or `None` when the built-in default applies.
    pub index: Option<usize>,
    pub send_mode: SendMode,
    pub recv_policy: RecvPolicy,
    pub priority: i32,
    pub group_mask: Option<u32>,
    pub max_age_ms: Option<u64>,
    pub rule: Option<&'a RuleConfig>,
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

    /// Evaluate `[[rule]]` sections top-to-bottom (first match wins) with built-in fallback.
    pub fn match_rule(&self, is_ext: bool, can_id: u32) -> MatchedRule<'_> {
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.matches(is_ext, can_id) {
                return MatchedRule {
                    index: Some(idx),
                    send_mode: rule.send_mode,
                    recv_policy: rule.recv_policy,
                    priority: rule.priority,
                    group_mask: rule.group_mask,
                    max_age_ms: rule.max_age_ms,
                    rule: Some(rule),
                };
            }
        }
        MatchedRule {
            index: None,
            send_mode: SendMode::Reliable,
            recv_policy: RecvPolicy::Pass,
            priority: 0,
            group_mask: None,
            max_age_ms: None,
            rule: None,
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let iface = &self.interface;

        if iface.interface.is_empty()
            || iface.interface.len() > MAX_IFNAME_LEN
            || !iface
                .interface
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'/')
        {
            return Err(ConfigError::Validation(format!(
                "invalid CAN interface name '{}'",
                iface.interface
            )));
        }

        if let Some(qlen) = iface.tx_queue_len
            && qlen == 0
        {
            return Err(ConfigError::Validation(
                "tx_queue_len must be greater than 0".into(),
            ));
        }

        if iface.idle_timeout_ms == 0 {
            return Err(ConfigError::Validation(
                "idle_timeout_ms must be greater than 0".into(),
            ));
        }

        if iface.keep_alive_ms >= iface.idle_timeout_ms {
            return Err(ConfigError::Validation(format!(
                "keep_alive_ms ({}) must be smaller than idle_timeout_ms ({})",
                iface.keep_alive_ms, iface.idle_timeout_ms
            )));
        }

        if iface.max_ack_delay_ms > 1_000 {
            return Err(ConfigError::Validation(
                "max_ack_delay_ms must be <= 1000".into(),
            ));
        }

        if iface.max_flows == 0 {
            return Err(ConfigError::Validation(
                "max_flows must be greater than 0".into(),
            ));
        }

        let mut seen_keys = HashSet::new();
        for peer in &self.peers {
            if !seen_keys.insert(peer.public_key) {
                return Err(ConfigError::Validation(format!(
                    "duplicate [[peer]] public_key {}",
                    peer.public_key
                )));
            }
        }

        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.match_filters.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "[[rule]] #{idx}: match must not be empty"
                )));
            }
            if let Some(age) = rule.max_age_ms
                && age == 0
            {
                return Err(ConfigError::Validation(format!(
                    "[[rule]] #{idx}: max_age_ms must be greater than 0"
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

        match iface.mode {
            Mode::Server => {
                if iface.listen_port.is_none() {
                    return Err(ConfigError::Validation(
                        "server mode requires listen_port in [interface]".into(),
                    ));
                }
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
                if iface.listen_port.is_some() {
                    return Err(ConfigError::Validation(
                        "listen_port in [interface] is only valid in server mode".into(),
                    ));
                }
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
pub fn check_file_permissions(path: &Path) -> Result<Option<String>, ConfigError> {
    let meta = fs::metadata(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Ok(Some(format!(
                "config file '{}' has permissive mode {:04o}; recommend chmod 600 to protect private_key",
                path.display(),
                mode
            )));
        }
    }

    Ok(None)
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
        assert!(ext_masked.matches(true, 0x1FFCC000));
        assert!(ext_masked.matches(true, 0x1FFCFFFF));
        assert!(!ext_masked.matches(true, 0x1FFC8000));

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
allow_tx = ["std:*", "ext:0x1FFC0000/0x1FFC0000"]
allow_rx = ["*"]

[[peer]]
name = "monitor"
public_key = "{}"
allow_tx = []
allow_rx = "std:*"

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
        assert_eq!(cfg.interface.tx_queue_len, Some(128));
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

        // ACL checks
        assert!(cfg.peers[0].allows_tx(false, 0x3F0));
        assert!(cfg.peers[0].allows_tx(true, 0x1FFCC001));
        assert!(!cfg.peers[0].allows_tx(true, 0x00100000));
        assert!(!cfg.peers[1].allows_tx(false, 0x3F0));
        assert!(cfg.peers[1].allows_rx(false, 0x3F0));
        assert!(!cfg.peers[1].allows_rx(true, 0x3F0));

        // First-match rule evaluation
        let r0 = cfg.match_rule(false, 0x100);
        assert_eq!(r0.index, Some(0));
        assert_eq!(r0.send_mode, SendMode::Reliable);
        assert_eq!(r0.priority, 100);

        let r1 = cfg.match_rule(true, 0x1FFCC123);
        assert_eq!(r1.index, Some(1));
        assert_eq!(r1.send_mode, SendMode::Unreliable);
        assert_eq!(r1.recv_policy, RecvPolicy::DropOld);
        assert_eq!(r1.group_mask, Some(0x1FFF_FFFE));
        assert_eq!(r1.max_age_ms, Some(20));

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
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(
            cfg.peers[0].endpoint,
            Some(EndpointAddr::Socket("127.0.0.1:51821".parse().unwrap()))
        );

        // IPv6 literal and hostname endpoints
        assert_eq!(
            EndpointAddr::parse("[::1]:51821").unwrap(),
            EndpointAddr::Socket("[::1]:51821".parse().unwrap())
        );
        assert_eq!(
            EndpointAddr::parse("can-host.local:51821").unwrap(),
            EndpointAddr::Host {
                host: "can-host.local".into(),
                port: 51821,
            }
        );
        assert!(EndpointAddr::parse("[::1]:0").is_err());
        assert!(EndpointAddr::parse("no-port").is_err());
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
    }
}
