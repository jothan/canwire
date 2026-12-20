// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//! WireGuard-style INI configuration parser, CAN ID+mask matching, and validation.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use ini_core::{Item, Parser};
use thiserror::Error;

use crate::crypto::{CryptoError, PrivateKey, PublicKey};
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
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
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
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum SendMode {
    /// Dedicated per-flow unidirectional QUIC stream (lossless, ordered within flow).
    #[default]
    Reliable,
    /// QUIC datagrams (zero retransmit delay, subject to receiver `RecvPolicy`).
    Unreliable,
}

/// Receiver-side handling policy for incoming frames matching a rule.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum RecvPolicy {
    /// Deliver every received frame immediately, even if out of order.
    #[default]
    Pass,
    /// Enforce RFC 1982 serial comparison per sender `flow_id` and drop stale frames.
    DropOld,
}

/// QUIC congestion controller selection.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum CongestionControl {
    #[default]
    Bbr,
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
        if val <= 63 { Some(Self(val)) } else { None }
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

/// `[Interface]` section configuration.
#[derive(Clone, Debug)]
pub struct InterfaceConfig {
    pub mode: Mode,
    pub interface: String,
    pub create_interface: bool,
    pub tx_queue_len: Option<u32>,
    pub listen_addr: IpAddr,
    pub listen_port: Option<u16>,
    pub private_key: PrivateKey,
    pub idle_timeout_ms: u64,
    pub keep_alive_ms: u64,
    pub max_ack_delay_ms: u64,
    pub congestion_control: CongestionControl,
    pub dscp: Option<Dscp>,
    pub socket_priority: Option<u32>,
    pub max_flows: usize,
}

impl InterfaceConfig {
    /// Server bind address (`ListenAddr:ListenPort`), if `ListenPort` is configured.
    pub fn bind_addr(&self) -> Option<SocketAddr> {
        self.listen_port
            .map(|port| SocketAddr::new(self.listen_addr, port))
    }
}

/// `[Peer]` section configuration.
#[derive(Clone, Debug)]
pub struct PeerConfig {
    pub name: Option<String>,
    pub public_key: PublicKey,
    pub endpoint: Option<SocketAddr>,
    pub allow_tx: Vec<CanFilter>,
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

/// `[Rule]` section configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleConfig {
    pub match_filters: Vec<CanFilter>,
    pub send_mode: SendMode,
    pub recv_policy: RecvPolicy,
    pub priority: i32,
    pub group_mask: Option<u32>,
    pub max_age_ms: Option<u64>,
}

impl RuleConfig {
    pub fn matches(&self, is_ext: bool, can_id: u32) -> bool {
        self.match_filters.iter().any(|f| f.matches(is_ext, can_id))
    }
}

/// Result of matching a frame against configured `[Rule]` sections.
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
#[derive(Clone, Debug)]
pub struct Config {
    pub interface: InterfaceConfig,
    pub peers: Vec<PeerConfig>,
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

    #[error("line {line}: syntax error: {message}")]
    Syntax { line: u32, message: String },

    #[error("line {line}: unknown section '[{section}]'")]
    UnknownSection { line: u32, section: String },

    #[error("line {line}: unknown key '{key}' in [{section}]")]
    UnknownKey {
        line: u32,
        section: String,
        key: String,
    },

    #[error("line {line}: duplicate key '{key}' in [{section}]")]
    DuplicateKey {
        line: u32,
        section: String,
        key: String,
    },

    #[error("line {line}: invalid value for '{key}': {message}")]
    InvalidValue {
        line: u32,
        key: String,
        message: String,
    },

    #[error("invalid key material: {0}")]
    Crypto(#[from] CryptoError),

    #[error("configuration validation error: {0}")]
    Validation(String),
}

impl Config {
    /// Load and validate a configuration file from disk.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse_str(&content)
    }

    /// Parse and validate a WireGuard-style INI configuration from a string.
    pub fn parse_str(input: &str) -> Result<Self, ConfigError> {
        let mut parser = Parser::new(input).comment_char(b'#').auto_trim(true);

        enum Section {
            None,
            Interface(InterfaceBuilder),
            Peer(PeerBuilder),
            Rule(RuleBuilder),
        }

        let mut current = Section::None;
        let mut interface: Option<InterfaceConfig> = None;
        let mut peers = Vec::new();
        let mut rules = Vec::new();

        while let Some(item) = parser.next() {
            let line = parser.line();
            match item {
                Item::Blank | Item::Comment(_) => {}
                Item::Error(raw) => {
                    return Err(ConfigError::Syntax {
                        line,
                        message: format!("malformed line '{raw}'"),
                    });
                }
                Item::SectionEnd => match std::mem::replace(&mut current, Section::None) {
                    Section::None => {}
                    Section::Interface(b) => {
                        if interface.is_some() {
                            return Err(ConfigError::Validation(
                                "multiple [Interface] sections are not allowed".into(),
                            ));
                        }
                        interface = Some(b.build()?);
                    }
                    Section::Peer(b) => peers.push(b.build()?),
                    Section::Rule(b) => rules.push(b.build()?),
                },
                Item::Section(name) => {
                    current = match name {
                        "Interface" => Section::Interface(InterfaceBuilder::default()),
                        "Peer" => Section::Peer(PeerBuilder::default()),
                        "Rule" => Section::Rule(RuleBuilder::default()),
                        _ => {
                            return Err(ConfigError::UnknownSection {
                                line,
                                section: name.to_string(),
                            });
                        }
                    };
                }
                Item::Property(key, None) => {
                    // Handle whitespace-only or indented comment lines gracefully.
                    if key.is_empty() || key.starts_with('#') || key.starts_with(';') {
                        continue;
                    }
                    return Err(ConfigError::Syntax {
                        line,
                        message: format!("expected 'Key = Value', got '{key}'"),
                    });
                }
                Item::Property(key, Some(value)) => {
                    if key.starts_with('#') || key.starts_with(';') {
                        continue;
                    }
                    match &mut current {
                        Section::None => {
                            return Err(ConfigError::Syntax {
                                line,
                                message: format!("property '{key}' appears outside any section"),
                            });
                        }
                        Section::Interface(b) => b.set(line, key, value)?,
                        Section::Peer(b) => b.set(line, key, value)?,
                        Section::Rule(b) => b.set(line, key, value)?,
                    }
                }
            }
        }

        let interface = interface.ok_or_else(|| {
            ConfigError::Validation("missing required [Interface] section".into())
        })?;

        let cfg = Self {
            interface,
            peers,
            rules,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Evaluate `[Rule]` sections top-to-bottom (first match wins) with built-in fallback.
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
                "TxQueueLen must be greater than 0".into(),
            ));
        }

        if iface.idle_timeout_ms == 0 {
            return Err(ConfigError::Validation(
                "IdleTimeoutMs must be greater than 0".into(),
            ));
        }

        if iface.keep_alive_ms >= iface.idle_timeout_ms {
            return Err(ConfigError::Validation(format!(
                "KeepAliveMs ({}) must be smaller than IdleTimeoutMs ({})",
                iface.keep_alive_ms, iface.idle_timeout_ms
            )));
        }

        if iface.max_ack_delay_ms > 1_000 {
            return Err(ConfigError::Validation(
                "MaxAckDelayMs must be <= 1000".into(),
            ));
        }

        if iface.max_flows == 0 {
            return Err(ConfigError::Validation(
                "MaxFlows must be greater than 0".into(),
            ));
        }

        let mut seen_keys = HashSet::new();
        for peer in &self.peers {
            if !seen_keys.insert(peer.public_key) {
                return Err(ConfigError::Validation(format!(
                    "duplicate [Peer] PublicKey {}",
                    peer.public_key
                )));
            }
        }

        match iface.mode {
            Mode::Server => {
                if iface.listen_port.is_none() {
                    return Err(ConfigError::Validation(
                        "server mode requires ListenPort in [Interface]".into(),
                    ));
                }
                if iface.create_interface {
                    return Err(ConfigError::Validation(
                        "CreateInterface = true is only valid in client mode".into(),
                    ));
                }
                if self.peers.is_empty() {
                    return Err(ConfigError::Validation(
                        "server mode requires at least one [Peer] section".into(),
                    ));
                }
                for peer in &self.peers {
                    if peer.endpoint.is_some() {
                        return Err(ConfigError::Validation(
                            "Endpoint in [Peer] is only valid in client mode".into(),
                        ));
                    }
                }
            }
            Mode::Client => {
                if iface.listen_port.is_some() {
                    return Err(ConfigError::Validation(
                        "ListenPort in [Interface] is only valid in server mode".into(),
                    ));
                }
                if self.peers.len() != 1 {
                    return Err(ConfigError::Validation(format!(
                        "client mode requires exactly one [Peer] section, found {}",
                        self.peers.len()
                    )));
                }
                if self.peers[0].endpoint.is_none() {
                    return Err(ConfigError::Validation(
                        "client mode requires Endpoint in [Peer]".into(),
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
                "config file '{}' has permissive mode {:04o}; recommend chmod 600 to protect PrivateKey",
                path.display(),
                mode
            )));
        }
    }

    Ok(None)
}

#[derive(Default)]
struct InterfaceBuilder {
    mode: Option<Mode>,
    interface: Option<String>,
    create_interface: Option<bool>,
    tx_queue_len: Option<u32>,
    listen_addr: Option<IpAddr>,
    listen_port: Option<u16>,
    private_key: Option<PrivateKey>,
    idle_timeout_ms: Option<u64>,
    keep_alive_ms: Option<u64>,
    max_ack_delay_ms: Option<u64>,
    congestion_control: Option<CongestionControl>,
    dscp: Option<Dscp>,
    socket_priority: Option<u32>,
    max_flows: Option<usize>,
}

impl InterfaceBuilder {
    fn set(&mut self, line: u32, key: &str, value: &str) -> Result<(), ConfigError> {
        match key {
            "Mode" => set_once(&mut self.mode, line, "Interface", key, parse_mode(value)?)?,
            "Interface" => set_once(
                &mut self.interface,
                line,
                "Interface",
                key,
                value.to_string(),
            )?,
            "CreateInterface" => set_once(
                &mut self.create_interface,
                line,
                "Interface",
                key,
                parse_bool(line, key, value)?,
            )?,
            "TxQueueLen" => set_once(
                &mut self.tx_queue_len,
                line,
                "Interface",
                key,
                parse_int(line, key, value)?,
            )?,
            "ListenAddr" => {
                let addr = value
                    .parse::<IpAddr>()
                    .map_err(|e| ConfigError::InvalidValue {
                        line,
                        key: key.into(),
                        message: e.to_string(),
                    })?;
                set_once(&mut self.listen_addr, line, "Interface", key, addr)?;
            }
            "ListenPort" => set_once(
                &mut self.listen_port,
                line,
                "Interface",
                key,
                parse_int(line, key, value)?,
            )?,
            "PrivateKey" => {
                let sk = PrivateKey::from_base64(value)?;
                set_once(&mut self.private_key, line, "Interface", key, sk)?;
            }
            "IdleTimeoutMs" => set_once(
                &mut self.idle_timeout_ms,
                line,
                "Interface",
                key,
                parse_int(line, key, value)?,
            )?,
            "KeepAliveMs" => set_once(
                &mut self.keep_alive_ms,
                line,
                "Interface",
                key,
                parse_int(line, key, value)?,
            )?,
            "MaxAckDelayMs" => set_once(
                &mut self.max_ack_delay_ms,
                line,
                "Interface",
                key,
                parse_int(line, key, value)?,
            )?,
            "CongestionControl" => set_once(
                &mut self.congestion_control,
                line,
                "Interface",
                key,
                parse_cc(line, key, value)?,
            )?,
            "Dscp" => {
                let dscp = Dscp::parse(value).ok_or_else(|| ConfigError::InvalidValue {
                    line,
                    key: key.into(),
                    message: format!("unrecognized DSCP value '{value}'"),
                })?;
                set_once(&mut self.dscp, line, "Interface", key, dscp)?;
            }
            "SocketPriority" => set_once(
                &mut self.socket_priority,
                line,
                "Interface",
                key,
                parse_int(line, key, value)?,
            )?,
            "MaxFlows" => set_once(
                &mut self.max_flows,
                line,
                "Interface",
                key,
                parse_int(line, key, value)?,
            )?,
            _ => {
                return Err(ConfigError::UnknownKey {
                    line,
                    section: "Interface".into(),
                    key: key.into(),
                });
            }
        }
        Ok(())
    }

    fn build(self) -> Result<InterfaceConfig, ConfigError> {
        Ok(InterfaceConfig {
            mode: self
                .mode
                .ok_or_else(|| ConfigError::Validation("[Interface] missing Mode".into()))?,
            interface: self
                .interface
                .ok_or_else(|| ConfigError::Validation("[Interface] missing Interface".into()))?,
            create_interface: self.create_interface.unwrap_or(false),
            tx_queue_len: self.tx_queue_len,
            listen_addr: self
                .listen_addr
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            listen_port: self.listen_port,
            private_key: self
                .private_key
                .ok_or_else(|| ConfigError::Validation("[Interface] missing PrivateKey".into()))?,
            idle_timeout_ms: self.idle_timeout_ms.unwrap_or(DEFAULT_IDLE_TIMEOUT_MS),
            keep_alive_ms: self.keep_alive_ms.unwrap_or(DEFAULT_KEEP_ALIVE_MS),
            max_ack_delay_ms: self.max_ack_delay_ms.unwrap_or(DEFAULT_MAX_ACK_DELAY_MS),
            congestion_control: self.congestion_control.unwrap_or_default(),
            dscp: self.dscp,
            socket_priority: self.socket_priority,
            max_flows: self.max_flows.unwrap_or(DEFAULT_MAX_FLOWS),
        })
    }
}

#[derive(Default)]
struct PeerBuilder {
    name: Option<String>,
    public_key: Option<PublicKey>,
    endpoint: Option<SocketAddr>,
    allow_tx: Option<Vec<CanFilter>>,
    allow_rx: Option<Vec<CanFilter>>,
}

impl PeerBuilder {
    fn set(&mut self, line: u32, key: &str, value: &str) -> Result<(), ConfigError> {
        match key {
            "Name" => set_once(&mut self.name, line, "Peer", key, value.to_string())?,
            "PublicKey" => {
                let pk = PublicKey::from_base64(value)?;
                set_once(&mut self.public_key, line, "Peer", key, pk)?;
            }
            "Endpoint" => {
                let addr = value
                    .parse::<SocketAddr>()
                    .map_err(|e| ConfigError::InvalidValue {
                        line,
                        key: key.into(),
                        message: e.to_string(),
                    })?;
                set_once(&mut self.endpoint, line, "Peer", key, addr)?;
            }
            "AllowTx" => set_once(
                &mut self.allow_tx,
                line,
                "Peer",
                key,
                parse_filter_list(line, key, value, true)?,
            )?,
            "AllowRx" => set_once(
                &mut self.allow_rx,
                line,
                "Peer",
                key,
                parse_filter_list(line, key, value, true)?,
            )?,
            _ => {
                return Err(ConfigError::UnknownKey {
                    line,
                    section: "Peer".into(),
                    key: key.into(),
                });
            }
        }
        Ok(())
    }

    fn build(self) -> Result<PeerConfig, ConfigError> {
        Ok(PeerConfig {
            name: self.name,
            public_key: self
                .public_key
                .ok_or_else(|| ConfigError::Validation("[Peer] missing PublicKey".into()))?,
            endpoint: self.endpoint,
            allow_tx: self.allow_tx.unwrap_or_else(|| vec![CanFilter::Any]),
            allow_rx: self.allow_rx.unwrap_or_else(|| vec![CanFilter::Any]),
        })
    }
}

#[derive(Default)]
struct RuleBuilder {
    match_filters: Option<Vec<CanFilter>>,
    send_mode: Option<SendMode>,
    recv_policy: Option<RecvPolicy>,
    priority: Option<i32>,
    group_mask: Option<u32>,
    max_age_ms: Option<u64>,
}

impl RuleBuilder {
    fn set(&mut self, line: u32, key: &str, value: &str) -> Result<(), ConfigError> {
        match key {
            "Match" => set_once(
                &mut self.match_filters,
                line,
                "Rule",
                key,
                parse_filter_list(line, key, value, false)?,
            )?,
            "SendMode" => set_once(
                &mut self.send_mode,
                line,
                "Rule",
                key,
                parse_send_mode(line, key, value)?,
            )?,
            "RecvPolicy" => set_once(
                &mut self.recv_policy,
                line,
                "Rule",
                key,
                parse_recv_policy(line, key, value)?,
            )?,
            "Priority" => set_once(
                &mut self.priority,
                line,
                "Rule",
                key,
                parse_int(line, key, value)?,
            )?,
            "GroupMask" => {
                let mask = parse_u32_auto(value).ok_or_else(|| ConfigError::InvalidValue {
                    line,
                    key: key.into(),
                    message: format!("invalid GroupMask '{value}'"),
                })?;
                if mask > EXT_ID_MAX {
                    return Err(ConfigError::InvalidValue {
                        line,
                        key: key.into(),
                        message: format!("GroupMask 0x{mask:x} exceeds 0x{EXT_ID_MAX:x}"),
                    });
                }
                set_once(&mut self.group_mask, line, "Rule", key, mask)?;
            }
            "MaxAgeMs" => {
                let age: u64 = parse_int(line, key, value)?;
                if age == 0 {
                    return Err(ConfigError::InvalidValue {
                        line,
                        key: key.into(),
                        message: "MaxAgeMs must be greater than 0".into(),
                    });
                }
                set_once(&mut self.max_age_ms, line, "Rule", key, age)?;
            }
            _ => {
                return Err(ConfigError::UnknownKey {
                    line,
                    section: "Rule".into(),
                    key: key.into(),
                });
            }
        }
        Ok(())
    }

    fn build(self) -> Result<RuleConfig, ConfigError> {
        let match_filters = self
            .match_filters
            .ok_or_else(|| ConfigError::Validation("[Rule] missing Match".into()))?;
        if let Some(mask) = self.group_mask {
            let all_std = match_filters
                .iter()
                .all(|f| matches!(f, CanFilter::Std { .. }));
            if all_std && mask > STD_ID_MAX {
                return Err(ConfigError::Validation(format!(
                    "[Rule] GroupMask 0x{mask:x} exceeds 11-bit standard CAN ID range 0x{STD_ID_MAX:x}"
                )));
            }
        }
        Ok(RuleConfig {
            match_filters,
            send_mode: self.send_mode.unwrap_or_default(),
            recv_policy: self.recv_policy.unwrap_or_default(),
            priority: self.priority.unwrap_or(0),
            group_mask: self.group_mask,
            max_age_ms: self.max_age_ms,
        })
    }
}

fn set_once<T>(
    slot: &mut Option<T>,
    line: u32,
    section: &str,
    key: &str,
    val: T,
) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(ConfigError::DuplicateKey {
            line,
            section: section.into(),
            key: key.into(),
        });
    }
    *slot = Some(val);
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

fn parse_int<T: std::str::FromStr>(line: u32, key: &str, value: &str) -> Result<T, ConfigError>
where
    T::Err: fmt::Display,
{
    value
        .trim()
        .parse::<T>()
        .map_err(|e| ConfigError::InvalidValue {
            line,
            key: key.into(),
            message: e.to_string(),
        })
}

fn parse_bool(line: u32, key: &str, value: &str) -> Result<bool, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(ConfigError::InvalidValue {
            line,
            key: key.into(),
            message: format!("expected true/false, got '{value}'"),
        }),
    }
}

fn parse_mode(value: &str) -> Result<Mode, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "server" => Ok(Mode::Server),
        "client" => Ok(Mode::Client),
        _ => Err(ConfigError::Validation(format!(
            "invalid Mode '{value}': expected 'server' or 'client'"
        ))),
    }
}

fn parse_send_mode(line: u32, key: &str, value: &str) -> Result<SendMode, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "reliable" => Ok(SendMode::Reliable),
        "unreliable" => Ok(SendMode::Unreliable),
        _ => Err(ConfigError::InvalidValue {
            line,
            key: key.into(),
            message: format!("expected 'reliable' or 'unreliable', got '{value}'"),
        }),
    }
}

fn parse_recv_policy(line: u32, key: &str, value: &str) -> Result<RecvPolicy, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "pass" => Ok(RecvPolicy::Pass),
        "drop-old" => Ok(RecvPolicy::DropOld),
        _ => Err(ConfigError::InvalidValue {
            line,
            key: key.into(),
            message: format!("expected 'pass' or 'drop-old', got '{value}'"),
        }),
    }
}

fn parse_cc(line: u32, key: &str, value: &str) -> Result<CongestionControl, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "bbr" => Ok(CongestionControl::Bbr),
        "newreno" | "new-reno" => Ok(CongestionControl::NewReno),
        "cubic" => Ok(CongestionControl::Cubic),
        _ => Err(ConfigError::InvalidValue {
            line,
            key: key.into(),
            message: format!("expected 'bbr', 'newreno', or 'cubic', got '{value}'"),
        }),
    }
}

fn parse_filter_list(
    line: u32,
    key: &str,
    value: &str,
    allow_none: bool,
) -> Result<Vec<CanFilter>, ConfigError> {
    let trimmed = value.trim();
    if allow_none && (trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none")) {
        return Ok(Vec::new());
    }
    let mut filters = Vec::new();
    for item in trimmed.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let filter = CanFilter::parse(item).map_err(|message| ConfigError::InvalidValue {
            line,
            key: key.into(),
            message,
        })?;
        filters.push(filter);
    }
    if filters.is_empty() {
        return Err(ConfigError::InvalidValue {
            line,
            key: key.into(),
            message: "filter list must not be empty".into(),
        });
    }
    Ok(filters)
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

        let ini = format!(
            "\
# Server configuration
[Interface]
Mode = server
Interface = can0
TxQueueLen = 128
ListenPort = 51821
PrivateKey = {}
IdleTimeoutMs = 5000
KeepAliveMs = 1000
MaxAckDelayMs = 2
CongestionControl = bbr
Dscp = EF

[Peer]
Name = controller
PublicKey = {}
AllowTx = std:*, ext:0x1FFC0000/0x1FFC0000
AllowRx = *

[Peer]
Name = monitor
PublicKey = {}
AllowTx = none
AllowRx = std:*

[Rule]
Match = std:*
SendMode = reliable
RecvPolicy = pass
Priority = 100

[Rule]
Match = ext:0x1FFCC000/0x1FFFC000
SendMode = unreliable
RecvPolicy = drop-old
GroupMask = 0x1FFFFFFE
MaxAgeMs = 20
Priority = 10
",
            server_sk.to_base64().as_str(),
            peer1_pk.to_base64(),
            peer2_pk.to_base64(),
        );

        let cfg = Config::parse_str(&ini).unwrap();
        assert_eq!(cfg.interface.mode, Mode::Server);
        assert_eq!(cfg.interface.interface, "can0");
        assert_eq!(cfg.interface.tx_queue_len, Some(128));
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
    fn parse_valid_client_config() {
        let client_sk = PrivateKey::generate().unwrap();
        let server_pk = PrivateKey::generate().unwrap().public_key();

        let ini = format!(
            "\
[Interface]
Mode = client
Interface = vcan0
CreateInterface = true
TxQueueLen = 128
PrivateKey = {}

[Peer]
PublicKey = {}
Endpoint = 127.0.0.1:51821
",
            client_sk.to_base64().as_str(),
            server_pk.to_base64(),
        );

        let cfg = Config::parse_str(&ini).unwrap();
        assert_eq!(cfg.interface.mode, Mode::Client);
        assert!(cfg.interface.create_interface);
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(
            cfg.peers[0].endpoint,
            Some("127.0.0.1:51821".parse().unwrap())
        );
    }

    #[test]
    fn config_rejects_invalid_combinations_and_typos() {
        let sk = PrivateKey::generate().unwrap();
        let pk = PrivateKey::generate().unwrap().public_key();

        // Unknown key typo
        let bad_key = format!(
            "[Interface]\nMode = client\nInterface = vcan0\nPrivateKey = {}\nUnknownOpt = 1\n[Peer]\nPublicKey = {}\nEndpoint = 127.0.0.1:51821\n",
            sk.to_base64().as_str(),
            pk.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&bad_key),
            Err(ConfigError::UnknownKey { .. })
        ));

        // Server cannot use CreateInterface = true
        let bad_server = format!(
            "[Interface]\nMode = server\nInterface = can0\nCreateInterface = true\nListenPort = 51821\nPrivateKey = {}\n[Peer]\nPublicKey = {}\n",
            sk.to_base64().as_str(),
            pk.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&bad_server),
            Err(ConfigError::Validation(_))
        ));

        // Client with duplicate/multiple peers rejected
        let pk2 = PrivateKey::generate().unwrap().public_key();
        let two_peers = format!(
            "[Interface]\nMode = client\nInterface = vcan0\nPrivateKey = {}\n[Peer]\nPublicKey = {}\nEndpoint = 127.0.0.1:51821\n[Peer]\nPublicKey = {}\nEndpoint = 127.0.0.1:51822\n",
            sk.to_base64().as_str(),
            pk.to_base64(),
            pk2.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&two_peers),
            Err(ConfigError::Validation(_))
        ));

        // KeepAliveMs >= IdleTimeoutMs rejected
        let bad_timers = format!(
            "[Interface]\nMode = client\nInterface = vcan0\nPrivateKey = {}\nIdleTimeoutMs = 1000\nKeepAliveMs = 1000\n[Peer]\nPublicKey = {}\nEndpoint = 127.0.0.1:51821\n",
            sk.to_base64().as_str(),
            pk.to_base64(),
        );
        assert!(matches!(
            Config::parse_str(&bad_timers),
            Err(ConfigError::Validation(_))
        ));
    }
}
