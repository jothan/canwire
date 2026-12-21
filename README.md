# CANwire

CANwire is a secure Linux SocketCAN network extender over QUIC, designed around WireGuard's operational model: a single TOML config file, raw Ed25519 public keys, `genkey`/`pubkey` key management, and zero PKI.

## Features

- **Mutual raw public key auth (RFC 7250):** Ed25519 keys pinned directly in config; unknown peers are rejected during the TLS 1.3 / QUIC handshake (`ALPN: canwire/1`).
- **Simultaneous IPv4 & IPv6:** Servers bind separate IPv4 and `IPV6_V6ONLY` IPv6 UDP sockets by default; clients resolve `hostname:port`, IPv4, and `[IPv6]:port` endpoints and connect using Happy Eyeballs (RFC 8305) across IPv6 and IPv4 addresses.
- **Shared-bus fan-out:** A server bridges its local CAN interface to all connected clients and fans frames out client-to-client without self-echo loops.
- **Per-rule transport & ordering:** Match 11-bit (`std:`) and 29-bit (`ext:`) CAN IDs by exact value, ID/mask, or wildcard to choose:
  - `reliable` — dedicated prioritized unidirectional QUIC stream per flow (lossless, ordered within flow, no head-of-line blocking across rules).
  - `unreliable` — zero-delay batched QUIC datagrams with optional local `max_age_ms` expiry and receiver-side RFC 1982 `drop-old` filtering.
- **Persistent client interface:** Auto-reconnects with jittered exponential backoff (100 ms to 2 s) while keeping the local `vcan` interface up so attached applications are not disrupted.

## Quick Start

### 1. Install

#### Option A: Prebuilt static binary (no Rust required)

Static Linux binaries (`canwire-linux-x86-64` and `canwire-linux-arm64`) are published on [GitHub Releases](https://github.com/jothan/canwire/releases) and need no runtime libraries:

```sh
ARCH=$(case "$(uname -m)" in
  x86_64) echo x86-64 ;;
  aarch64) echo arm64 ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac) &&
curl -fLO "https://github.com/jothan/canwire/releases/latest/download/canwire-linux-${ARCH}" &&
curl -fLO "https://github.com/jothan/canwire/releases/latest/download/SHA256SUMS" &&
sha256sum -c SHA256SUMS --ignore-missing &&
sudo install -m 755 "canwire-linux-${ARCH}" /usr/local/bin/canwire
```

#### Option B: Compile from source (Linux)

If you prefer to build from source (requires a C compiler and Rust 1.89+):

1. Install a C toolchain (on Debian, Ubuntu, or Raspberry Pi OS):

```sh
sudo apt update && sudo apt install -y build-essential curl git
```

2. Install Rust via [rustup](https://rustup.rs/) (accept the default prompts, then load it into your current shell):

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

3. Download, compile, and install `canwire` in one step (note: on slower boards like a Raspberry Pi this takes a few minutes):

```sh
cargo install --locked --git https://github.com/jothan/canwire
```

This installs `canwire` to `~/.cargo/bin/canwire`. To make it available system-wide (including for systemd), copy it to `/usr/local/bin`:

```sh
sudo install -m 755 ~/.cargo/bin/canwire /usr/local/bin/canwire
```

*(Developers building from a local checkout can run `cargo build --release`, which outputs `target/release/canwire`.)*

### 2. Initialize Configs & Exchange Peer Blocks

On the server:

```sh
canwire init server can0 -o /etc/canwire/can0.toml
canwire genpeer /etc/canwire/can0.toml   # paste into client config (and set endpoint)
```

On each client:

```sh
canwire init client vcan0 -o /etc/canwire/vcan0.toml
canwire genpeer /etc/canwire/vcan0.toml  # paste into server config
```

`canwire init -o` creates the file directly with mode `0600` (refusing to overwrite existing files). You can also generate raw keys manually with `canwire genkey` and `canwire pubkey`.

### 3. Validate

See [examples/server.toml](examples/server.toml) and [examples/client.toml](examples/client.toml) for optional tuning and `[[rule]]` examples, then validate:

```sh
canwire check /etc/canwire/can0.toml
```

### 4. Run

```sh
canwire up /etc/canwire/can0.toml
```

Send `SIGINT` or `SIGTERM` for graceful shutdown. Send `SIGUSR1` to log a live stats snapshot immediately:

```sh
kill -USR1 "$(pidof canwire)"
```

## CLI Reference

| Command | Description |
|---------|-------------|
| `canwire init <server\|client> [interface] [-o <file>]` | Generate a starter `[interface]` config with a fresh Ed25519 private key (to stdout, or a new `0600` file with `-o`). |
| `canwire genkey` | Generate a new base64 Ed25519 private key to stdout. |
| `canwire pubkey` | Read a base64 private key from stdin and print the public key. |
| `canwire genpeer <config>` | Generate the `[[peer]]` TOML block for the opposite side (undetermined `endpoint` is commented out). |
| `canwire check <config>` | Validate TOML syntax, keys, rules, and file permissions. |
| `canwire up <config>` | Run the bridge in the foreground (`RUST_LOG` controls verbosity). |

## Configuration Reference

### `[interface]`

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `mode` | `"server"` \| `"client"` | *required* | Instance role. |
| `interface` | string | *required* | Linux SocketCAN interface name (e.g. `can0`, `vcan0`). |
| `private_key` | string | *required* | 44-char base64 Ed25519 private key. |
| `listen_port` | integer | `51821` (server only) | UDP port to bind on the server (disallowed in client mode). |
| `listen_addrs` | IP or `[IP, ...]` | `["0.0.0.0", "::"]` | Server bind addresses (alias `listen_addr`). IPv6 sockets enforce `IPV6_V6ONLY`. |
| `create_interface` | bool | `false` | Client only: create and bring up a `vcan` interface via `rtnetlink` (`CAP_NET_ADMIN`). |
| `tx_queue_len` | integer (`> 0`) | *unset* | Best-effort interface `txqueuelen` configured via `rtnetlink` on startup. |
| `idle_timeout_ms` | integer (`> 0`) | `5000` | QUIC max idle timeout in milliseconds. |
| `keep_alive_ms` | integer (`< idle_timeout_ms`) | `1000` | QUIC keep-alive interval in milliseconds (`0` disables). |
| `max_ack_delay_ms` | integer (`<= 1000`) | `2` | QUIC max ACK delay in milliseconds. |
| `congestion_control` | `"bbr"` \| `"new-reno"` \| `"cubic"` | `"bbr"` | QUIC congestion controller (`"newreno"` alias accepted). |
| `dscp` | string or `0..=63` | *unset* | DiffServ code point (e.g. `"EF"`, `"CS4"`, `46`) applied via `IP_TOS`/`IPV6_TCLASS`. |
| `socket_priority` | integer | *unset* | Best-effort `SO_PRIORITY` (values `>= 7` require `CAP_NET_ADMIN`). |
| `max_flows` | integer (`1..=65535`) | `4096` | Per-connection cap on tracked flows and concurrent unidirectional streams. |
| `stats_interval_secs` | integer (`> 0`) | *unset* | Optional periodic stats log interval in seconds. |

### `[[peer]]`

Servers require one or more `[[peer]]` entries; clients require exactly one. Optional rule fields on `[[peer]]` set that peer's fallback defaults for frames not matching any `[[rule]]`.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `public_key` | string | *required* | 44-char base64 Ed25519 public key of the remote peer. |
| `name` | string | *unset* | Optional label shown in logs. |
| `endpoint` | string | *client only, required* | Server address as `ip[:port]`, `[ipv6][:port]`, or `hostname[:port]` (port defaults to `51821`). |
| `send_mode` | `"reliable"` \| `"unreliable"` | `"reliable"` | Per-peer fallback sender transport mode. |
| `recv_policy` | `"pass"` \| `"drop-old"` | `"pass"` | Per-peer fallback receiver ordering policy. |
| `priority` | integer | `0` | Per-peer fallback QUIC stream priority for `reliable` flows. |
| `group_mask` | integer | *unset* | Per-peer fallback sub-flow grouping mask. |
| `max_age_ms` | integer (`> 0`) | *unset* | Per-peer fallback max age for `unreliable` frames. |

### `[[rule]]`

Evaluated top-to-bottom (first match wins). Unmatched frames fall back to the peer's `[[peer]]` defaults (which themselves default to `send_mode = "reliable"`, `recv_policy = "pass"`, `priority = 0`).

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `match` | string or `[string, ...]` | *required* | Filter(s): `*`, `std:*`, `std:<id>`, `std:<id>/<mask>`, `ext:*`, `ext:<id>`, `ext:<id>/<mask>` (`std:` and `ext:` are distinct namespaces; decimal or `0x` hex). |
| `send_mode` | `"reliable"` \| `"unreliable"` | `"reliable"` | Sender-side QUIC transport mode. |
| `recv_policy` | `"pass"` \| `"drop-old"` | `"pass"` | Receiver-side ordering policy (`drop-old` enforces RFC 1982 per sender `flow_id`). |
| `priority` | integer | `0` | QUIC stream priority for `reliable` flows (higher wins under congestion). |
| `group_mask` | integer | *unset* | Split a rule into sub-flows keyed by `(rule_index, can_id & group_mask)`. |
| `max_age_ms` | integer (`> 0`) | *unset* | Drop locally queued/retrying `unreliable` frames older than this age. |

## Systemd Deployment

A template unit is provided at [contrib/canwire@.service](contrib/canwire@.service). It runs unprivileged by default (`DynamicUser=yes` with zero capabilities) and passes `/etc/canwire/<name>.toml` via systemd `LoadCredential` so the config file can stay `0600` owned by `root`:

```sh
# Ensure the binary is at /usr/local/bin/canwire (see step 1 above).
# Download the unit file from the release (or use contrib/canwire@.service from a checkout):
curl -fLO https://github.com/jothan/canwire/releases/latest/download/canwire@.service
sudo install -m 644 canwire@.service /etc/systemd/system/canwire@.service
sudo install -d -m 750 /etc/canwire
# Place your config at /etc/canwire/can0.toml with mode 600, then:
sudo systemctl daemon-reload
sudo systemctl enable --now canwire@can0
```

If your config uses `create_interface = true`, `tx_queue_len`, or `socket_priority >= 7`, grant `CAP_NET_ADMIN` to that instance via `sudo systemctl edit canwire@<name>` (see the comment in [contrib/canwire@.service](contrib/canwire@.service)).

## Testing

Run unit and loopback integration tests:

```sh
cargo test --all-targets
```

Run the live two-`vcan` Linux SocketCAN end-to-end test inside an unprivileged user+network namespace (requires the `vcan` kernel module):

```sh
unshare -U -r -n -- sh -c 'ip link set lo up && cargo test --test bridge live_vcan -- --ignored'
```

## License

Licensed under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`).
