<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg" />
  <img alt="tikray — First-class xray-core proxy routing on MikroTik RouterOS v7" src="docs/assets/banner-dark.svg" width="100%" />
</picture>

<br/>

[![CI](https://github.com/Arman2122/tikray/actions/workflows/ci.yml/badge.svg)](https://github.com/Arman2122/tikray/actions/workflows/ci.yml)
[![RouterOS CHR](https://github.com/Arman2122/tikray/actions/workflows/chr.yml/badge.svg)](https://github.com/Arman2122/tikray/actions/workflows/chr.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-2563eb.svg)](LICENSE)
[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![RouterOS 7.23–7.26+](https://img.shields.io/badge/RouterOS-7.25.3%20%7C%207.24.6%20%7C%207.26%2B-0ea5e9)](docs/wiki/Installation-Guide.md)
[![xray-core 26.x](https://img.shields.io/badge/xray--core-26.1.18%20–%2026.11.9-6366f1)](docs/wiki/Protocols-and-Share-Links.md)
[![Embedded UI](https://img.shields.io/badge/Web%20UI-Embedded%20·%20Offline-10b981)](docs/wiki/Web-UI-and-CLI-Guide.md)

<p align="center">
  <strong>Route selected devices through your existing <a href="https://github.com/XTLS/Xray-core">xray-core</a> servers directly on MikroTik RouterOS v7.</strong>
</p>

<p align="center">
  <a href="#why-tikray">Why tikray</a> &nbsp;·&nbsp;
  <a href="#embedded-web-ui">Web UI</a> &nbsp;·&nbsp;
  <a href="#wi-fi-lan-ports--multi-wan-routing">Wi-Fi &amp; WAN</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#protocols--xray-core-26x">Protocols</a> &nbsp;·&nbsp;
  <a href="#supported-routeros--hardware">Hardware</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp;
  <a href="docs/wiki/Home.md">Wiki</a> &nbsp;·&nbsp;
  <a href="docs/releases/v1.0.3.md">Release Notes</a>
</p>

</div>

---

## Why tikray?

Choose which devices use the proxy, which go direct, and what happens if the proxy goes offline. tikray runs on ARM64 MikroTik routers and x86_64 CHR. You supply an existing server or subscription. tikray is a client and does not issue proxy accounts.

- **Start small.** Leave the LAN on direct routing and try one device. Add policies for a routed SSID, port, VLAN or subnet when ready.
- **Plan for outages.** Choose direct fallback or a kill switch per policy. The native emergency-off script works even when both containers are stopped.
- **Recover from a bad update.** The runner tries a candidate configuration with a deadline. An uncommitted trial rolls back. Server-only changes can reload live.
- **Operate offline.** The web interface runs from the router. Stage verified updates through the offline inbox and export an encrypted backup.

[Check requirements](#supported-routeros--hardware) · [Install tikray](#quick-start) · [Recover connectivity](docs/wiki/Troubleshooting-and-Emergency-Recovery.md) · [Review test evidence](#verification)

---

## Embedded Web UI

The Svelte interface is embedded in the Go binary. It serves compressed assets to compatible browsers and needs no external fonts, CDNs or analytics.

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/dashboard-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/dashboard-light.png" />
    <img alt="tikray Embedded Svelte 5 Web UI Dashboard" src="docs/assets/dashboard-dark.png" width="100%" />
  </picture>
</div>

<br/>

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Observability &amp; Real Latency</strong><br/>
      • <strong>Live SVG Throughput Charts</strong> — smooth interactive download/upload rate curves from <code>/v1/stats</code> deltas with hover/touch scrubbing (zero charting libs).<br/>
      • <strong>Interactive 4-Stage Topology</strong> — live <code>LAN &amp; Interfaces → RouterOS v7 &amp; WAN → xray-core → Active Exit</code> map.<br/>
      • <strong>Warm HTTP 204 &amp; TCP Latency</strong> — v2rayN-style real tunnel latency measured automatically on every server connect and via 1-click <strong>Test Latency</strong>.
    </td>
    <td width="50%" valign="top">
      <strong>Operator Workflow</strong><br/>
      • <strong>v2rayN-Style Config &amp; JSON Editor</strong> — edit VLESS, VMess, Trojan, Shadowsocks 2022, REALITY, XHTTP <code>extra</code>, Mux, and raw JSON with secret-preserving saves.<br/>
      • <strong>Wi-Fi, Ports &amp; Multi-WAN Control</strong> — discover live MikroTik radios, Ethernet ports, VLANs, and WAN uplinks, plus 1-click RouterOS v7 CLI provisioning recipes.<br/>
      • <strong><code>Ctrl+K</code> Command Palette &amp; 4-Lifecycle Updates</strong> — pick <code>xray-core</code> versions from a dropdown, upload offline inbox archives, or pin exits from the keyboard.
    </td>
  </tr>
</table>

### Feature Gallery

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/network-interfaces-dark.png">
        <img alt="Wi-Fi SSID, LAN Ports, VLANs & Multi-WAN Uplink Control" src="docs/assets/network-interfaces-dark.png" width="100%" />
      </a>
      <p align="center"><sub><strong>Network &amp; Devices</strong> — Live MikroTik Wi-Fi SSIDs, LAN ports, VLANs, per-interface policies &amp; Xray WAN uplink pinning.</sub></p>
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/server-editor-dark.png">
        <img alt="v2rayN-Style Visual Server Config & Live JSON Editor" src="docs/assets/server-editor-dark.png" width="100%" />
      </a>
      <p align="center"><sub><strong>Server Config &amp; JSON Editor</strong> — Visual form synced two-way with raw <code>xray-core</code> JSON, Share Link unpacker &amp; saved-secret indicators.</sub></p>
    </td>
  </tr>
  <tr>
    <td colspan="2" valign="top">
      <a href="docs/assets/updates-dark.png">
        <img alt="4-Lifecycle Updates & xray-core Release Picker" src="docs/assets/updates-dark.png" width="100%" />
      </a>
      <p align="center"><sub><strong>Updates &amp; Cores</strong> — <code>xray-core</code> release picker dropdown (<code>latest</code> + verified slots), Geo bundles, blue/green control &amp; runner image lifecycles, and offline inbox staging.</sub></p>
    </td>
  </tr>
</table>

---

## Wi-Fi, LAN Ports & Multi-WAN Routing

Real MikroTik deployments rarely treat every port and SSID the same. **tikray** models your router's actual Layer-3 topology natively in RouterOS v7:

- **Dedicated VPN Wi-Fi SSIDs & LAN Ports** — Assign `Direct`, `Smart Split`, or `Full Tunnel` (with optional **Kill Switch** and matching IPv6 leak guard) to any routed Wi-Fi interface (e.g. `wifi-vpn` broadcasting `Home-VPN`), dedicated Ethernet port (`ether4` for Apple TV / PS5), VLAN (`vlan20`), or bridge. FastTrack eligibility depends on your RouterOS configuration.
- **Built-In RouterOS v7 Setup Recipes** — For bridged ports or main Wi-Fi radios, the Web UI generates copy-paste RouterOS v7 CLI commands (supporting both modern `/interface/wifi` WiFiWave2 and legacy `/interface/wireless`) to spin up a dedicated VPN SSID or detach a LAN port onto its own subnet and DHCP server, then stages its policy in one click.
- **Internet-In (WAN Uplink) Pinning** — On single- or multi-WAN routers (`ether1`, `pppoe-out1`, `lte1`, fiber + 5G backup), **tikray** discovers all active and standby default routes and lets you either follow the active WAN automatically (**Auto**, zero extra rules) or pin Xray's outbound tunnels to a specific WAN interface via a dedicated `tikray-wan` FIB table (`check-gateway=ping` + automatic distance-2 failover).
- **Precedence Order** — `Per-Device / CIDR Override` → `Interface Policy (Wi-Fi / Port / VLAN)` → `Default LAN Policy`.

---

## Architecture

Two Linux containers share one `/data` volume across an isolated, reply-only ARP private `/29` bridge (`172.31.255.0/29` by default):

```mermaid
flowchart LR
    LAN["LAN · Wi-Fi SSIDs · Ports · VLANs<br/>Per-Interface &amp; Per-Device Policy + Kill Switch"]
    ROS["MikroTik RouterOS v7<br/>Policy Routing · Mangle · SRCNAT<br/>Multi-WAN tikray-wan · IPv6 Guard · Watchdog"]
    WAN["ISP / Multi-WAN Uplinks<br/>Domestic &amp; Direct FastTrack"]
    CTL["tikray (Control plane)<br/>Embedded Web UI · HTTPS API · CLI<br/>Reconciler · Health · Subscriptions"]
    RUN["tikray-runner (Data plane)<br/>FROM scratch · PID 1 · xray-core TUN<br/>Trial/Rollback · Hot Reload · gRPC Stats"]
    UP["Upstream Proxy Servers<br/>VLESS · REALITY · XHTTP · ECH · SS-2022"]

    LAN --> ROS
    ROS -- "Domestic & Direct" --> WAN
    ROS -- "Steered Traffic<br/>(Private /29 Bridge)" --> RUN
    CTL <-- "Cert-Pinned Native API-SSL" --> ROS
    CTL <-- "Local Control API + gRPC" --> RUN
    RUN -- "Encrypted Tunnel<br/>(Auto or Pinned WAN)" --> UP
```

### Router-Friendly Memory Budget

| Component | Base Image | Go runtime target | Role |
|---|---|---|---|
| **`tikray`** | `busybox:1.37.0-musl` + static Go | `GOMEMLIMIT=48MiB` | Web UI, HTTPS API, CLI, RouterOS reconciler, interface discovery, subscriptions, health monitor |
| **`tikray-runner`** | **`FROM scratch`** + static Go | `GOMEMLIMIT=24MiB` | PID 1 supervisor, netlink TUN/routing, deadline-backed trials (no shell) |
| **`xray-core`** | Downloaded & verified onto `/data` | `XRAY_GOMEMLIMIT=128MiB` | High-throughput proxy data plane (`CAP_NET_ADMIN` + `/dev/net/tun`) |

These are soft runtime targets. Allow additional memory for RouterOS, the containers and peak update activity. Replacing the controller leaves the runner in place. A runner or core restart can interrupt traffic.

---

## Protocols & `xray-core` 26.x

The compatibility suite checks rendered configurations against selected releases in the **v26.1.18 to v26.11.9** range. The renderer gates features by version.

| Protocol / Capability | Share-Link Support | Details |
|---|---|---|
| **VLESS** | `vless://` | `xtls-rprx-vision`, raw/TCP, WS, gRPC, HTTPUpgrade, **XHTTP** (`splithttp`), and **Post-Quantum VLESS `encryption`** pass-through |
| **REALITY + Post-Quantum** | `security=reality` | Full `pbk`, `sid`, `spx`, uTLS `fp`, plus **ML-DSA-65 verification (`pqv` → `mldsa65Verify`)** |
| **XHTTP Advanced (`extra`)** | `type=xhttp&extra={…}` | Full JSON object support (XMUX, `downloadSettings`, `noGRPCHeader`, padding; 16 KiB cap, zero secret echo, nested `allowInsecure` blocked) |
| **TLS + ECH + Cert Pinning** | `security=tls` | **TLS Encrypted Client Hello (`ech` → `echConfigList`)**, pinned cert SHA-256 (`pcs`), custom verify name (`vcn`), ALPN, CDN host fallback |
| **VMess / Trojan / SS** | `vmess://`, `trojan://`, `ss://` | Standard & **Shadowsocks 2022** (with key-length validation); unsafe plaintext/no-TLS outbounds and deprecated `allowInsecure` are refused cleanly |
| **Visual & Raw JSON Editor** | `--json FILE` / Web UI | v2rayN-style Visual Config editor synced two-way with raw `xray-core` outbound JSON (including experimental transports and `finalmask`) |
| **Subscriptions** | Scheduled + Manual | Base64, plain-line, and SIP008 feeds with diff summaries (`added / updated / removed / kept / skipped`) and never-leaked URLs |

---

## Supported RouterOS & Hardware

Use an **ARM64** device or **x86_64 CHR** with a matching enabled `container` package and container device mode. Check the architecture in `/system/resource/print` before selecting an archive.

| RouterOS release | Installation path |
|---|---|
| 7.25 or 7.25.x | Fast installer using the 7.25.3 package |
| 7.24.6 and later 7.24 patches | Fast installer using the 7.24.6 package |
| 7.23.8 and later 7.23 patches | Fast installer using the 7.23.8 package |
| 7.26 and later stable or long-term v7 branches | Package manually for your release. The UI flags these branches as untested. |

Pre-release builds and explicit `.0` patches are rejected. The installer checks for **128 MiB free RAM** and **150 MiB plus three times the combined image size** free on the chosen ext4 disk. These are installation checks. Capacity under load depends on the device, transport and traffic mix.

### Verification

- [Saved RouterOS CHR runs](test/e2e/results/) cover installation, routing, outages, rollback and removal on virtual routers. Each of the three recorded outage suites passed six cases.
- [CHR CI](.github/workflows/chr.yml) targets 7.25.3 and 7.24.6 on x86_64, plus scheduled or manually triggered 7.25.3 on ARM64. Check the [workflow history](https://github.com/Arman2122/tikray/actions/workflows/chr.yml) for the revision you intend to deploy.
- **Physical benchmarks are pending** for hAP ax³ and RB5009. The [measurement procedure](docs/wiki/Performance-and-Hardware-Tuning.md) covers TCP, UDP, parallel streams, CPU and memory.

---

## Quick Start

Follow the [installation checklist](docs/wiki/Installation-Guide.md) first. Confirm the disk mount, available resources, LAN and WAN interface lists, LAN DNS and a free private /29 subnet. Have local management access and a current router backup before changing traffic policies.

### 1. Fast Install Directly on MikroTik (No Go or PC Required)

Check the router clock and trusted CA certificates, then run these commands in WinBox Terminal or SSH. Stop if the download fails. Use [offline installation](docs/wiki/Offline-and-Censored-Networks.md) when certificate validation or GitHub access is unavailable. The middle line also enables verification on older bootstrap releases.

```routeros
/tool/fetch check-certificate=yes url="https://github.com/Arman2122/tikray/releases/latest/download/bootstrap.rsc" dst-path="tikray-bootstrap.rsc"
:global tikrayCheckCert true
/import file-name="tikray-bootstrap.rsc"
```

The bootstrap selects the RouterOS line and architecture, checks prerequisites and stages both archives and the installer on the ext4 disk. The packager verifies image signatures. The router checks every 16 KiB archive chunk against SHA-512 digests embedded in the installer before provisioning the bridge, containers and watchdog. Obtain the installer from a trusted source.

<details>
<summary><strong>Customize Disk, Subnet, LAN/WAN Lists, or Mirror URL</strong></summary>

Set any optional global variable in the **same terminal session** before running `/import file-name="tikray-bootstrap.rsc"`:

```routeros
:global tikrayDisk "usb1"                  # default: "disk1" (ext4 mount-point from /disk/print)
:global tikraySubnet "172.31.254.0/29"     # default: "172.31.255.0/29"
:global tikrayLanList "LAN"                # default: "LAN"
:global tikrayWanList "WAN"                # default: "WAN"
:global tikrayCheckCert true
# :global tikrayBaseURL "https://mirror.example/tikray"  # optional HTTPS mirror
/import file-name="tikray-bootstrap.rsc"
```

</details>

<details>
<summary><strong>Air-Gapped / Censored-Network Offline Install (Still No Go Required)</strong></summary>

Download `install-<line>-<arch>.rsc`, `tikray-<arch>.tar`, and `tikray-runner-<arch>.tar` from [**GitHub Releases**](https://github.com/Arman2122/tikray/releases/latest) (verify with `SHA256SUMS` + `publisher.pub`), upload the `.tar` files to `disk1/tikray/images/` and `install-*.rsc` to `disk1/tikray-install.rsc` via WinBox/WebFig (stage the xray archive, signed index and separately trusted index key as described in the offline guide), then run:

```routeros
:global tikrayCore "26.11.9"; :global tikrayOffline true; /import file-name="disk1/tikray-install.rsc"
```

See the full [**Offline & Censored Networks Guide**](docs/wiki/Offline-and-Censored-Networks.md) for staging details.

</details>

<details>
<summary><strong>Advanced: Package Manually with Go (Custom Signing Key, Non-Redirecting HTTPS Mirror, or RouterOS 7.26+)</strong></summary>

If you want to package an installer from source with your own Cosign key, target a custom non-redirecting HTTPS static mirror (`-release-base`), or generate an installer for a newer `7.26+` RouterOS branch:

```sh
go run ./cmd/tikray-installer \
  -version 7.25.3 \
  -arch arm64 \
  -images ./release-images \
  -key ./publisher.pub \
  -out ./install.rsc
```

See [`routeros/README.md`](routeros/README.md) for full packager options.

</details>

### 2. Claim Administrator & Open Web UI

At completion, the installer prints the LAN HTTPS URL (for example `https://172.31.255.2/`) and the self-signed TLS certificate SHA-256 fingerprint. Fetch your one-time setup code inside the control container:

```routeros
/container/shell [find comment="tikray:tikray"] cmd="tikray setup-code"
```

Compare the certificate SHA-256 fingerprint at the printed HTTPS URL with the value from the installer before entering the setup code. Create your admin account in a private browser session.

**Verify one client first.** In Servers & Subs, add an existing server and test its latency. In Network & Devices, keep the default LAN policy direct and assign one test client to Full Tunnel. Check the client's observed exit and the Dashboard counters. Confirm a second device still goes direct. Review [fallback and kill switch behavior](docs/wiki/Traffic-Steering-and-Policies.md) before extending the policy.

### 3. Emergency Off & Clean Removal

To suspend steering and kill switches during an outage, run the following in the router terminal. Affected clients can then use direct routing.

```routeros
/system/script/run tikray-emergency-off
```

[Recovery and removal instructions](routeros/README.md) cover re-arming, uninstalling while keeping your data, and permanent removal. Make an encrypted backup first if you intend to uninstall.

---

## CLI & HTTPS API Cheat Sheet

Run these commands in the control container. Use the web UI for share links and subscription URLs to keep them out of shell history. See the [API reference](docs/api.md) for automation.

```sh
tikray status                                              # Control, runner, xray & RouterOS status
tikray stats                                               # Live xray uptime, heap memory & per-tag traffic
tikray device set 192.168.88.25 smart --kill-switch        # Assign per-device or CIDR policy
tikray device make-static 192.168.88.25                    # Convert bound RouterOS DHCP lease to static
tikray policy default smart                                # Set LAN default policy (direct|smart|full)
tikray core update latest                                  # Verify, trial & commit latest xray-core
tikray geo update latest                                   # Update geoip/geosite (default: iran / IR-Geo-DB) + domestic CIDRs
tikray image update tikray v1.0.3                          # Blue/green container upgrade via watchdog
tikray backup export --out backup.json                     # Encrypt full state (Argon2id + AES-256-GCM)
tikray backup restore --in backup.json                     # Atomic restore (preserves managed bridge subnet)
tikray events                                              # Print recent control-plane events
```

Key HTTPS REST API v1 endpoints also include `GET /v1/routeros/interfaces`, `PUT /v1/interfaces/{name}`, `DELETE /v1/interfaces/{name}`, `PUT /v1/network/wan`, `GET /v1/servers/{id}/config`, `POST /v1/servers/{id}/ping`, and `GET /v1/core/releases` — see [`docs/api.md`](docs/api.md).

---

## Security & Supply-Chain Hardening

- **Zero-Secret Discipline** — Share links, server UUIDs/passwords, subscription URLs, Wi-Fi passphrases, root/named API tokens, passwords/hashes, setup codes, session IDs, CSRF tokens, backup passphrases, and RouterOS API credentials never reach API views, logs, events, history files, or error messages. Editing an existing server preserves stored secrets via a non-secret sentinel unless explicitly rotated.
- **Certificate Pinning Everywhere** — Both the RouterOS native API-SSL reconciler and remote `tikray` CLI pin exact leaf SHA-256 certificate fingerprints.
- **Memory-Bounded Cryptography** — Admin passwords and portable `tikray-backup-v1` archives use **Argon2id** (`19 MiB, t=2, p=1`, concurrency capped at 2 for constrained router RAM) + **AES-256-GCM**.
- **Browser Defense** — `Secure; HttpOnly; SameSite=Strict` cookies, HMAC-SHA256 `X-Tikray-CSRF` headers, strict CSP, `ETag`/`If-Match` optimistic concurrency, and IP/global login rate limiting (`429 Retry-After`).
- **Verified Artifacts** — Container images verified via `cosign verify-blob` and 16 KiB chunked SHA-512 digests; `xray-core` zips verified against upstream `.dgst` or ECDSA P-256 signed hash indexes; symlink-safe `O_NOFOLLOW` atomic writes throughout.

Read the full threat model in [`SECURITY.md`](SECURITY.md) and [`docs/architecture.md`](docs/architecture.md).

---

## Documentation & Wiki

| Guide | What It Covers |
|---|---|
| [**Wiki Home**](docs/wiki/Home.md) | Complete indexed knowledge base for operators & contributors |
| [**Installation Guide**](docs/wiki/Installation-Guide.md) | RouterOS prerequisites, storage, online install, installer variables & first-run setup |
| [**Offline & Censored Networks**](docs/wiki/Offline-and-Censored-Networks.md) | Air-gapped staging, Web UI offline inbox, proxy-fallback updates & custom mirrors |
| [**Protocols & Share Links**](docs/wiki/Protocols-and-Share-Links.md) | VLESS, REALITY, ML-DSA-65 `pqv`, XHTTP `extra`, TLS ECH, `pcs`/`vcn`, SS-2022 & raw JSON |
| [**Traffic Steering & Policies**](docs/wiki/Traffic-Steering-and-Policies.md) | `direct`/`smart`/`full`, Kill Switch, IPv6 guard, DHCP static leases & NAT/FastTrack rules |
| [**Web UI & CLI Guide**](docs/wiki/Web-UI-and-CLI-Guide.md) | Every UI view, `Ctrl+K` shortcuts, complete CLI commands & environment variables |
| [**Updates, Watchdog & Rollbacks**](docs/wiki/Updates-Watchdog-and-Rollbacks.md) | 4 update lifecycles, trials, hot reloads, native watchdog & encrypted backup/restore |
| [**Performance & Hardware Tuning**](docs/wiki/Performance-and-Hardware-Tuning.md) | Router sizing, `GOMEMLIMIT` tuning, FastTrack offload & flash wear minimization |
| [**Troubleshooting & Emergency Recovery**](docs/wiki/Troubleshooting-and-Emergency-Recovery.md) | `tikray-emergency-off`, password reset, bridge/NAT repair, `keep`/`purge` uninstall |
| [**FAQ**](docs/wiki/FAQ.md) | Quick answers to the most common architectural & operational questions |
| [**Architecture Deep Dive**](docs/architecture.md) · [**REST API v1**](docs/api.md) | Technical internals, reconciliation lifecycle & full JSON endpoint specification |
| [**v1.0.3 Release Notes**](docs/releases/v1.0.3.md) · [**Changelog**](CHANGELOG.md) | Release highlights, artifact verification commands & version history |

---

## Building & Testing from Source

`tikray` targets Linux containers (`netlink`, `flock`, `O_NOFOLLOW`). On Windows, build and test inside **WSL2 Ubuntu**:

```sh
scripts/dev-setup.sh                  # Install Go toolchain & verify baseline on Ubuntu / WSL2
make test                             # Run go vet and full unit test suite
make race                             # Run Go race detector across cmd/ and internal/
(cd web && npm ci && npx playwright install --with-deps chromium --only-shell)
make ui                               # Type-check (0 errors/warnings) and rebuild embedded Svelte 5 UI
make test-browser                     # Exercise the embedded UI against a temporary controller
make images                           # Build RouterOS-compatible classic-store Docker image tarballs
make build VERSION=v1.0.0             # Compile stripped static Linux binaries into ./out/
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) before opening a pull request.

---

## License

`tikray` is free and open-source software licensed under the **GNU General Public License v3.0** — see [`LICENSE`](LICENSE).

[xray-core](https://github.com/XTLS/Xray-core) is licensed separately under **MPL-2.0** by Project X. `tikray` never bundles `xray-core` binaries into its source tree or container images; official releases are fetched and cryptographically verified at runtime or staged via the offline inbox.
