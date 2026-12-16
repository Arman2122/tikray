# M4 & M5 Execution Ledger (v1.0 Release)

This ledger records every engineering ruling made while upgrading RouterOS/xray-core support, completing the remaining backend API/CLI features, building the embedded Svelte 5 Web UI (M4), and polishing the v1.0 open-source release (M5).

## Target Environment Upgrades

- **RouterOS support upgraded** from hardcoded `7.25` / `7.23.8` to release-line verified branches:
  - `7.25.1` stable (and `7.25.x` point patches where `patch >= 1`, plus `7.25` base)
  - `7.24.6` long-term (and `7.24.x` point patches where `patch >= 6`)
  - `7.23.8` legacy long-term (and `7.23.x` point patches where `patch >= 8`)
- **xray-core tested range** extended to `v26.11.9`.

## Rulings

- `Ruling: Use release-line version matching in adapters.DetectProfile and POSIX ERE guards in BuildInstaller (e.g. ^7\.25(\.[1-9][0-9]*)?$) — MikroTik ships frequent point CVE patches on the stable (7.25.x) and long-term (7.24.x) tracks without changing container or firewall syntax, while rejecting non-canonical .0 patches, older unverified patches, beta/rc/testing builds, and future untested minor branches (7.26+) — If MikroTik introduces a breaking syntax change in a point patch on 7.25.x or 7.24.x, an explicit version blocklist will need to be added.`
- `Ruling: Mount static DHCP lease conversion at POST /v1/routeros/leases/static instead of POST /v1/routeros/leases, and emit static with omitempty on GET /v1/routeros/leases — Keeps GET /v1/routeros/leases strictly read-only (preserving TestLeaseDiscoveryIsReadOnly) and backward-compatible for existing clients while allowing explicit, scoped conversion of one bound LAN lease with same-generation readback verification — Minor extra URL segment compared to a verb-overloaded /leases endpoint.`
- `Ruling: Expose events boot_id via X-Tikray-Boot-ID response header on GET /v1/events AND Status.boot_id (omitempty) rather than changing GET /v1/events's JSON array body to an object — Keeps every existing CLI and API consumer decoding []service.Event 100% compatible while enabling the Web UI to detect control-plane restarts and reset seq=0 cleanly — Callers reading events without inspecting headers must read boot_id from GET /v1/status instead.`
- `Ruling: Preserve the installation's existing Network (bridge subnet and RequireLocalBridge) when restoring an encrypted backup on a managed RouterOS installation or local-bridge host — A backup exported on Router A (or standalone) must be restorable onto Router B without mismatching routeros.json's pinned bridge subnet and bricking the container handoff — Operators who genuinely want to change a managed router's bridge subnet still do so via installer re-provision or PUT /v1/network repair.`
- `Ruling: Forbid named API tokens (byToken) from POST /v1/backup/export, POST /v1/backup/restore, and POST /v1/inbox/* (allowing only signed-in admin sessions and root bearer) — Backup export can extract encrypted server credentials using a caller-chosen passphrase, and inbox upload writes release artifacts on disk; restricting both to interactive admin sessions and container-local root prevents privilege escalation from monitoring/automation tokens — Automation scripts that need scheduled backups must use the container-local root CLI (tikray backup export).`
- `Ruling: Keep api.NewHandler JSON-only and add api.NewHandlerWithUI for serving the embedded Svelte 5 UI on non-/v1/* GET/HEAD routes — Preserves strict default-src 'none' CSP and zero-UI guarantees on all API tests while canonical path.Clean routing prevents /v1/../ or //v1/ bypasses from ever reaching the UI handler — Any future standalone API listener must call NewHandlerWithUI explicitly if it wants the browser UI.`
- `Ruling: Commit the compiled Vite output in internal/ui/dist (~49 KB gzipped) alongside web/ sources and enforce dist freshness in CI — Pure-Go builds (go build ./cmd/tikray, make test, scripts/build-images.sh) on minimal Linux hosts and WSL2 environments without Node.js compile seamlessly via //go:embed all:dist — Contributors modifying web/ must run make ui before committing (caught automatically by CI's ui job).`
- `Ruling: Allow style-src 'self' 'unsafe-inline' in the Web UI's CSP while keeping script-src 'self' strictly locked down — Dynamic inline styles (such as latency bar widths and utility spacing in Svelte components) require inline style permission while script-src 'self' and zero @html preserve complete XSS protection — Slightly less strict than hash-only style-src, though zero untrusted user CSS can be injected.`
- `Ruling: Accept canonical future stable/long-term RouterOS v7 minor branches (7.26+) with Profile.Verified() == false and non-blocking RouterStatus.Untested flag instead of hard-refusing them — Prevents users who upgrade MikroTik RouterOS to 7.26+ from losing control-plane reconciliation while keeping strict rejection of pre-releases (beta/rc/testing/development), zero patches (.0), v6/v8, and pre-7.23.8 builds — If a future 7.26+ release alters a firewall or container API field, reconciliation fails safely on scoped readback and preserves prior protection rather than silently corrupting rules.`
- `Ruling: Set default GOMEMLIMIT=48MiB on deploy/tikray.Dockerfile and GOMEMLIMIT=24MiB on deploy/runner.Dockerfile while leaving GOGC at default — Keeps both Go daemons compact on 256–512 MB ARM64 MikroTik routers without increasing xray-core GC CPU overhead (supervisor.go strips GOMEMLIMIT and passes XRAY_GOMEMLIMIT=128MiB to xray-core independently) — Users with unusually large subscription lists can override GOMEMLIMIT via container env.`
- `Ruling: Parse xhttp extra JSON (16 KiB cap, object-only, no secret echo on error), REALITY pqv (mldsa65Verify), and TLS ech (echConfigList) in internal/sharelink — Covers modern xray-core 25.x/26.x post-quantum REALITY, ECH, and XHTTP XMUX/downloadSettings share links natively without falling back to raw JSON — Malformed extra JSON rejects the link cleanly with a generic error.`
- `Ruling: Copy ca-certificates.crt to /etc/ssl/certs/ca-certificates.crt in deploy/runner.Dockerfile — xray-core executes inside the FROM scratch runner container and needs root CAs to verify public TLS proxy outbounds, DoH resolvers (https://1.1.1.1/dns-query), and HTTPS observatory probes (https://www.gstatic.com/generate_204); without it every public HTTPS probe and TLS server failed with handshake errors — Adds ~200 KB to the runner image archive, which scripts/build-images.sh already copied into its build context.`

## Post-release validation and reliability · 2026-12-16

Ruling: Use Playwright Chromium as a development dependency against a disposable loopback HTTPS controller — the browser must exercise the embedded bundle and actual API contracts, including failure recovery — CI and release jobs need the headless browser and its Linux dependencies.

Ruling: Bind optimistic edits to the accepted state snapshot and successful guarded writes — background reads and conflict responses previously advanced the revision of stale forms — concurrent edits require an explicit refresh and review.

Ruling: Report an unavailable sample if either xray telemetry call fails and clear the graph baseline on data loss — an artificial zero produces a false spike on recovery — the graph loses its prior window after an interruption.

Ruling: Compress immutable UI assets lazily in Go — the previous handler transferred uncompressed assets despite the documented gzip sizes — the first compatible request pays compression cost and the process retains compressed asset bytes.

Ruling: Require certificate verification on every bootstrap download — a downloaded installer contains the expected archive digests and must itself arrive through a trusted channel — routers without working CA trust or time must stage trusted files offline.

Ruling: Keep §8.5 physical acceptance open and measure the installed candidate using the new iperf3 client — CHR and a local loopback tool check cannot establish router capacity — model-specific recommendations remain pending until measured on both devices.

Reproduction steps are in [Contributing](../../../CONTRIBUTING.md) and [hardware validation](../../wiki/Performance-and-Hardware-Tuning.md). The bootstrap tests check the source template and version selection. No RouterOS execution is implied by these tests.

## v1.0.3 · 2026-12-16

Ruling: Move the stable CHR target and 7.25 package filename to 7.25.3 while keeping the 7.25 release-line matcher and archived lab targets — verify the new stable patch on both architectures without excluding earlier patches — mirrors pinning the old installer filename must refresh their paths.

Ruling: Import both signed image pairs on isolated CHR guests before publishing — the usual acceptance workflow builds separate watchdog fixtures and cannot prove that the exact public archives install — release jobs take longer and depend on MikroTik downloads.

Ruling: Use one dedicated SSH connection for the lab's explicit watchdog ticks, with a new command channel for each tick — opening a connection per tick lost command submissions during the backoff check on 7.25.3 x86_64 and ARM64, while both a slower diagnostic run and a dedicated connection passed on both architectures with the same signed images — connection setup failures are now less frequently exercised. Each command is still dispatched only once and must produce the matching receipt on the original independent native API session. The three real scheduler ticks and restart timing checks remain unchanged.

## CI runtime

Ruling: Run independent CHR suites concurrently on each disposable runner with separate guest caches and namespaces — a serial routing and outage job took over an hour even with all other targets running in parallel — simultaneous emulation increases CPU and disk demand. Both exits and independent evidence remain required.

Ruling: After a successful full scheduled ARM64 matrix, run a clean ARM64 installation on unchanged nights in the same UTC week — unchanged inputs previously repeated every long-running suite daily — regressions caused solely by the runner environment may wait for the next full run. Changed inputs, missing markers and explicit full runs always exercise the complete matrix.

Ruling: Reserve the expensive main-branch matrix for changes to runtime, packaging and lab inputs and stop duplicate branch CI on release tags — the release workflow already rebuilds, tests and imports the signed artifacts — CI-only changes need a targeted manual run to exercise the hosted environment.

Ruling: Retry a transient registry push up to three times using the same tagged local image — a single unknown-blob response after the 7.25.3 imports otherwise requires a new build, signing and CHR run — a persistent outage can add 35 seconds before failure. Authorization and unclassified errors fail immediately.
