# tikray handoff

Start with [the operator guide](../../README.md), the [M4 and M5 ledger](m4-m5/ledger.md) and [the changelog](../../CHANGELOG.md). The web UI ships in the controller. After editing it, rebuild the embedded bundle and run `make test-browser` on Linux. See [Contributing](../../CONTRIBUTING.md) for setup.

The recorded [CHR suites](../../test/e2e/results/) describe specific virtual targets and revisions. The [hardware procedure](../wiki/Performance-and-Hardware-Tuning.md) covers the outstanding hAP ax³ and RB5009 measurements in spec §8.5. The [M3 ledger](m3/ledger.md) and milestone sections below preserve the earlier lab history.

## What tikray is

tikray is an xray-core **client** for MikroTik RouterOS v7. It connects a router to existing VLESS, VMess, Trojan and Shadowsocks servers; it does not create accounts. It runs as two RouterOS containers:

- **tikray** is the control plane. It holds the desired state, renders the xray config, and serves the HTTPS API and CLI. On a managed installation it also reconciles the router's traffic rules. It serves the embedded Svelte UI.
- **tikray-runner** is the data plane. It is PID 1 of its container and supervises xray. It supervises rollback trials and can adopt eligible live server changes.

Steering is hybrid: domestic traffic goes direct and the rest goes through xray. xray-core, geo data and tikray update independently, with verification and rollback. Supported targets are ARM64 and amd64/CHR.

- **Language and license:** Go 1.24 (`go.mod`), GPL-3.0.
- **Spec, the binding authority:** [`docs/superpowers/specs/2026-10-24-tikray-design.md`](../superpowers/specs/2026-10-24-tikray-design.md). §10 lists the milestones.

## Status

| Milestone | State | Where |
|---|---|---|
| M0: data-path spike | Done in the lab (22/22 checks on CHR 7.25 x86_64, 7.23.8 x86_64 and 7.25 arm64). The **real-hardware benchmark is still pending**: it needs a physical MikroTik. | `spike/m0`, [findings](../superpowers/findings/2026-10-24-m0-data-path.md) |
| M1: runner and artifacts | Done, merged (PR #3) | |
| M2a: state model and render | Done, merged (PR #4) | |
| M2b: the service (`tikray serve`, HTTPS API, health, subscriptions) | Done, merged (PR #5) | |
| M2c: human sign-in and hot server changes | Done, merged (PR #6) | |
| M3a: RouterOS integration | Merged in PR #7. All three targets passed installer 6/6, routing 9/9 and uninstall 4/4. | [Ledger and image hashes](m3/ledger.md), [CHR results](../../test/e2e/results/) |
| M3b: geo, image updates and CHR CI | Task 5 implements verified geo updates, guarded native diffs, rollback and restart recovery. Task 6b passed all five watchdog cases on each of the three CHR targets using signed `8b91d54`, including rapid restart WAN protection and real reboot recovery. The results were verified on 2026-11-17. Task 8 passed the six outage checks on all three targets with signed revision 2852272. The planned runner-update regression also passed with the retained UDP and DNS witnesses. Rollback to the authentic pre-UDP controller passed on both x86 releases. All eight hosted CHR jobs passed on signed source 6788352. The nightly workflow selects 7.25 arm64, which also passed the local outage matrix. | [Delivery plan](../superpowers/plans/2026-11-06-m3-routeros.md) |
| M4: web UI | Done (`web/` Svelte 5 + Vite + TS embedded via `internal/ui`, mounted in `tikray serve`, plus `boot_id`, live `/v1/stats`, `/v1/geo`, `/v1/routeros/leases/static`, `/v1/inbox/*`, `/v1/backup/*`) | [`m4-m5/ledger.md`](m4-m5/ledger.md) |
| M5: v1.0 (RouterOS 7.25.1/7.24.6 + xray 26.11.9 upgrade, encrypted backups, open-source docs, release & xray-watch workflows, verification) | Release shipped. Physical release benchmarks are still pending under §8.5. | [`m4-m5/ledger.md`](m4-m5/ledger.md), [`README.md`](../../README.md) |

## M3b image operations

Use `tikray image status|rollback <tikray|runner>` and `tikray image update <tikray|runner> <release>`. Status reports the active and previous archive digests and any pending operation. The owner instructions cover publisher verification, offline staging, UTC schedules and the one-time upgrade from M3a. [Image releases and recovery](m3/image-publishers.md)

The five-case CHR suite is `TestM3Watchdog`. Build the baseline and both signed trial releases from a clean checkout with `scripts/build-watchdog-lab.sh <new-output-directory> both`. Select the resulting target bundle in `TIKRAY_LAB_IMAGES` and run `scripts/test-m3-chr.sh VERSION ARCH '^TestM3Watchdog$'` in the isolated Linux lab described below. [Tested image and package hashes](m3/ledger.md)

## M3b geo operations

Use `tikray geo update latest --profile iran` to verify and trial an Iran
bundle through the running service. `tikray geo rollback` trials the previous
selection, including a first installation's return to no geo. The equivalent
authenticated endpoints are `POST /v1/geo/update` and
`POST /v1/geo/rollback`. Existing source/interface ownership checks apply.
A rejected or pending operation leaves the last verified list or its
transition guards in place. The service resolves pending evidence against
the runner after restart.

Publisher checksums, custom/offline layouts and the UTC update window are
documented in [Geo publishers](m3/geo-publishers.md). The [Task 5 acceptance record](m3/ledger.md#task-5-geo-acceptance) identifies the reviewed source, three-target results and control-interruption proof. The historical nine-case M3a routing results use their
recorded M3a revision. M3b adds `geo_diff_and_rollback` as its tenth case.

## M2c handoff

- **Plan:** [`docs/superpowers/plans/2026-10-26-m2c-auth-hot.md`](../superpowers/plans/2026-10-26-m2c-auth-hot.md).
- **Ledger:** [`m2c/ledger.md`](m2c/ledger.md). It is the record of everything decided. Each `Ruling:` line binds later work the way the plan does.

| Task | What | Commits | State |
|---|---|---|---|
| 1 | Admin account, setup code, `auth.json` (`internal/auth`) | da3281f | done, reviewed |
| 2 | Sessions, API tokens, CSRF, rate limiter | 7759500, b38f307 | done, reviewed |
| 3 | API authentication and `/v1/auth/*`, `/v1/tokens` routes | 366442d, ec155bd, 63cb096 | done, reviewed |
| 4 | `serve` setup hint; `tikray setup-code`, `admin reset`, `token` CLI | e4ef857 | done, reviewed |
| 5 | Runner `POST /v1/adopt` | 6278b16 | done, reviewed |
| 6 | Hot server changes through `xray api` (rmo/ado), with a trial fallback and a crash-safe pending marker | fdf5577, 55e3ad1, c103901, 791ce92 | done, reviewed (2 fix rounds) |
| 7 | Compat test of hot changes against real xray releases | fb76752, 79f8582, 5a5c2cd | done, reviewed |
| 8 | Re-test servers saved untested; batched first-refresh tests | b3038ab | done, reviewed |
| 9 | End-to-end `TestAuth` and `TestHot` on CHR (3 platforms), spec update | 4ad5f3c | done on all three CHRs |
| — | Final whole-branch review and fix wave | bf6b119 | reviewed; all three targets and the service rerun passed |
| — | Independent review (three fresh reviewers) and its fix wave | 332393f..HEAD | approved by all three re-reviews; CHR 7.25 x86_64 re-run passed |

### M2c acceptance history

All nine tasks are implemented and tested. In WSL2 Ubuntu, QEMU's TCG ran
`TestAuth` (6/6) and `TestHot` (4/4) on CHR 7.25 x86_64, 7.23.8 x86_64
and 7.25 arm64. The root-token `TestService` rerun on 7.25 x86_64 passed
8/8. The [results](../../test/e2e/results/) and [ledger](m2c/ledger.md)
record the runs and the fixes needed to reproduce them.

The final matrix used binaries built from clean commit `bf6b119`. The stable
service check measured a 129-byte increase through xray on the same request
that reached the expected direct WAN egress. Every `minor (deferred)` item
was decided in the ledger.

The handed-off work then had an independent review: three fresh reviewers
for sign-in and the API, hot changes and the runner, and the service and
the policy. Their findings were fixed test-first, the reviewers approved the
fixes, and the ledger's `Review:` lines record every ruling and deferred
minor. With those fixes, `TestAuth` (6/6), `TestHot` (4/4) and `TestService`
(8/8) passed again on CHR 7.25 x86_64 under QEMU TCG (xray 26.10.31). The
7.23.8 x86_64 and 7.25 arm64 results are still from `bf6b119`.

M2c is complete with [PR #6](https://github.com/Arman2122/tikray/pull/6).
The approved [M3 plan](../superpowers/plans/2026-11-06-m3-routeros.md) splits delivery into
M3a and M3b. The [M3 ledger](m3/ledger.md) records branch progress and CHR evidence.

### Key M2c facts

These are the fixed values; the full list is in [`m2c/context.md`](m2c/context.md).

- **Passwords:**
  - argon2id m=19456 KiB, t=2, p=1, 16-byte salt, 32-byte key, PHC string; at most 2 hashes at once.
  - Passwords are 10–256 bytes.
- **Setup code:** 12 Crockford base32 symbols, shown `XXXX-XXXX-XXXX`, in `state/setup.code` (0600). Only `tikray setup-code` shows it.
- **Sessions:**
  - 32 random bytes, stored as SHA-256; idle 12 h, absolute 7 days, at most 20.
  - Cookie `tikray_session`, with `Secure; HttpOnly; SameSite=Strict; Path=/`.
- **CSRF:** header `X-Tikray-CSRF`, value = base64url(HMAC-SHA256(csrf_key, session id)). Required on cookie requests that aren't GET or HEAD.
- **API tokens:** `tkr_<8hex>_<43 b64url>`, at most 50.
- **Rate limit** on setup and sign-in failures: per IP 5, refilling 1 per 60 s (IPv6 keyed by /64); global 100, refilling 1 per 9 s; 429 with `Retry-After`.
- **Root token:** `state/api.token` (M2b) keeps every right. It is the only credential for `POST /v1/auth/reset`.
- **Hot changes:**
  - Only when the render differs from the active config in `srv-` outbounds alone.
  - The steps are test → baseline → rmo → ado → probe → runner adopt.
  - Any failure falls back to a normal trial.
  - The marker `run/hot/pending` makes the next apply heal a crash mid-change.
  - `TIKRAY_HOT=off` disables hot changes.

## Archived carries from M2c and M3

These come from PR #5 and the ledgers. Each needs doing in the milestone named.

M3a completed the installer and firewall carries. Installation unsets the
control command explicitly, bootstraps a verified xray core before admitting
a server, uses a non-STP private bridge and sets container restart behavior.
The runner has a 30-second HTTP read timeout. Store validation rejects device
overlap with the private bridge, loopback or multicast and checks the bridge
subnet against reserved ranges.

- **M3b:** Task 6b is complete with five passing `TestM3Watchdog` cases on each of the three targets. The three-target Task 8 outage results are recorded. The image compatibility replay and both hosted x86 matrices passed. Task 9 is the final M3b branch review and cumulative matrix. The [Task 6b completion record](m3/ledger.md#task-6b-completion) identifies the signed kit and results. The outage work must cover the cached NAT decision of an established open UDP flow on an unsolicited runner failure.
- **M4:**
  - Events need a boot id, because `Seq` restarts at 1 after a restart.
  - The UI signs in with M2c's cookie and CSRF scheme.
- **All the deferred minors and older rulings** are in [`decisions/`](decisions/), one file per milestone (M0, M1, M2a, M2b), and in the M2c ledger.

## Rules the owner set (binding on whoever continues)

- **Commit author:**
  - Every commit is authored `Arman2122 <arman.seyri@gmail.com>`.
  - Commits carry no `Co-Authored-By`, session or other trailers.
  - No AI model names appear in commits, PRs or code.
- **History:** never force-push or rewrite pushed history without asking.
- **Merging:** never merge a PR without asking the owner.
- **Secrets** never appear in logs, errors, events, history, API responses, test output or results files. Secrets are:
  - share links, server ids and passwords, subscription URLs;
  - the root token, admin passwords and hashes, the setup code;
  - session ids, CSRF tokens, API tokens, the CSRF key.
- **Decide like a professional, and write decisions down.** Any deviation from the plan gets a line in the ledger: `Ruling: <what> — <why> — <cost if wrong>`.
- **The design bar is high** ("really well designed"):
  - stdlib first;
  - errors carry their package prefix (`auth: …`);
  - comments explain why;
  - every change is test-first.

## How the work has been run

Each milestone follows the same steps:
1. The spec section is turned into a plan in `docs/superpowers/plans/`, with Global Constraints, Review Focus, and tasks with exact interfaces.
2. Each task is implemented test-first.
3. A fresh reviewer checks each task against its brief. Fix rounds repeat until it is approved.
4. Rulings and deferred minors go to the ledger.
5. After the last task, a whole-branch review drives one fix wave.
6. The branch goes up as a PR, with evidence (test results, `test/e2e/results/*.json`). The owner merges it.

You don't need any particular tool for this; any engineer or assistant can follow it. The files in `m2c/` here are an archived snapshot of that milestone workspace.

Any absolute worktree paths referenced in older archived notes belonged to the original build machine; read them relative to the repository root.

## Setting up a machine

tikray builds and tests **only on Linux**. It runs in RouterOS's Linux containers and uses Linux system calls (`flock`, netlink), so `go test` doesn't compile on plain Windows or macOS. On Windows, use **WSL2 with Ubuntu**.

On Linux or WSL2 Ubuntu, from the repository root:

```
scripts/dev-setup.sh         # installs make, git, gcc and Go (if missing), then runs make test
scripts/dev-setup.sh --lab   # also installs the RouterOS lab's tools (QEMU and the rest) and Docker
```

Some countries can't reach Google's Go servers (go.dev, proxy.golang.org).
- The script installs Ubuntu's own Go package first.
- When proxy.golang.org is unreachable, it sets `GOPROXY=https://goproxy.io,direct` with `go env -w`.
- `go.sum` and Go's checksum database, reached through the mirror, still verify every module and toolchain download.

The owner's Windows checkout is `C:\Users\Arman\Desktop\hakir\Projects\tikray`. In WSL that same folder is `/mnt/c/Users/Arman/Desktop/hakir/Projects/tikray`.
- Clone with Git in WSL. The historical M3b branch was `m3b-routeros`.
- An editor or AI tool running on Windows edits the files in place, but must run every build or test command through WSL, e.g.:
  ```
  wsl -e bash -lc "cd /mnt/c/Users/Arman/Desktop/hakir/Projects/tikray && make test"
  ```
- `.gitattributes` keeps every file on Unix line endings, even in a checkout made by Git for Windows. The scripts and the byte-compared test files break with CRLF.
- Builds on `/mnt/c` are slower than in WSL's own filesystem, but they work.

## Testing

| What | Command | Needs |
|---|---|---|
| Unit tests and vet | `make test` | Go 1.24 |
| Race | `make race` | Go |
| Embedded UI in Chromium | `make ui && make test-browser` | Node.js 20+, Linux npm dependencies and Playwright Chromium |
| Compat against real xray releases | `sudo --preserve-env=PATH,HOME,GOPATH,GOMODCACHE,GOCACHE go test -tags compat -count=1 ./test/compat/...` | Network (downloads releases into `~/.cache/tikray-lab/xray`), root for TUN on releases before 26.10. `TIKRAY_COMPAT_VERSIONS` overrides the versions. |
| Images | `make images` | Docker with the **classic** image store (`{"features":{"containerd-snapshotter":false}}`); RouterOS can't import containerd archives |
| Lab, end to end on RouterOS CHR | `make lab-deps`, then e.g. `TIKRAY_LAB_CHANNEL=stable go test -tags lab -p 1 -count=1 -v -timeout 240m -run 'TestService' ./test/e2e/` | Linux host or WSL2 Ubuntu, root, QEMU, Docker. No KVM: CHR runs under QEMU's TCG emulation, x86_64 in minutes and arm64 slower. `TIKRAY_LAB_ARCH` picks the architecture. |

To reproduce M3a, check out its reviewed revision `57d40cb` and use the three bundles described in the
[M3 ledger](m3/ledger.md#final-m3a-acceptance). Run the wrapper as root in
Ubuntu with `TIKRAY_LAB_CACHE` pointing to the prepared lab cache.
This example selects one target's signed archives and packaged scripts.

```sh
export TIKRAY_LAB_XRAY=v26.10.31
export TIKRAY_LAB_IMAGES="$PWD/out/m3-reviewed/57d40cb565698a0ce865c408ee78c538384066a3/7.25-x86_64"
scripts/test-m3-chr.sh 7.25 x86_64 '^TestM3(Install|Routing|Uninstall)$'
```

Select the matching bundle for 7.23.8 x86_64 and 7.25 arm64. Use the stable
x86_64 bundle for `TestService`, `TestAuth` and `TestHot`. The wrapper
starts each run with a private log and bounded QEMU lifetime and validates
the results before publishing them.

For Task 8, the committed six-case outage files use the signed bundles
under out/m3-reviewed/285227264d97f605277b24a4d9bf9da3c7e618fd and
xray v26.11.9. Select the target bundle and run
`scripts/test-m3-chr.sh VERSION ARCH '^TestM3Outage$'`. The hosted x86
run independently verified the cumulative install, routing, outage,
watchdog and uninstall checks on 6788352. [Outage and CI evidence](m3/ledger.md#task-8-completion)


To repeat an exact RouterOS run after the channel moves, set
`TIKRAY_LAB_CHANNEL` to the version, for example `7.25` or `7.23.8`. After
`make images`, set `TIKRAY_LAB_IMAGES` to the absolute path of `out/` so each
suite uses those archives with dockerd stopped. Leave it unset to build at
deploy time. The build uses Buildx and checks the image platform before export.

How the lab works:
- **What it builds:** `test/lab` fetches CHR images and builds a fake LAN and a fake internet from bridges and network namespaces. CHR boots in QEMU between them.
- **Addresses:** the bridge is 172.31.255.0/29, with the router at .1, tikray at .2 and the runner at .3. The runner listens on control :8080, SOCKS 1080 and the xray API 10085.
- **The fake internet:** `labinet` serves VLESS servers lab-a and lab-b (listen on 10.77.113.10 and .11, exit through 203.0.113.10 and .11), plus whoami and subscriptions at 203.0.113.30:80.
- **Results:** they are written to `test/e2e/results/<ros>-<arch>-<suite>.json`. A filtered run writes `-partial.json`, which is git-ignored.

Lab habits that saved time:
- Run lab tests in the background with a log file and bounded waits.
- Kill leftover QEMU processes by PID, never with `pkill -f`.
- Start dockerd for an image build and stop it afterwards.

[Standard CI](../../.github/workflows/ci.yml) runs on branch pushes and PRs. [RouterOS CHR](../../.github/workflows/chr.yml) runs both x86_64 matrices on relevant main pushes and non-documentation PRs. Nightly ARM64 runs use the full matrix until a successful scheduled run for the same commit, upstream tags and UTC week. Later nights still run a clean installation. Select a target and group manually for a focused replay. See [Contributing](../../CONTRIBUTING.md) for the full release check.

## Code map

| Path | What |
|---|---|
| `cmd/tikray` | Control plane: `tikray serve` and the CLI |
| `cmd/tikray-installer`, `routeros/` | Signed archive packager and native installer, watchdog, emergency-off and uninstall scripts |
| `internal/routeros/`, `internal/routeros/adapters/` | Pinned native API, scoped observations, policy reconciliation, version profiles and installer packaging |
| `spike/m3/` | RouterOS capability, ownership, recovery and protocol regression checks |
| `cmd/tikray-runner` | Data-plane runner: PID 1 of its container |
| `internal/store` | Desired state: servers, subscriptions, devices, policies, routing, DNS, health; validation |
| `internal/render` | State → xray config (inbounds, outbounds, balancers, rules, DNS); `Features` gates by xray version |
| `internal/sharelink` | vless/trojan/vmess/ss links → outbounds |
| `internal/subscription` | Parse, merge with stable IDs, and fetch (direct or through the proxy) |
| `internal/xraypolicy` | Outbounds the newest xray refuses |
| `internal/xrayver` | xray release versions and assets |
| `internal/artifacts` | Core fetch, verification, slots, update and rollback; config apply (trial or hot) |
| `internal/runner`, `internal/runner/netsetup` | Runner: supervisor, trial protocol, state files, container networking |
| `internal/runnerapi` | Runner wire types and client |
| `internal/service` | `serve`'s core: state owner, apply loop, mutations, subscriptions, events |
| `internal/health` | Runner, observatory, balancer and SOCKS-probe health |
| `internal/xray` | Minimal gRPC (h2c) client for xray's stats, observatory and routing |
| `internal/api`, `internal/apiclient` | HTTPS API (pinned self-signed certificate), UI mount, and its client |
| `internal/auth` | Admin, setup code, sessions, tokens, CSRF, rate limiter |
| `internal/backup` | Argon2id + AES-256-GCM passphrase-encrypted state backup/restore (`tikray-backup-v1`) |
| `internal/ui`, `web/` | Embedded Svelte 5 + TypeScript Web UI (`go:embed all:dist`) |
| `internal/atomicfile` | Crash-safe file replacement |
| `deploy/` | Dockerfiles (runner, and tikray on pinned `busybox:1.37.0-musl`) |
| `web/test`, `test/hardware` | Embedded UI browser tests and physical measurement client |
| `test/lab`, `test/e2e`, `test/compat` | RouterOS lab harness, end-to-end suites, xray release compat |
| `spike/m0` | The M0 data-path spike |

## Files in this folder

- `README.md`: this page.
- `m3/ledger.md`: M3a decisions, reviewed revision, CHR results and archive hashes.
- `m2c/ledger.md`: the M2c execution ledger, holding the pre-flight table, every ruling, deferred minors and progress lines.
- `m2c/context.md`: M2c global constraints and fixed values.
- `m2c/reviewer-instructions.md`: what a task reviewer checks and how it reports.
- `m2c/task-7-*`, `m2c/task-8-brief.md`, `m2c/task-9-*`: the briefs, carries and report for the tasks left.
- `decisions/m0..m2b-decisions.md`: each finished milestone's rulings, carries and deferred minors.
