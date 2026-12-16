# Performance and hardware validation

**Physical results are pending for the hAP ax³ and RB5009.** The [RouterOS CHR results](../../test/e2e/results/) document behavior in a virtual lab. They cannot establish a physical router's throughput, memory headroom or sustained CPU load.

## Before installing

Check the installed architecture, available RAM, disk mount and free space. Use an ARM64 MikroTik or x86_64 CHR with the matching container package. The [installer](../../routeros/install.rsc) checks for at least 128 MiB of free RAM and 150 MiB plus three times the combined image archive size free on the selected ext4 disk. Leave room for updates, rollback slots and other router services.

| Component | Runtime setting | What to measure |
|---|---|---|
| tikray | `GOMEMLIMIT=48MiB` | Controller memory during subscription refresh and backup |
| tikray-runner | `GOMEMLIMIT=24MiB` | Runner container memory, which also includes xray |
| xray-core | `XRAY_GOMEMLIMIT=128MiB` | Heap allocation from `tikray stats`, uptime and traffic counters |

These settings guide garbage collection. They do not cap total resident memory. The runner gives xray its own limit. Do not add the xray heap to the runner container total. Keep the managed environment lists intact so the watchdog can verify the installation.

In Smart Split, RouterOS can send matching domestic IPs directly to the WAN. Traffic classified inside xray still costs container CPU. Compare the same destination over both paths before attributing a bottleneck to the router.

## Measure a release candidate

Use the installed release candidate on each model, a wired Linux client, and a dedicated iperf3 endpoint you control. The endpoint must be reachable over TCP and UDP from both the direct and proxy exits. Use the same endpoint, link, client, transport and server for the whole comparison. Schedule a quiet period. These tests can saturate the link and use substantial data.

1. Record the model, RouterOS version, tikray revision, xray version, transport, storage type, wired link rate and idle latency. Exclude credentials, hostnames, addresses, configuration exports and raw logs.
2. Run `iperf3 -s` on the test endpoint. On the client install Go and iperf3 with JSON receiver summaries. From the repository root, set `BENCH_IPV4` to the endpoint's IPv4 address. The [measurement tool](../../test/hardware/main.go) runs without router access. The mode labels the result and never changes the policy.
3. In **Network & Devices**, set just the client to **Direct**. Verify the observed exit on the test endpoint and check the xray counters. Run the direct command below.
4. Switch only that client to **Full Tunnel**. Confirm that the observed exit changes to the intended proxy and that traffic counters rise during the run. Run the full command. Discard readings if the path falls back, a process restarts, or other traffic competes with the test.
5. Restore the original device policy. Stop the test server when finished.

```sh
# Direct policy
go run ./test/hardware -mode direct -server "$BENCH_IPV4" > direct.md

# Full Tunnel policy, after checking the new exit
go run ./test/hardware -mode full -server "$BENCH_IPV4" > full.md
```

Each command runs three 30-second trials in each direction for single-stream TCP, eight parallel TCP streams and UDP. The default UDP load is 10 Mbit/s with 1200-byte datagrams. Use the same `-udp-mbps`, `-port` and `-seconds` on both paths if you change them. Reports include receiver Mbit/s, median throughput, worst loss and maximum jitter. A failed trial stops the run and yields no report. Use a new output file for every attempt.

## Record CPU and memory alongside throughput

Sample router CPU and free memory in WinBox or `/system/resource/print` at idle and every five seconds under load. Record separate container memory and CPU readings where RouterOS exposes them. Record the xray heap from `tikray stats`. Label unavailable counters as unavailable. Only report process CPU when measured separately.

| Load | Router CPU peak % | Minimum free MiB | Controller peak MiB | Runner peak MiB | xray heap peak MiB | Controller / xray CPU % |
|---|---:|---:|---:|---:|---:|---|
| Idle | | | | | | |
| Direct | | | | | | |
| Full, TCP ×1 | | | | | | |
| Full, TCP ×8 | | | | | | |
| Full, UDP | | | | | | |
| After cooldown | | | | | | |

Repeat for both devices before release as specified in [§8.5](../superpowers/specs/2026-10-24-tikray-design.md#85-hardware-benchmark). Attach the two reports, the completed table and any interruptions to the release evidence. For sustained-load testing, repeat with `-seconds 300` and compare memory and uptime before and after cooldown. Keep synthetic and local tool checks out of the physical results.

## Check the tool without a router

Run `iperf3 -s -B 127.0.0.1` in a separate terminal, then `go run ./test/hardware -mode loopback -seconds 1`. The output is marked as a local check. Stop the server after the check.
