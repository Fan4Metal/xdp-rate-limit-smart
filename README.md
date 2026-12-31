# xdp-rate-limit-smart

**English** · [Русский](README.ru.md)

An XDP filter for Ubuntu that accounts for inbound IPv4 traffic per source IP and
for the interface as a whole. A small Python daemon adds a **smart mode**: when
the total inbound traffic crosses a global threshold, it bans only the IPs that
individually exceed a per-source threshold.

IPv6 is passed through without filtering in this version — see
[Limitations & threat model](#limitations--threat-model).

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Install](#install)
- [Update](#update)
- [Configuration](#configuration)
- [Smart mode](#smart-mode)
- [Limit on the size of UDP packets](#limit-on-the-size-of-udp-packets)
- [Direct per-IP limit](#direct-per-ip-limit)
- [Logs](#logs)
- [Viewing and removing bans](#viewing-and-removing-bans)
- [Status & diagnostics](#status--diagnostics)
- [Dry-run](#dry-run)
- [Stop & uninstall from an interface](#stop--uninstall-from-an-interface)
- [Build from source](#build-from-source)
- [Important notes](#important-notes)
- [Protecting SSH](#protecting-ssh)
- [Limitations & threat model](#limitations--threat-model)
- [Accounting of banned traffic](#accounting-of-banned-traffic)
- [Further reading](#further-reading)

## Features

- XDP program in C.
- Loaded through a tiny libbpf loader — no BCC.
- Per-CPU counters (no cross-core cache-line contention, no atomics).
- Global interface stats: Mbps and PPS.
- Per-source-IPv4 stats.
- **Smart global mode** ([details](#smart-mode)):
  - total traffic above `global_mbps_limit` / `global_pps_limit`;
  - bans IPs that stay above `smart_ban_min_mbps` / `smart_ban_min_pps` for
    `smart_ban_min_ticks` measurements in a row.
- Optional [limit on the size of UDP packets](#limit-on-the-size-of-udp-packets): large
  packets to the chosen ports are dropped from the first one on, without a ban.
- Optional direct per-IP limit via `per_ip_mbps_limit` / `per_ip_pps_limit`
  ([details](#direct-per-ip-limit)).
- Temporary bans with automatic unban, and a command to
  [list and remove them](#viewing-and-removing-bans).
- IPv4 and CIDR whitelist, e.g. `1.2.3.4` or `10.0.0.0/24`.
- systemd service.

## How it works

The fast path and the policy are split:

- The **XDP program** ([`src/xdp_rate_limit.bpf.c`](src/xdp_rate_limit.bpf.c))
  only counts bytes/packets and drops sources listed in the blacklist map and, if the
  size limit is on, oversized UDP packets. It is loaded and its maps are pinned by the
  **loader**
  ([`src/xdp_loader.c`](src/xdp_loader.c)).
- The **Python daemon** ([`src/xdp_rate_daemon.py`](src/xdp_rate_daemon.py)) reads
  the pinned maps every `interval_seconds`, computes rates, and decides who to ban.

Everything is wired together by the systemd template unit
([`systemd/xdp-rate-limit@.service`](systemd/xdp-rate-limit@.service)), which calls
the wrapper ([`src/xdp-rate-limit-wrapper`](src/xdp-rate-limit-wrapper)).

> For a detailed, component-by-component walkthrough of the internals — the XDP
> packet path, the BPF maps, the loader lifecycle, and the daemon's decision loop —
> see **[Architecture & mechanism](docs/architecture.md)**.

## Requirements

- Linux kernel ≥ 4.10 (needed for `LRU_PERCPU_HASH`; any current Ubuntu qualifies) and
  libbpf ≥ 0.8: Ubuntu 24.04, Debian 12 or newer.
- Root privileges and a mountable bpffs at `/sys/fs/bpf`.
- Build toolchain (installed automatically by [`install.sh`](install.sh)):
  `clang`, `llvm`, `gcc`, `make`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`,
  `iproute2`, `python3`.

## Install

> **Note:** commands throughout use `eth0` as a placeholder for your interface —
> substitute your own (e.g. `ens3`) everywhere, including in the systemd unit name
> `xdp-rate-limit@<iface>`. Find yours with `ip -br link`.

```bash
sudo bash install.sh eth0
```

Where `eth0` is the server's external interface. Find yours with:

```bash
ip -br link
ip route get 1.1.1.1
```

The installer copies a default [`etc/config.json`](etc/config.json) to
`/etc/xdp-rate-limit/config.json` and, if it detects your current SSH client,
adds that IP to the whitelist automatically. Always double-check the whitelist —
see [Important notes](#important-notes).

The default limits are deliberately mild and the size limit is off. For protection
against distributed attacks, set the
[recommended configuration](#recommended-configuration) after the installation.

## Update

The installer checks the configuration and fills in missing defaults. Existing
limits, whitelist, reader group and explicit opt-out are preserved. Changes to
the binaries, daemon, wrapper or unit restart the selected service automatically.
Schedule upgrades outside attacks. Reinstalling identical files skips the restart.
With several interfaces, run the installer for each one. It names those that still
run the previous version.

```bash
cd xdp-rate-limit-smart
git pull --ff-only
sudo bash install.sh eth0
```

Then confirm it came back up cleanly and check the log — `NRestarts` should not be
climbing (see [Status & diagnostics](#status--diagnostics)):

```bash
systemctl status xdp-rate-limit@eth0
sudo journalctl -u xdp-rate-limit@eth0 -n 20 --no-pager
```

A restart briefly interrupts filtering and clears dynamic bans.
For a manual daemon-only update, run

```bash
sudo install -m0755 src/xdp_rate_daemon.py /usr/local/sbin/xdp-rate-daemon
sudo systemctl restart xdp-rate-limit@eth0
```

## Configuration

```bash
sudo nano /etc/xdp-rate-limit/config.json
```

### Recommended configuration

A configuration for a Quake Live server with game ports 27960–27975,
[tested by real attacks](#results-on-real-attacks):

```json
{
  "interval_seconds": 1.0,

  "udp_max_payload": 800,
  "udp_max_payload_ports": [27960, 27975],

  "smart_global_enabled": true,
  "global_mbps_limit": 3.0,
  "global_pps_limit": 0,

  "smart_ban_min_mbps": 0.25,
  "smart_ban_min_pps": 350,
  "smart_ban_min_ticks": 3,
  "smart_ban_urgent_factor": 20,

  "per_ip_mbps_limit": 0,
  "per_ip_pps_limit": 0,

  "ban_seconds": 3000,
  "extend_ban_on_repeat": true,
  "max_bans_per_tick": 1000,
  "max_scan_entries": 262144,

  "log_top_n": 10,
  "summary_log_interval_seconds": 10,
  "idle_summary_log_interval_seconds": 300,

  "whitelist": [
    "127.0.0.1",
    "YOUR_SSH_IP"
  ],

  "monitor_gid": null,
  "monitor_unban": false,
  "monitor_config": false,

  "dry_run": false
}
```

`udp_max_payload` and its ports are specific to Quake Live. For another service with many
light clients, measure the packets first or set `udp_max_payload` to `0`, the rest applies
as it is.

The installer does not set these values: a new installation gets the milder defaults from
the table below, and an update keeps whatever is in the file.

### What each setting does

| Setting | Default | Here | Effect and reason |
| --- | --- | --- | --- |
| `interval_seconds` | `1.0` | `1.0` | Rates are measured and bans are made once per second. |
| `udp_max_payload` | `0` (off) | `800` | UDP packets with more than 800 bytes of data are dropped at once, without a ban. Players' packets have at most 465 bytes, those of large-packet floods 900–1400. |
| `udp_max_payload_ports` | `[27960, 27975]` | `[27960, 27975]` | First and last port of the size limit. Other ports are not affected. |
| `smart_global_enabled` | `true` | `true` | Bans are made only while the whole server is under load. |
| `global_mbps_limit` | `10.0` | `3.0` | Total traffic that opens the global gate. A player sends about 0.1 Mbps, so 20 players make about 2 Mbps and stay below it. |
| `global_pps_limit` | `0` | `0` | The global gate uses Mbps only. |
| `smart_ban_min_mbps` | `3.0` | `0.25` | Per-source gate, about 2.5 times the traffic of a player. In a distributed attack each source sends only 0.3–1 Mbps, and the default would let them through. |
| `smart_ban_min_pps` | `0` (off) | `350` | The same gate in packets, a player sends about 130 pps. It catches floods of small packets, whose sources may stay below 0.25 Mbps. Either gate is enough. |
| `smart_ban_min_ticks` | `3` | `3` | A source must stay above its gate for three measurements in a row. Spares players whose connection comes back with a burst. |
| `smart_ban_urgent_factor` | `20` | `20` | From 20 × 3 = 60 Mbps of total traffic one measurement is enough. |
| `per_ip_mbps_limit`, `per_ip_pps_limit` | `0` | `0` | The [direct limit](#direct-per-ip-limit), which bans without the global gate, is off. |
| `ban_seconds` | `300` | `3000` | A ban lasts 50 minutes. The attacks lasted about 10 minutes, and a second wave that follows soon meets the bans of the first. |
| `extend_ban_on_repeat` | `true` | `true` | Matters little: packets of a banned source are not measured, so its ban runs out on time, and if the flood goes on, the source is banned again. |
| `max_bans_per_tick` | `50` | `1000` | Hundreds of sources can be banned in one measurement, not 50 per second. |
| `max_scan_entries` | `262144` | `262144` | How many sources one measurement reads at most, equal to the size of the map (a [host with little memory](#limitations--threat-model) gets a smaller one). |
| `log_top_n`, `summary_log_interval_seconds`, `idle_summary_log_interval_seconds` | `10`, `10`, `300` | same | Only the [log](#logs): ten top sources, a summary every 10 seconds under load and every 5 minutes when idle. |
| `whitelist` | `127.0.0.1` | plus admin addresses | These addresses skip every check, are not counted and are never banned. |
| `dry_run` | `false` | `false` | `true` only logs what would be banned and also switches the size limit off. |

The optional `monitor_gid`, `monitor_unban` and `monitor_config` give a monitoring panel
access to the statistics, to removing bans and to the limits. They are off by default and in
the example above, do not affect the filtering by themselves and are described in
[Local monitoring](#local-monitoring).

### How the rules share the work

An inbound IPv4 packet passes the checks in this order:

1. **Whitelist** — passes at once, uncounted.
2. **Active ban** — dropped.
3. **Size limit** — a UDP packet to ports 27960–27975 with more than 800 bytes of data is
   dropped, unless it is a Quake connection request.
4. Everything else passes and is counted. Once per second the daemon uses these counters to
   decide who to ban.

So each kind of traffic meets its own rule:

- **A flood of large packets** is stopped by the size limit from the first packet on. It is
  dropped before it is counted, so the global gate stays closed, nobody is banned, and
  players are at no risk of a ban. `active_bans=0` in the log during such an attack is
  normal.
- **A flood of small packets** passes the size limit, opens the global gate, and its sources
  are banned: after three measurements, or after one from 60 Mbps on.
- **Players** stay below both gates. While the total is below 3 Mbps, nobody is banned, not
  even a source above its own gate.

### Results on real attacks

From the filter log. Rates come from the summaries written every 10 seconds, so shorter
peaks are not included:

| | Large packets | Small packets |
| --- | --- | --- |
| Attacks | 17, most of them about 10 minutes long | 4 |
| Average frame | about 1190 bytes | 60–95 bytes |
| Dropped, at most | 570–810 Mbps, 60–85 thousand pps | 60–210 Mbps, 125–395 thousand pps |
| Passed, at most, players included | 0.5–2.3 Mbps | 7–22 Mbps |
| Stopped by | the size limit | bans |
| Banned sources | 0 | about 1300 in total |

- Three of the small-packet floods began with no active bans. Most of their sources were
  banned within 2–4 seconds of the first ban, and the traffic that passed fell from
  10–32 Mbps to 2–4 Mbps in 20–40 seconds. Later it rose again for short periods as new
  sources joined.
- The fourth followed the third within minutes. About 370 bans were still active and
  stopped part of it at once.
- In two of the small-packet floods about 16% and 35% of the sources banned in the first
  minute were below 0.25 Mbps, so only `smart_ban_min_pps` caught them.
- The filter cannot help when the link itself is full. One of the large-packet attacks
  reached about 1250 Mbps in its first second, and most of the players' packets were lost in
  that second, probably before they reached the server.

### What to keep in mind

The values assume a normal client sends about 0.1 Mbps / 130 pps. Measure your own clients
first (see [Choosing values](#choosing-values)):

- Several clients behind one IP (NAT) add up: with a 350 pps gate, three such clients
  can be banned while the global gate is open.
- With `smart_ban_min_ticks: 3` a source is banned after three measurements in a row
  above its gate, about three seconds. A client whose connection drops and comes back
  delivers all queued packets in one burst: 25 seconds of play look like 3000 pps for
  one second. At `1` such clients get banned.
- With `smart_ban_urgent_factor: 20` that wait is skipped once the total reaches 20 times
  the global limit, 60 Mbps here, so a heavy flood is still cut off in one measurement.
  Keep the product above what all your clients send if they reconnect together, about
  2 Mbps each, or an outage on the route gets all of them banned.
- `max_bans_per_tick` decides how fast a large attack is cut off: at 50 per tick,
  2000 sources take at least 40 ticks.
- The server's own downloads (`apt`, `docker pull`, backups) are inbound traffic too
  and easily exceed these limits. Whitelist those hosts, or
  [pause the filter](#stop--uninstall-from-an-interface) while downloading.

### Milder profile

For services whose clients send a lot — global threshold 10 Mbps, ban IPs from 5 Mbps:

```json
{
  "smart_global_enabled": true,
  "global_mbps_limit": 10.0,
  "smart_ban_min_mbps": 5.0,
  "per_ip_mbps_limit": 0,
  "ban_seconds": 300,
  "whitelist": ["127.0.0.1", "YOUR_SSH_IP"]
}
```

### Applying changes

Before applying, check that the JSON is valid — otherwise the daemon keeps the
old config and logs `Config reload failed`:

```bash
sudo python3 -m json.tool /etc/xdp-rate-limit/config.json >/dev/null && echo "JSON OK"
```

The daemon **hot-reloads** the file on `mtime` change — no restart needed, new
values apply within `interval_seconds` (a `Config loaded: ...` line appears in the
log). The whitelist is re-synced automatically too. Force a restart if you want:

```bash
sudo systemctl restart xdp-rate-limit@eth0
```

The `Config loaded` line shows the thresholds of the bans but not the size limit. If the
loaded XDP program is too old for that limit, the log has the warning
`udp_max_payload has no effect`, and `install.sh` has to be run again.

## Smart mode

### The idea

A plain per-IP limit punishes any heavy client, even when the server is idle and
nobody is hurt. Smart mode instead asks two questions in order, and bans an IP
**only if both are true**:

1. **Is the interface actually under pressure?** — the *global gate*: total inbound
   traffic must cross `global_mbps_limit` (or `global_pps_limit`).
2. **Is this specific IP a meaningful part of that pressure?** — the *per-source
   gate*: the IP's own rate must cross `smart_ban_min_mbps` (or `smart_ban_min_pps`)
   and stay there for `smart_ban_min_ticks` measurements.

So while the link is calm, even a fairly busy client is left alone. Only once the
aggregate becomes a problem does the daemon start banning the biggest contributors.
This is the key difference from the [direct per-IP limit](#direct-per-ip-limit),
which fires unconditionally.

### How a tick works

Every `interval_seconds` the daemon:

1. Reads global and per-IP counters and converts them to Mbps/PPS over the elapsed
   interval.
2. Evaluates the global gate. If it is **not** crossed (or `smart_global_enabled`
   is `false`), no smart bans happen this tick.
3. If it **is** crossed, every source that has been above the per-source gate for the
   last `smart_ban_min_ticks` ticks, this one included, becomes a ban candidate
   (`reason=smart-global`). Ticks with a closed global gate count too. When the total is
   `smart_ban_urgent_factor` times above its limit, one tick is enough.
4. Candidates are sorted by rate (highest first) and banned, up to
   `max_bans_per_tick` per tick, for `ban_seconds` each.
5. Bans auto-expire; the daemon removes them and logs `UNBAN`.

A threshold with value `0` is **disabled** — e.g. `global_pps_limit: 0` means only
Mbps is used for the global gate. A limit triggers when the measured value is
`>=` it.

### Parameters

| Key | Meaning |
| --- | --- |
| `smart_global_enabled` | Master switch for smart mode. |
| `global_mbps_limit` / `global_pps_limit` | Global gate: interface totals that must be exceeded before any smart ban. `0` disables that metric. |
| `smart_ban_min_mbps` / `smart_ban_min_pps` | Per-source gate: only IPs above this are banned once the global gate is open. `0` disables that metric. |
| `smart_ban_min_ticks` | How many measurements in a row a source must stay above the per-source gate. `1` bans at once and is used when the key is missing; new installs get `3`. |
| `smart_ban_urgent_factor` | The wait of `smart_ban_min_ticks` is skipped when the interface total is at least this many times its global limit. `20` by default, `0` always waits. |
| `ban_seconds` | Ban duration; `0` = permanent until [removed](#viewing-and-removing-bans). |
| `extend_ban_on_repeat` | If `true`, the ban of an IP that is measured above the limits again is extended. Packets of a banned IP are not measured, so in practice a ban expires on time and a still-offending IP is banned anew. |
| `max_bans_per_tick` | Safety cap on how many IPs can be banned per interval. |
| `interval_seconds` | Measurement/decision interval. |

### Choosing values

1. Run with `"dry_run": true` (see [Dry-run](#dry-run)) for a while and watch the
   periodic summary in the [logs](#logs) to learn your normal `global=...Mbps/...pps`
   and the typical top-IP rates.
2. Set `global_mbps_limit` a bit **above** your normal peak — you want smart mode to
   engage during an anomaly, not during ordinary busy periods.
3. Set `smart_ban_min_mbps` **above** what a single legitimate client normally sends,
   so real users are never candidates even when the global gate opens.
4. Prefer PPS gates (`global_pps_limit` / `smart_ban_min_pps`) for packet-flood /
   small-packet attacks, and Mbps gates for bandwidth-heavy floods. You can set both;
   either metric crossing is enough.
5. Keep your admin/SSH IP in the `whitelist` — whitelisted IPs are never candidates
   (see [Important notes](#important-notes)).

### Worked examples

Global gate **open** (total 8 Mbps ≥ 5 Mbps limit), per-source gate at 2 Mbps:

```text
Total inbound on eth0 = 8 Mbps   (global_mbps_limit = 5  -> gate OPEN)
smart_ban_min_mbps = 2

1.1.1.1 = 3.2 Mbps  -> ban   (over per-source gate)
2.2.2.2 = 2.4 Mbps  -> ban   (over per-source gate)
3.3.3.3 = 0.4 Mbps  -> kept  (under per-source gate)
```

Global gate **closed** — nothing is banned, even a busy client:

```text
Total inbound on eth0 = 3 Mbps   (global_mbps_limit = 5  -> gate CLOSED)
smart_ban_min_mbps = 2

1.1.1.1 = 2.6 Mbps  -> kept   (server isn't under pressure)
```

If you *do* want that 2.6 Mbps client banned regardless of the global level, that is
exactly the job of the [direct per-IP limit](#direct-per-ip-limit) — the two rules
work together: direct limits are always checked, smart bans only when the global
gate is open.

> **Self-correcting by design.** Banned traffic is dropped *before* accounting, so a
> banned IP stops counting toward the global total. After the worst offenders are
> banned, the interface total often falls back below `global_mbps_limit`, the gate
> closes, and smart mode stops banning further — see
> [Accounting of banned traffic](#accounting-of-banned-traffic).

## Limit on the size of UDP packets

Bans need at least one measurement, so the first second of a flood gets through. Where
clients send only small packets, large ones can be dropped at once:

```json
{
  "udp_max_payload": 800,
  "udp_max_payload_ports": [27960, 27975]
}
```

UDP packets to ports 27960–27975 with more than 800 bytes of payload are then dropped by
the XDP program itself, from the first one on. `0`, the default, switches the rule off.

- The value must be above what clients really send. During a day on a Quake Live server
  the packets of about 90 players had at most 465 bytes during play, those of three
  floods 900–1400. Measure other games first.
- The one exception that day were 237 packets of 1357 bytes from a single address. Short
  bursts of 1250 or 1357 bytes still arrive now and then and show up as small peaks of
  `dropped=`. Their contents were not examined, and no effect on the game was noticed.
  Voice chat was not tested separately.
- Quake connection requests (`FF FF FF FF` followed by `connect`) pass at any size,
  because the Steam ticket in them can be large. They are counted and can lead to a ban
  like any other traffic.
- Nobody is banned by this rule, and the dropped packets do not open the global gate.
  They are part of `dropped=` in the [log summary](#logs), and the snapshot for the
  monitoring panel has them separately too.
- Whitelisted sources are not limited. Fragments after the first have no port and are
  left to the ban rules. Under `dry_run` nothing is dropped.
- Floods of small packets are not affected, they are left to the ban rules. How both rules
  did in practice is shown in [Results on real attacks](#results-on-real-attacks).
- The rule saves the host, not the link: traffic that fills the channel of the provider
  is lost before it reaches the server.

## Direct per-IP limit

To always ban an IP, even without exceeding the global limit:

```json
{
  "per_ip_mbps_limit": 5.0,
  "per_ip_pps_limit": 0
}
```

Any IP above 5 Mbps is then banned immediately.

The two rules work together: with `smart_ban_min_ticks: 3` in smart mode, a direct limit
far above any burst of a normal client still cuts off a very strong source in one tick.

## Logs

```bash
sudo journalctl -u xdp-rate-limit@eth0 -f
```

Ban example:

```text
BAN 1.2.3.4 for 300s: 3.214 Mbps, 4200 pps, reason=smart-global
```

Periodic summary:

```text
global=7.531Mbps/12000pps dropped=11.480Mbps/9000pps smart_exceeded=True active_bans=2 top=[1.2.3.4=3.21Mbps/4200pps]
```

`global` is the IPv4 traffic that got through, `dropped` is what XDP discarded from
banned IPs. Tools that read the interface counters (`btop`, `ip -s link`) usually
show about the sum of the two, plus IPv6 and whitelisted traffic, which are in
neither. `dropped=n/a` means the loaded BPF program predates this counter: re-run
`install.sh` and check that the service loaded the new program.

Under systemd the interface and the timestamp come from the journal prefix
(`Jul 14 15:01:54 host xdp-rate-limit@eth0[3428]: INFO ...`), so the daemon does not
repeat them. Run by hand outside systemd, it prints its own timestamp.

### Summary frequency

The summary is written every `summary_log_interval_seconds` (default 10) while
something is going on, and only every `idle_summary_log_interval_seconds`
(default 300) while the limiter is **idle** — nothing banned, nobody above a
per-source gate, and the global gate not crossed. This keeps a quiet server from
filling the journal with identical lines.

| Key | Meaning |
| --- | --- |
| `summary_log_interval_seconds` | Summary interval while active. `0` = every tick. |
| `idle_summary_log_interval_seconds` | Summary interval while idle. `0` disables slow mode — always use the active interval. |
| `log_top_n` | How many top sources to list in `top=[...]`. |

Slow mode never delays an event: as soon as a ban happens or the global gate is
crossed, the daemon reverts to the active interval and logs on that very tick.
`BAN`/`UNBAN` lines are separate and are never rate-limited.

Slow mode is **ignored under `dry_run`**, which exists to watch the numbers while
you pick thresholds — and until those are set the limiter is idle by definition,
so slow mode would starve you of exactly the data you are collecting. Note also
that with `smart_global_enabled: false` the global gate is never evaluated, so
"idle" then means only "no per-IP candidates and no active bans".

## Viewing and removing bans

`xdp-bans` lists active bans with the time left and removes them. The filter keeps
running and other bans stay:

```bash
sudo xdp-bans                        # list
sudo xdp-bans remove 203.0.113.5     # remove one or several addresses
sudo xdp-bans remove --all           # remove every ban
```

By default it covers every interface with a running filter; `-i eth0` before the command
selects one. The daemon notices the removal within five seconds and logs
`UNBAN ... (removed manually)`.

The reason for a ban is in the log:

```bash
sudo journalctl -u xdp-rate-limit@eth0 | grep "BAN 203.0.113.5"
```

A source that keeps sending too much is banned again. To exempt an address for good, add
it to the `whitelist`.

## Status & diagnostics

> **`bpftool` is required for the map/attachment inspection below** and is not
> installed by [`install.sh`](install.sh) (the runtime does not need it — the
> daemon talks to the maps through raw `bpf(2)` syscalls). Install it separately:
>
> ```bash
> sudo apt install -y bpftool
> # older releases without a standalone package:
> sudo apt install -y linux-tools-common linux-tools-$(uname -r)
> ```
>
> On VPS/cloud kernels `linux-tools-$(uname -r)` may not match the running kernel;
> prefer the standalone `bpftool` package there. Verify with `bpftool version`.

Service state. Watch that `NRestarts` **does not grow** — a rising counter means a
restart loop (the service crashes and systemd brings it back up):

```bash
systemctl status xdp-rate-limit@eth0
systemctl show -p NRestarts -p ActiveState xdp-rate-limit@eth0
```

What is actually attached to the interface (there should be a single `xdp` program):

```bash
sudo bpftool net show dev eth0
ip -d link show eth0 | grep -i xdp
```

Live log with bans and the periodic summary:

```bash
sudo journalctl -u xdp-rate-limit@eth0 -f
```

Active bans and the daemon's scan size (number of source IPs in the stats map):

```bash
# current blacklist
sudo bpftool map dump pinned /sys/fs/bpf/xdp-rate-limit/eth0/blacklist_map
# how many entries in the per-source stats
sudo bpftool map dump pinned /sys/fs/bpf/xdp-rate-limit/eth0/stats_map | grep -c '"key"'
```

How much CPU the daemon itself uses right now:

```bash
PID=$(systemctl show -p MainPID --value xdp-rate-limit@eth0)
top -b -n2 -d1 -p "$PID" | tail -5
```

If the service is stuck in a restart loop or an orphaned XDP program is left on the
interface, reset the counter and restart. `load` is self-healing: on start it
detaches its own leftover instance and re-attaches, so usually this is enough:

```bash
sudo systemctl reset-failed xdp-rate-limit@eth0
sudo systemctl restart xdp-rate-limit@eth0
```

## Dry-run

To test without banning for real:

```json
{
  "dry_run": true
}
```

Logs show `DRY-RUN BAN`, but IPs are not added to the XDP blacklist.

## Stop & uninstall from an interface

Stop:

```bash
sudo systemctl stop xdp-rate-limit@eth0
```

This detaches XDP and clears all active bans, so the server is **unprotected** until the
service is started again. Other services keep running.

Start again and check that it is up:

```bash
sudo systemctl start xdp-rate-limit@eth0
systemctl is-active xdp-rate-limit@eth0
```

To keep large downloads from being banned, pause the filter around them. With `;` the
filter comes back even if the download fails:

```bash
sudo systemctl stop xdp-rate-limit@eth0; docker compose pull; sudo systemctl start xdp-rate-limit@eth0
```

Disable autostart:

```bash
sudo systemctl disable xdp-rate-limit@eth0
```

Force-detach XDP if needed:

```bash
sudo /usr/local/sbin/xdp-rate-loader unload eth0 /sys/fs/bpf/xdp-rate-limit/eth0
```

`unload` only removes **its own** program (matched by the name `xdp_rate_limiter`),
including an orphan left behind after its pins were lost. It never touches a foreign
XDP program — to remove one anyway, add `--force` (or `XDP_FORCE=1` in the
environment):

```bash
sudo /usr/local/sbin/xdp-rate-loader unload eth0 /sys/fs/bpf/xdp-rate-limit/eth0 --force
```

## Build from source

To compile and check locally without deploying to a server, use the
[`Makefile`](Makefile) (outputs go to `./build`):

```bash
make            # compile the BPF object + loader
make pycheck    # byte-compile the Python daemon
make verify     # dump the compiled BPF program (needs bpftool)
make clean
```

The BPF object and loader build on Linux only; `make pycheck` runs anywhere with
`python3`.

## Important notes

1. Add your SSH/admin IP to the `whitelist`, or you may ban yourself.
2. XDP acts on the interface's inbound traffic.
3. Mbps is measured by packet size at XDP ingress — close to the interface rate,
   but not identical to your provider's figures.
4. Whitelisted IPs are neither accounted nor banned — see
   [Accounting of banned traffic](#accounting-of-banned-traffic).
5. With `ban_seconds = 0`, a ban is permanent until its map entry is removed or
   the service is restarted/unloaded.

## Protecting SSH

This filter does not protect SSH from connection floods: every source sends only a few
packets and stays far below the per-IP thresholds, while `sshd` starts a process for each
connection. A flood of only tens of Mbps on port 22 can therefore take all the CPU of a
small VPS and lock the administrator out. Typical signs are many `sshd: [accepted]`
processes and `Exceeded MaxStartups` on login.

**1. Allow key-based login only.** Key login must already work. The file is
`/etc/ssh/sshd_config.d/10-keys-only.conf`:

```
PasswordAuthentication no
KbdInteractiveAuthentication no
LoginGraceTime 20
```

```bash
sudo sshd -t && sudo systemctl reload ssh
```

**2. Open port 22 to trusted addresses only.** Rules in the `raw` table drop foreign
packets before conntrack and `sshd`. The file is `/etc/systemd/system/ssh-allowlist.service`
(replace the interface, the port if it differs, and both addresses):

```ini
[Unit]
Description=Allow SSH from trusted addresses only

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/iptables -w -t raw -N SSH-ALLOW
ExecStart=/usr/sbin/iptables -w -t raw -A SSH-ALLOW -s YOUR_SSH_IP -j ACCEPT
ExecStart=/usr/sbin/iptables -w -t raw -A SSH-ALLOW -s SECOND_SSH_IP -j ACCEPT
ExecStart=/usr/sbin/iptables -w -t raw -A SSH-ALLOW -j DROP
ExecStart=/usr/sbin/iptables -w -t raw -I PREROUTING -i eth0 -p tcp --dport 22 -j SSH-ALLOW
ExecStopPost=-/usr/sbin/iptables -w -t raw -D PREROUTING -i eth0 -p tcp --dport 22 -j SSH-ALLOW
ExecStopPost=-/usr/sbin/iptables -w -t raw -F SSH-ALLOW
ExecStopPost=-/usr/sbin/iptables -w -t raw -X SSH-ALLOW

[Install]
WantedBy=multi-user.target
```

Enable it with an automatic rollback, so that a mistake does not lock you out:

```bash
sudo systemctl daemon-reload
sudo systemd-run --on-active=5min --unit=ssh-rollback systemctl disable --now ssh-allowlist
sudo systemctl enable --now ssh-allowlist
```

Then open a **new** SSH connection without closing the current one. If it works, cancel the
rollback; the second command shows the packet counters:

```bash
sudo systemctl stop ssh-rollback.timer
sudo iptables -t raw -L SSH-ALLOW -v -n
```

Keep in mind:

- Make sure the provider's console (VNC) works and the root password is known: if all the
  listed addresses change, it is the only way in.
- If an address is invalid, the service fails to start and port 22 stays open to everyone.
- To change the addresses, edit the file, then run `sudo systemctl daemon-reload` and
  `sudo systemctl restart ssh-allowlist`.
- These rules cover IPv4 only. If the server has a public IPv6 address, port 22 needs
  similar `ip6tables` rules.
- Add the same addresses to the filter's [`whitelist`](#configuration).

## Limitations & threat model

The ban rules target real sources that send clearly more than an ordinary client, from a
few "noisy neighbours" to distributed attacks from hundreds of addresses. The
[size limit](#limit-on-the-size-of-udp-packets) stops large UDP packets whatever their
source. What the filter does **not** do:

1. **Source-IP spoofing / volumetric floods.** `stats_map` is a per-CPU LRU hash.
   Under a flood from randomized spoofed addresses, entries are evicted (LRU) and
   recreated from zero, so no single IP ever accumulates enough delta to hit the
   ban threshold. This is inherent to "account by source IP": against a classic
   spoofed flood it is blind, except for the packets the size limit drops. A flood that
   fills the link does its harm before the server. Use an upstream scrubber / BGP
   blackhole / stateful protection instead.
2. **IPv6 is passed through entirely** — no accounting, no bans. An IPv6 attacker
   bypasses the filter. If you don't need IPv6, block it separately at the firewall.
3. **Bans are not instant.** Only the size limit works from the first packet. A ban is issued from the per-interval delta
   (`~1 s`), a brand-new IP is only measured from its second tick, and with
   `smart_ban_min_ticks: 3` a source below the urgent threshold needs three measurements.
   Micro-bursts shorter than the interval slip through.
4. **Blacklist capacity** — `blacklist_map` holds 262144 entries. On overflow the
   daemon logs an error and stops adding new bans (existing ones keep working).
   `stats_map` counts as many sources, or fewer if it would take more than 1/16 of the
   memory: 32768 on a host with 868 MB and 64 possible CPUs. The journal tells the number.
5. **Mbps is measured at XDP ingress** — close to, but not identical to, your
   provider's numbers.

## Accounting of banned traffic

Active blacklisted IPv4 sources are checked before updating `global_stats_map` and
`stats_map`. Therefore packets that are already being dropped by XDP do not count
toward `global_mbps_limit`, do not appear in the top-IP candidates for smart bans,
and do not keep the smart mode triggered by themselves. They are counted separately,
in `dropped_stats_map`, only to be shown as `dropped=` in the [log summary](#logs).
The same goes for packets dropped by the
[limit on the size of UDP packets](#limit-on-the-size-of-udp-packets).

The whitelist is still checked first, so whitelisted admin addresses bypass both
the blacklist and accounting.

## Further reading

Background on the XDP and eBPF technology this project is built on:

- [What is eBPF?](https://ebpf.io/what-is-ebpf/) — a concise introduction to eBPF
  and where XDP fits in.
- [XDP hands-on tutorial](https://github.com/xdp-project/xdp-tutorial) — the
  xdp-project tutorial: writing, loading, and inspecting XDP programs step by step.
- [Cilium BPF and XDP Reference Guide](https://docs.cilium.io/en/stable/reference-guides/bpf/)
  — the most thorough single reference on BPF maps, program types, and XDP internals.
- [Kernel AF_XDP / XDP networking docs](https://www.kernel.org/doc/html/latest/networking/af_xdp.html)
  — the upstream kernel documentation.
- [`bpf(2)` man page](https://man7.org/linux/man-pages/man2/bpf.2.html) — the raw
  syscall this project's daemon calls directly (see [How it works](#how-it-works)).
- [libbpf](https://github.com/libbpf/libbpf) — the loader library used by
  [`src/xdp_loader.c`](src/xdp_loader.c).

## Local monitoring

Export is off by default (`"monitor_gid": null`). To enable it, set the numeric GID
of a trusted group in `/etc/xdp-rate-limit/config.json`, for example
`"monitor_gid": 1000`. The daemon picks it up without a restart, and upgrades keep
the setting. The daemon atomically publishes `/run/xdp-rate-monitor/IFACE.json`
(mode 0640) after each rate calculation. This includes sensitive source addresses.
Normal shutdown or disabling export removes the snapshot. Discard stale files after
a crash. The export does no additional BPF map traversal and changes no ban policy.

To let the same group remove bans, also set `"monitor_unban": true`. It is off by
default. The daemon then listens on the local socket `/run/xdp-rate-monitor/IFACE.sock`
(mode 0660) for datagrams of the form `unban 203.0.113.5`, or `unban all` to lift every
ban at once. Whoever can write to it can lift any ban, but cannot ban, change limits or
the whitelist, or stop the filter. A source that still exceeds the limits is banned
again. Every removal is logged, `unban all` as one line with the number of addresses.
The snapshot confirms it in `cleared`: [Unix time, number of bans], null before the first one.

`"monitor_config": true`, also off by default, lets the group tune the filter through the
same socket. Whoever can write to it can then weaken the protection, so enable it only for
people who may do that. Two more requests are accepted, and each one is logged:

- `set {"global_mbps_limit": 5, "ban_seconds": 600}` changes settings in
  `/etc/xdp-rate-limit/config.json`, for every interface and without a restart. Active
  bans keep their time. The file is rewritten with standard indentation, all other keys
  are kept. An invalid value rejects the whole request.
- `pause 900` stops making new bans for that many seconds, up to 3600, on this interface
  only. Use it before a large download on the host. Active bans stay. `pause 0` ends it
  early, and a restarted daemon always protects.

| Setting | Allowed values |
| --- | --- |
| `global_mbps_limit` | 0.5–10000 or 0 |
| `global_pps_limit` | 500–10000000 or 0 |
| `smart_ban_min_mbps` | 0.15–1000 or 0 |
| `smart_ban_min_pps` | 200–1000000 or 0 |
| `smart_ban_min_ticks` | 1–60 |
| `ban_seconds` | 10–604800 |

`0` switches a threshold off, but not both the Mbps and the PPS one of a pair. The
whitelist, `dry_run`, permissions and everything else can only be changed on the host.

Version 1 includes Unix `time`, configured `interval`, actual `elapsed` seconds,
`pass` and `drop` pairs [Mbps, PPS] for non-whitelisted IPv4. `drop: null` signals
an old BPF object. `drop_oversize` is the part of `drop` stopped by `udp_max_payload`, null
if the BPF object is older than this counter. `sources` contains the first 128 active PASS addresses by Mbps
with the same rate pairs. `active_sources` counts usable deltas (new sources need
two observations). `scan_limited` flags a possible scan cap. `tick_ms` measures
daemon work through ban processing, excluding sleep and export. `bans` and
`new_bans` include simulations when `dry_run` is set. `banned` lists the 100 latest bans,
newest first: `ip`, Unix `since` and `until`, `reason`, `mbps` and `pps` at the moment
of the ban. `until: null` is a permanent ban, other empty fields mean that the ban is
older than the daemon process. `banned_ips` lists the addresses alone, up to 10000
latest bans in the same order. `unban` and `config` tell which requests are accepted.
`settings` holds the current values of the settings above, `smart_ban_urgent_factor` and
`smart_global_enabled`, `limits` their allowed ranges. `paused_until` is the Unix time when
a pause ends, or null. Tests on Linux run with
`python3 -m unittest discover -s tests`.
