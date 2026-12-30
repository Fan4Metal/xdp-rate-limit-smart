#!/usr/bin/env python3
"""
Smart XDP rate-limit daemon.

Reads pinned BPF maps produced by xdp_rate_limit.bpf.c and bans noisy IPv4
source addresses. It supports two independent rules:

1) Direct per-IP limit: ban a source immediately if it exceeds per_ip_mbps_limit
   or per_ip_pps_limit.
2) Smart global mode: only when total ingress traffic on the interface exceeds
   global_mbps_limit/global_pps_limit, ban sources whose own traffic exceeds
   smart_ban_min_mbps/smart_ban_min_pps for smart_ban_min_ticks ticks in a row.

It also passes udp_max_payload to the BPF program, which drops larger UDP packets to
the given ports at once and bans nobody.

Started under the name xdp-bans (a symlink made by install.sh), the same file is
a command that lists active bans and removes them.

No BCC dependency. Uses the bpf() syscall directly through ctypes.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import ipaddress
import json
import logging
import os
import platform
import signal
import socket
import stat
import struct
import sys
import tempfile
import time
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

# bpf(2) commands
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_DELETE_ELEM = 3
BPF_MAP_GET_NEXT_KEY = 4
BPF_OBJ_GET = 7  # NOTE: 7 is BPF_OBJ_GET; 15 is BPF_OBJ_GET_INFO_BY_FD (do not confuse)
BPF_MAP_LOOKUP_BATCH = 24  # bulk key+value dump; kernel >= 5.6. Falls back if absent.

BPF_ANY = 0

# Kernel-internal errno that bpf(2) leaks to userspace; Python's errno lacks it.
ENOTSUPP = 524

PIN_BASE = Path("/sys/fs/bpf/xdp-rate-limit")
BAN_SYNC_NS = 5 * 1_000_000_000
MONITOR_DIR = Path("/run/xdp-rate-monitor")

# Settings the monitoring group may change with monitor_config, and their bounds. The
# lower ones are above what one ordinary client sends, so that a typo cannot ban everybody.
PANEL_LIMITS = {
    "global_mbps_limit": (0.5, 10_000),
    "global_pps_limit": (500, 10_000_000),
    "smart_ban_min_mbps": (0.15, 1_000),
    "smart_ban_min_pps": (200, 1_000_000),
    "smart_ban_min_ticks": (1, 60),
    "ban_seconds": (10, 604_800),
}
# 0 switches one of these off, but not both of a pair: nothing would be banned then.
PANEL_PAIRS = (("global_mbps_limit", "global_pps_limit"), ("smart_ban_min_mbps", "smart_ban_min_pps"))
MAX_PAUSE_SECONDS = 3600

LOG = logging.getLogger("xdp-rate-limit")


def _sys_bpf_nr() -> int:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return 321
    if machine in ("aarch64", "arm64"):
        return 280
    if machine in ("armv7l", "armv8l", "arm"):
        return 386
    if machine in ("ppc64le",):
        return 361
    if machine in ("s390x",):
        return 351
    raise RuntimeError(f"Unsupported architecture for direct bpf syscall: {machine}")


SYS_BPF = _sys_bpf_nr()
LIBC = ctypes.CDLL(None, use_errno=True)


def _round_up8(n: int) -> int:
    return (n + 7) & ~7


def _num_possible_cpus() -> int:
    """Number of possible CPUs, matching the kernel's per-CPU map layout.

    Per-CPU BPF maps always allocate one slot per *possible* CPU (not just
    online ones), so we must read the same count the kernel uses.
    """
    try:
        spec = Path("/sys/devices/system/cpu/possible").read_text().strip()
    except OSError:
        return os.cpu_count() or 1
    total = 0
    for part in spec.split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-")
            total += int(b) - int(a) + 1
        else:
            total += 1
    return max(1, total)


NUM_POSSIBLE_CPUS = _num_possible_cpus()


class BpfAttrMapElem(ctypes.Structure):
    _fields_ = [
        ("map_fd", ctypes.c_uint32),
        ("key", ctypes.c_uint64),
        ("value", ctypes.c_uint64),
        ("flags", ctypes.c_uint64),
    ]


class BpfAttrObjGet(ctypes.Structure):
    _fields_ = [
        ("pathname", ctypes.c_uint64),
        ("bpf_fd", ctypes.c_uint32),
        ("file_flags", ctypes.c_uint32),
    ]


class BpfAttrBatch(ctypes.Structure):
    # Matches the BPF_MAP_*_BATCH slice of union bpf_attr (56 bytes, no padding).
    _fields_ = [
        ("in_batch", ctypes.c_uint64),   # cursor in; 0 to start from the beginning
        ("out_batch", ctypes.c_uint64),  # cursor out; feed back as in_batch next call
        ("keys", ctypes.c_uint64),
        ("values", ctypes.c_uint64),
        ("count", ctypes.c_uint32),      # in: buffer capacity; out: entries filled
        ("map_fd", ctypes.c_uint32),
        ("elem_flags", ctypes.c_uint64),
        ("flags", ctypes.c_uint64),
    ]


def _bpf(cmd: int, attr: ctypes.Structure) -> int:
    ret = LIBC.syscall(SYS_BPF, cmd, ctypes.byref(attr), ctypes.sizeof(attr))
    if ret < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return int(ret)


def _bpf_raw(cmd: int, attr: ctypes.Structure) -> Tuple[int, int]:
    """Like _bpf but returns (ret, errno) instead of raising.

    Needed for BPF_MAP_LOOKUP_BATCH, where the final batch reports ENOENT *and*
    still fills attr.count valid entries — so the caller must read attr.count
    even on the "error" that signals end-of-map.
    """
    ret = LIBC.syscall(SYS_BPF, cmd, ctypes.byref(attr), ctypes.sizeof(attr))
    if ret < 0:
        return int(ret), ctypes.get_errno()
    return int(ret), 0


def _ptr(buf: ctypes.Array) -> int:
    return ctypes.addressof(buf)


class BpfMap:
    def __init__(self, path: Path, key_size: int, value_size: int, percpu: bool = False):
        self.path = Path(path)
        self.key_size = key_size
        self.value_size = value_size
        self.percpu = percpu
        # Per-CPU maps return one value per possible CPU, each padded to 8 bytes.
        self.value_stride = _round_up8(value_size) if percpu else value_size
        self.buf_size = self.value_stride * (NUM_POSSIBLE_CPUS if percpu else 1)
        self.fd = self.obj_get(self.path)
        # Optimistically use BPF_MAP_LOOKUP_BATCH; flipped off on the first call
        # if the running kernel doesn't support it (pre-5.6).
        self._use_batch = True

    @staticmethod
    def obj_get(path: Path) -> int:
        b = os.fsencode(str(path)) + b"\0"
        buf = ctypes.create_string_buffer(b)
        attr = BpfAttrObjGet(_ptr(buf), 0, 0)
        return _bpf(BPF_OBJ_GET, attr)

    def lookup(self, key: bytes) -> Optional[bytes]:
        if len(key) != self.key_size:
            raise ValueError(f"bad key size for {self.path}: {len(key)} != {self.key_size}")
        kbuf = ctypes.create_string_buffer(key, self.key_size)
        vbuf = ctypes.create_string_buffer(self.buf_size)
        attr = BpfAttrMapElem(self.fd, _ptr(kbuf), _ptr(vbuf), 0)
        try:
            _bpf(BPF_MAP_LOOKUP_ELEM, attr)
            return bytes(vbuf.raw)
        except OSError as e:
            if e.errno == errno.ENOENT:
                return None
            raise

    def update(self, key: bytes, value: bytes, flags: int = BPF_ANY) -> None:
        if len(key) != self.key_size:
            raise ValueError(f"bad key size for {self.path}: {len(key)} != {self.key_size}")
        if len(value) != self.value_size:
            raise ValueError(f"bad value size for {self.path}: {len(value)} != {self.value_size}")
        kbuf = ctypes.create_string_buffer(key, self.key_size)
        vbuf = ctypes.create_string_buffer(value, self.value_size)
        attr = BpfAttrMapElem(self.fd, _ptr(kbuf), _ptr(vbuf), flags)
        _bpf(BPF_MAP_UPDATE_ELEM, attr)

    def delete(self, key: bytes) -> None:
        if len(key) != self.key_size:
            raise ValueError(f"bad key size for {self.path}: {len(key)} != {self.key_size}")
        kbuf = ctypes.create_string_buffer(key, self.key_size)
        attr = BpfAttrMapElem(self.fd, _ptr(kbuf), 0, 0)
        try:
            _bpf(BPF_MAP_DELETE_ELEM, attr)
        except OSError as e:
            if e.errno != errno.ENOENT:
                raise

    def keys(self, max_keys: int = 0) -> Iterator[bytes]:
        prev: Optional[bytes] = None
        count = 0
        while True:
            nbuf = ctypes.create_string_buffer(self.key_size)
            if prev is None:
                attr = BpfAttrMapElem(self.fd, 0, _ptr(nbuf), 0)
            else:
                kbuf = ctypes.create_string_buffer(prev, self.key_size)
                attr = BpfAttrMapElem(self.fd, _ptr(kbuf), _ptr(nbuf), 0)
            try:
                _bpf(BPF_MAP_GET_NEXT_KEY, attr)
            except OSError as e:
                if e.errno == errno.ENOENT:
                    break
                raise
            key = bytes(nbuf.raw)
            yield key
            prev = key
            count += 1
            if max_keys and count >= max_keys:
                break

    def items(self, max_keys: int = 0) -> Iterator[Tuple[bytes, bytes]]:
        # One BPF_MAP_LOOKUP_BATCH call returns up to `batch_size` key+value pairs,
        # versus two syscalls (GET_NEXT_KEY + LOOKUP_ELEM) per entry the naive way.
        # On a busy stats_map (tens of thousands of source IPs) this is the
        # difference between a handful of syscalls per tick and ~100k of them.
        if self._use_batch:
            try:
                yield from self._items_batch(max_keys=max_keys)
                return
            except OSError as e:
                # EINVAL/ENOTSUPP => kernel lacks batch ops; degrade permanently.
                if e.errno in (errno.EINVAL, ENOTSUPP, errno.EOPNOTSUPP):
                    LOG.warning(
                        "BPF_MAP_LOOKUP_BATCH unavailable for %s (%s); "
                        "falling back to per-key iteration",
                        self.path, os.strerror(e.errno),
                    )
                    self._use_batch = False
                else:
                    raise
        for key in self.keys(max_keys=max_keys):
            val = self.lookup(key)
            if val is not None:
                yield key, val

    def _items_batch(self, max_keys: int = 0, batch_size: int = 1024) -> List[Tuple[bytes, bytes]]:
        # Collect into a list rather than yielding lazily: if the very first call
        # fails as unsupported we must be able to fall back without having emitted
        # a partial (duplicated) result. read_rates materializes everything anyway.
        out: List[Tuple[bytes, bytes]] = []
        keys_buf = ctypes.create_string_buffer(self.key_size * batch_size)
        vals_buf = ctypes.create_string_buffer(self.buf_size * batch_size)
        out_batch = ctypes.create_string_buffer(self.key_size)
        in_batch: Optional[ctypes.Array] = None

        while True:
            attr = BpfAttrBatch()
            attr.in_batch = _ptr(in_batch) if in_batch is not None else 0
            attr.out_batch = _ptr(out_batch)
            attr.keys = _ptr(keys_buf)
            attr.values = _ptr(vals_buf)
            attr.count = batch_size
            attr.map_fd = self.fd
            attr.elem_flags = 0
            attr.flags = 0

            ret, err = _bpf_raw(BPF_MAP_LOOKUP_BATCH, attr)
            n = attr.count  # entries actually filled — valid even when ret < 0

            # Copy each buffer once: .raw duplicates the whole buffer on every access.
            keys_raw = keys_buf.raw
            vals_raw = vals_buf.raw
            for i in range(n):
                k = keys_raw[i * self.key_size:(i + 1) * self.key_size]
                v = vals_raw[i * self.buf_size:(i + 1) * self.buf_size]
                out.append((k, v))
                if max_keys and len(out) >= max_keys:
                    return out

            if ret < 0:
                if err == errno.ENOENT:
                    return out  # map exhausted; entries above were the last batch
                raise OSError(err, os.strerror(err))
            if n == 0:
                return out  # no progress and no error: nothing left to read

            # Advance the cursor: this batch's out_batch becomes next in_batch.
            in_batch = ctypes.create_string_buffer(bytes(out_batch.raw), self.key_size)

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass


@dataclass
class Rate:
    key: bytes
    ip: str
    mbps: float
    pps: float
    bytes_delta: int
    packets_delta: int


@dataclass
class Config:
    interval_seconds: float = 1.0

    # Direct per-IP limits. 0 disables the corresponding check.
    per_ip_mbps_limit: float = 0.0
    per_ip_pps_limit: float = 0.0

    # Smart mode: first require the whole interface to cross a global threshold.
    smart_global_enabled: bool = True
    global_mbps_limit: float = 10.0
    global_pps_limit: float = 0.0

    # Then ban only IPs above these per-source thresholds.
    smart_ban_min_mbps: float = 3.0
    smart_ban_min_pps: float = 0.0
    # Ticks in a row a source must stay above them. A client that regains a lost
    # connection delivers everything it queued in one burst, which is no attack.
    smart_ban_min_ticks: int = 1
    # Under a heavy flood there is no time to wait: once the interface total is this
    # many times above its limit, one tick is enough. 0 = always wait.
    smart_ban_urgent_factor: float = 20.0

    ban_seconds: int = 300
    extend_ban_on_repeat: bool = True
    max_bans_per_tick: int = 50
    max_scan_entries: int = 262144
    log_top_n: int = 10
    summary_log_interval_seconds: int = 10
    # Slow mode: while the limiter is idle (nothing banned, global gate not crossed)
    # the summary is logged this rarely instead. 0 disables it — always use
    # summary_log_interval_seconds. Ignored under dry_run.
    idle_summary_log_interval_seconds: int = 300
    # Drop UDP packets with a larger payload sent to these ports (first, last), without
    # waiting for a ban. Quake connection requests always pass. 0 = off.
    udp_max_payload: int = 0
    udp_max_payload_ports: Tuple[int, int] = (27960, 27965)
    whitelist: Tuple[str, ...] = ("127.0.0.1",)
    dry_run: bool = False
    # Group allowed to read the statistics snapshot, which contains source IPs.
    # None = no export.
    monitor_gid: Optional[int] = None
    # Let that group remove bans through a local socket.
    monitor_unban: bool = False
    # Let it also change the settings in PANEL_LIMITS and pause banning for a while.
    monitor_config: bool = False

    @staticmethod
    def from_json(path: Path) -> "Config":
        data = json.loads(path.read_text(encoding="utf-8"))
        c = Config()
        for k, v in data.items():
            if not hasattr(c, k):
                LOG.warning("Unknown config key ignored: %s", k)
                continue
            if k == "whitelist" or k == "udp_max_payload_ports" and isinstance(v, list):
                v = tuple(v)
            setattr(c, k, v)
        if c.monitor_gid is not None and (type(c.monitor_gid) is not int or not 0 <= c.monitor_gid < 2**32 - 1):
            raise ValueError("monitor_gid must be a numeric group id or null")
        for flag in ("monitor_unban", "monitor_config"):
            if type(getattr(c, flag)) is not bool:
                raise ValueError(f"{flag} must be true or false")
        if c.interval_seconds <= 0:
            raise ValueError("interval_seconds must be > 0")
        if type(c.smart_ban_min_ticks) is not int or c.smart_ban_min_ticks < 1:
            raise ValueError("smart_ban_min_ticks must be a whole number >= 1")
        if c.smart_ban_urgent_factor != 0 and not c.smart_ban_urgent_factor >= 1:
            raise ValueError("smart_ban_urgent_factor must be 0 or >= 1")
        if type(c.udp_max_payload) is not int or not 0 <= c.udp_max_payload <= 65507:
            raise ValueError("udp_max_payload must be a whole number of bytes, 0 = off")
        ports = c.udp_max_payload_ports
        if not (isinstance(ports, tuple) and len(ports) == 2 and all(type(port) is int for port in ports)
                and 1 <= ports[0] <= ports[1] <= 65535):
            raise ValueError("udp_max_payload_ports must be [first, last]")
        if c.ban_seconds < 0:
            raise ValueError("ban_seconds must be >= 0")
        if c.max_bans_per_tick < 1:
            raise ValueError("max_bans_per_tick must be >= 1")
        if c.summary_log_interval_seconds < 0:
            raise ValueError("summary_log_interval_seconds must be >= 0")
        if c.idle_summary_log_interval_seconds < 0:
            raise ValueError("idle_summary_log_interval_seconds must be >= 0")
        return c


def save_config(path: Path, settings: dict) -> None:
    """Replace the config atomically, keeping its owner and mode. Invalid settings are not saved."""
    path = path.resolve()
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            json.dump(settings, out, indent=2)
            out.write("\n")
            out.flush()
            Config.from_json(tmp)
            if path.exists():
                info = path.stat()
                os.fchown(out.fileno(), info.st_uid, info.st_gid)
                os.fchmod(out.fileno(), stat.S_IMODE(info.st_mode))
            os.fsync(out.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def check_changes(changes: object, current: dict) -> dict:
    """Settings requested by the monitoring group, or ValueError."""
    if not isinstance(changes, dict) or not changes:
        raise ValueError("no settings")
    zero_allowed = {key for pair in PANEL_PAIRS for key in pair}
    for key, value in changes.items():
        if key not in PANEL_LIMITS:
            raise ValueError(f"{key!r} cannot be changed from the panel")
        low, high = PANEL_LIMITS[key]
        whole = key in ("smart_ban_min_ticks", "ban_seconds")
        if type(value) is not int and (whole or type(value) is not float):
            raise ValueError(f"{key} must be a {'whole ' if whole else ''}number")
        if not low <= value <= high and not (value == 0 and key in zero_allowed):
            raise ValueError(f"{key} must be between {low} and {high}")
    merged = {**current, **changes}
    for pair in PANEL_PAIRS:
        if changes.keys() & set(pair) and not any(merged[key] for key in pair):
            raise ValueError(f"{pair[0]} and {pair[1]} cannot both be 0")
    return changes


class XdpRateDaemon:
    def __init__(self, iface: str, config_path: Path, pin_dir: Path):
        self.iface = iface
        self.config_path = config_path
        self.pin_dir = pin_dir
        self.config_mtime: Optional[float] = 0.0
        self.config = Config()
        self.stop = False

        self.stats = BpfMap(pin_dir / "stats_map", 4, 16, percpu=True)
        self.global_stats = BpfMap(pin_dir / "global_stats_map", 4, 16, percpu=True)
        self.dropped_stats = self.open_dropped_stats(pin_dir)
        self.blacklist = BpfMap(pin_dir / "blacklist_map", 4, 8)
        self.whitelist_lpm = BpfMap(pin_dir / "whitelist_lpm_map", 8, 1)
        self.udp_limit = self.open_udp_limit(pin_dir)

        self.prev_ip: Dict[bytes, Tuple[int, int]] = {}
        self.prev_global: Optional[Tuple[int, int]] = None
        self.prev_dropped: Optional[Tuple[int, int]] = None
        self.prev_oversize: Optional[Tuple[int, int]] = None
        self.prev_tick_ns: Optional[int] = None
        self.known_bans: Dict[bytes, int] = {}
        # When, why and at what rate: only for bans made by this process.
        self.ban_info: Dict[bytes, Tuple[float, str, float, float]] = {}
        self.last_ban_sync_ns = 0
        self.smart_streak: Dict[bytes, int] = {}
        self.last_summary_ns = 0
        self.last_export_error = None
        self.monitor_path: Optional[Path] = None
        self.control: Optional[socket.socket] = None
        self.control_gid: Optional[int] = None
        self.last_control_error = None
        # Kept in memory only: a restarted daemon always protects.
        self.pause_ends_ns: Optional[int] = None
        self.pause_until: Optional[float] = None
        # When the panel last removed every ban, and how many there were.
        self.cleared: Optional[Tuple[float, int]] = None
        self.reload_config(force=True)
        self.load_existing_bans()

    @staticmethod
    def open_dropped_stats(pin_dir: Path) -> Optional[BpfMap]:
        # The counter is informational, so a BPF object built before it existed
        # (only the daemon was updated) must not keep the limiter from starting.
        try:
            return BpfMap(pin_dir / "dropped_stats_map", 4, 16, percpu=True)
        except FileNotFoundError:
            LOG.warning("dropped_stats_map not found; re-run install.sh to rebuild the BPF program and see dropped traffic")
            return None

    @staticmethod
    def open_udp_limit(pin_dir: Path) -> Optional[BpfMap]:
        # Missing when only the daemon was updated, see open_dropped_stats.
        try:
            return BpfMap(pin_dir / "udp_limit_map", 4, 8)
        except FileNotFoundError:
            return None

    @staticmethod
    def ip_key(ip: str) -> bytes:
        return socket.inet_aton(ip)

    @staticmethod
    def key_to_ip(key: bytes) -> str:
        return socket.inet_ntoa(key)

    @staticmethod
    def unpack_stats(raw: bytes) -> Tuple[int, int]:
        # traffic_stats is two u64 (16 bytes, already 8-aligned). For per-CPU
        # maps `raw` holds one 16-byte block per CPU; sum them. For regular
        # maps there is a single block, so this loops exactly once.
        total_bytes = 0
        total_packets = 0
        for off in range(0, len(raw), 16):
            b, p = struct.unpack_from("<QQ", raw, off)
            total_bytes += b
            total_packets += p
        return total_bytes, total_packets

    def reload_config(self, force: bool = False) -> None:
        # A broken config must not stop the limiter: on hot reload keep enforcing the
        # last good one. At startup (force) there is nothing to keep, so fail loudly.
        mtime: Optional[float] = None  # None = file could not be stat'ed
        try:
            mtime = self.config_path.stat().st_mtime
            if not force and mtime == self.config_mtime:
                return
            config = Config.from_json(self.config_path)
        except Exception as e:
            if force:
                raise
            # Remember the failed state so it is logged once per edit, not every tick.
            if mtime is None and self.config_mtime is None:
                return
            self.config_mtime = mtime
            LOG.error("Config reload failed, keeping the previous config: %s: %s", type(e).__name__, e)
            return
        self.config = config
        self.config_mtime = mtime
        self.sync_whitelist()
        self.sync_udp_limit()
        idle_every = self.config.idle_summary_log_interval_seconds
        if self.config.dry_run:
            idle_desc = "off, dry-run"
        elif idle_every > 0:
            idle_desc = f"{idle_every}s"
        else:
            idle_desc = "off"
        LOG.info(
            "Config loaded: interval %.2fs, smart=%s, global %.3f Mbps / %.0f pps, smart IP >= %.3f Mbps / %.0f pps, direct IP %.3f Mbps / %.0f pps, ban %ss, summary %ss (idle %s)",
            self.config.interval_seconds,
            "on" if self.config.smart_global_enabled else "off",
            self.config.global_mbps_limit,
            self.config.global_pps_limit,
            self.config.smart_ban_min_mbps,
            self.config.smart_ban_min_pps,
            self.config.per_ip_mbps_limit,
            self.config.per_ip_pps_limit,
            self.config.ban_seconds,
            self.config.summary_log_interval_seconds,
            idle_desc,
        )

    @staticmethod
    def whitelist_key(entry: str) -> bytes:
        net = ipaddress.ip_network(entry, strict=False)
        if net.version != 4:
            raise ValueError(f"IPv6 whitelist is not supported by this XDP program: {entry}")
        # struct ipv4_lpm_key: little-endian prefixlen + network-order IPv4 address
        return struct.pack("<I", int(net.prefixlen)) + socket.inet_aton(str(net.network_address))

    def sync_whitelist(self) -> None:
        desired = set()
        for entry in self.config.whitelist:
            try:
                desired.add(self.whitelist_key(entry))
            except Exception as e:
                LOG.warning("Skipping invalid whitelist entry %r: %s", entry, e)

        existing = set(self.whitelist_lpm.keys(max_keys=100000))
        for key in desired - existing:
            self.whitelist_lpm.update(key, b"\x01")
        for key in existing - desired:
            self.whitelist_lpm.delete(key)
        if desired:
            LOG.info("Whitelist synced: %d IPv4 entries/CIDRs", len(desired))

    def sync_udp_limit(self) -> None:
        size, (first, last) = self.config.udp_max_payload, self.config.udp_max_payload_ports
        if self.udp_limit is None:
            if size:
                LOG.warning("udp_max_payload has no effect: udp_limit_map not found; re-run install.sh to rebuild the BPF program")
            return
        # struct udp_limit: three little-endian u16 and padding
        self.udp_limit.update(struct.pack("<I", 0),
                              struct.pack("<HHHxx", first, last, 0 if self.config.dry_run else size))
        if size:
            LOG.info("UDP packets to ports %d-%d with more than %d bytes of payload are %s",
                     first, last, size, "passed, dry-run" if self.config.dry_run else "dropped")

    def load_existing_bans(self) -> None:
        now_ns = time.monotonic_ns()
        for key, raw in self.blacklist.items(max_keys=self.config.max_scan_entries):
            (expires_ns,) = struct.unpack("<Q", raw)
            if expires_ns and expires_ns <= now_ns:
                self.blacklist.delete(key)
            else:
                self.known_bans[key] = expires_ns
        if self.known_bans:
            LOG.info("Loaded %d active bans from blacklist map", len(self.known_bans))

    def cleanup_expired_bans(self, now_ns: int) -> None:
        expired = [key for key, exp in self.known_bans.items() if exp and exp <= now_ns]
        for key in expired:
            self.blacklist.delete(key)
            self.forget_ban(key)
            LOG.info("UNBAN %s", self.key_to_ip(key))

    def forget_ban(self, key: bytes) -> None:
        self.known_bans.pop(key, None)
        self.ban_info.pop(key, None)

    def forget_removed_bans(self, now_ns: int) -> None:
        # xdp-bans deletes map entries behind our back. Keep the number of active
        # bans honest and let extend_ban_on_repeat=false ban such a source again.
        # Dry-run bans never reach the map.
        if self.config.dry_run or not self.known_bans or now_ns - self.last_ban_sync_ns < BAN_SYNC_NS:
            return
        self.last_ban_sync_ns = now_ns
        present = {key for key, _ in self.blacklist.items()}
        for key in [key for key in self.known_bans if key not in present]:
            self.forget_ban(key)
            LOG.info("UNBAN %s (removed manually)", self.key_to_ip(key))

    def is_whitelisted_ip_key(self, key: bytes) -> bool:
        ip = ipaddress.ip_address(self.key_to_ip(key))
        for entry in self.config.whitelist:
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                continue
            if ip in net:
                return True
        return False

    def ban(self, rate: Rate, reason: str, now_ns: int) -> bool:
        if self.is_whitelisted_ip_key(rate.key):
            return False

        expires_ns = 0 if self.config.ban_seconds == 0 else now_ns + self.config.ban_seconds * 1_000_000_000
        old_exp = self.known_bans.get(rate.key)
        if old_exp and old_exp > now_ns and not self.config.extend_ban_on_repeat:
            return False
        if old_exp and old_exp >= expires_ns:
            return False

        if not self.config.dry_run:
            try:
                self.blacklist.update(rate.key, struct.pack("<Q", expires_ns))
            except OSError as e:
                if e.errno == errno.E2BIG:
                    LOG.error(
                        "blacklist_map is full (%d entries); cannot ban %s. "
                        "Increase max_entries in the BPF program or lower ban_seconds.",
                        len(self.known_bans),
                        rate.ip,
                    )
                    return False
                raise
        if rate.key not in self.known_bans:
            self.ban_info[rate.key] = (time.time(), reason, round(rate.mbps, 3), round(rate.pps))
        self.known_bans[rate.key] = expires_ns

        until = "permanent" if expires_ns == 0 else f"{self.config.ban_seconds}s"
        prefix = "DRY-RUN BAN" if self.config.dry_run else "BAN"
        LOG.warning(
            "%s %s for %s: %.3f Mbps, %.0f pps, reason=%s",
            prefix,
            rate.ip,
            until,
            rate.mbps,
            rate.pps,
            reason,
        )
        return True

    def read_rates(self, elapsed_s: float) -> List[Rate]:
        current: Dict[bytes, Tuple[int, int]] = {}
        rates: List[Rate] = []
        for key, raw in self.stats.items(max_keys=self.config.max_scan_entries):
            bytes_total, packets_total = self.unpack_stats(raw)
            current[key] = (bytes_total, packets_total)
            prev = self.prev_ip.get(key)
            if prev is None:
                continue
            dbytes = max(0, bytes_total - prev[0])
            dpkts = max(0, packets_total - prev[1])
            if dbytes == 0 and dpkts == 0:
                continue
            mbps = (dbytes * 8.0) / 1_000_000.0 / elapsed_s
            pps = dpkts / elapsed_s
            rates.append(Rate(key=key, ip=self.key_to_ip(key), mbps=mbps, pps=pps, bytes_delta=dbytes, packets_delta=dpkts))
        self.prev_ip = current
        rates.sort(key=lambda r: (r.mbps, r.pps), reverse=True)
        return rates

    def read_total(self, stats_map: BpfMap) -> Tuple[int, int]:
        raw = stats_map.lookup(struct.pack("<I", 0))
        return (0, 0) if raw is None else self.unpack_stats(raw)

    @staticmethod
    def total_rate(cur: Tuple[int, int], prev: Optional[Tuple[int, int]], elapsed_s: float) -> Tuple[float, float]:
        if prev is None:
            return 0.0, 0.0
        dbytes = max(0, cur[0] - prev[0])
        dpkts = max(0, cur[1] - prev[1])
        return (dbytes * 8.0) / 1_000_000.0 / elapsed_s, dpkts / elapsed_s

    def read_global_rate(self, elapsed_s: float) -> Tuple[float, float]:
        cur, prev = self.read_total(self.global_stats), self.prev_global
        self.prev_global = cur
        return self.total_rate(cur, prev, elapsed_s)

    def read_dropped_rate(self, elapsed_s: float) -> Tuple[float, float]:
        if self.dropped_stats is None:
            return 0.0, 0.0
        cur, prev = self.read_total(self.dropped_stats), self.prev_dropped
        self.prev_dropped = cur
        return self.total_rate(cur, prev, elapsed_s)

    def read_oversize_rate(self, elapsed_s: float) -> Optional[Tuple[float, float]]:
        """The part of the dropped traffic stopped by udp_max_payload. None if the BPF
        program is older than this counter and has only the total."""
        raw = self.dropped_stats.lookup(struct.pack("<I", 1)) if self.dropped_stats is not None else None
        if raw is None:
            return None
        cur, prev = self.unpack_stats(raw), self.prev_oversize
        self.prev_oversize = cur
        return self.total_rate(cur, prev, elapsed_s)

    @staticmethod
    def over(value: float, limit: float) -> bool:
        return limit > 0 and value >= limit

    def rate_hits_direct_limit(self, r: Rate) -> bool:
        return self.over(r.mbps, self.config.per_ip_mbps_limit) or self.over(r.pps, self.config.per_ip_pps_limit)

    def rate_hits_smart_minimum(self, r: Rate) -> bool:
        return self.over(r.mbps, self.config.smart_ban_min_mbps) or self.over(r.pps, self.config.smart_ban_min_pps)

    def remove_monitor(self) -> None:
        if self.monitor_path is not None:
            try:
                self.monitor_path.unlink(missing_ok=True)
            except OSError as error:
                LOG.warning("Cannot remove monitor snapshot: %s", error)
            self.monitor_path = None

    def close_control(self, directory: Path = MONITOR_DIR) -> None:
        if self.control is not None:
            self.control.close()
            self.control = None
            (directory / (self.iface + ".sock")).unlink(missing_ok=True)

    def serve_requests(self, directory: Path = MONITOR_DIR) -> None:
        """Take requests of the monitoring group. Trouble here never stops a tick."""
        gid = self.config.monitor_gid if self.config.monitor_unban or self.config.monitor_config else None
        try:
            if gid != self.control_gid:
                self.close_control(directory)
                self.control_gid = None
            if gid is None:
                return
            if self.control is None:
                directory.mkdir(mode=0o755, exist_ok=True)
                path = directory / (self.iface + ".sock")
                path.unlink(missing_ok=True)
                control = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
                try:
                    control.bind(str(path))
                    os.chown(path, -1, gid)
                    os.chmod(path, 0o660)
                except OSError:
                    control.close()
                    raise
                self.control, self.control_gid = control, gid
            # Bounded, so that a flood of requests cannot hold up the limiter.
            for _ in range(64):
                try:
                    request = self.control.recv(1024)
                except BlockingIOError:
                    break
                # Saving waits for the disk, so at most one change of settings per tick.
                if self.handle_request(request):
                    break
            self.last_control_error = None
        except OSError as error:
            if self.last_control_error != error.errno:
                LOG.warning("Requests of the monitoring panel are unavailable: %s", error)
                self.last_control_error = error.errno

    def handle_request(self, request: bytes) -> bool:
        """Carry out one request. True if the config file was touched."""
        command, _, argument = request.decode("ascii", "replace").partition(" ")
        if command == "unban" and self.config.monitor_unban:
            self.handle_unban(argument)
        elif command == "pause" and self.config.monitor_config:
            self.handle_pause(argument)
        elif command == "set" and self.config.monitor_config:
            self.handle_settings(argument)
            return True
        return False

    def handle_unban(self, ip: str) -> None:
        if ip == "all":
            self.unban_all()
            return
        try:
            key = ipaddress.IPv4Address(ip).packed
        except ValueError:
            return
        if key in self.known_bans:
            self.blacklist.delete(key)
            self.forget_ban(key)
            LOG.info("UNBAN %s (requested by the monitoring panel)", ip)

    def unban_all(self) -> None:
        keys = list(self.known_bans)
        for key in keys:
            self.blacklist.delete(key)
            self.forget_ban(key)
        self.cleared = round(time.time(), 1), len(keys)
        # One line: a large attack leaves thousands of bans, each logged when it was made.
        LOG.warning("UNBAN all, %d addresses (requested by the monitoring panel)", len(keys))

    def handle_pause(self, argument: str) -> None:
        """Stop making new bans for some seconds, 0 = protect again. Active bans stay."""
        if not (argument.isascii() and argument.isdigit() and len(argument) <= 5):
            return
        seconds = int(argument)
        if seconds > MAX_PAUSE_SECONDS:
            return
        if seconds:
            self.pause_ends_ns = time.monotonic_ns() + seconds * 1_000_000_000
            self.pause_until = round(time.time() + seconds, 1)
            LOG.warning("PAUSED for %ds, no new bans (requested by the monitoring panel)", seconds)
        elif self.pause_ends_ns is not None:
            self.resume("requested by the monitoring panel")

    def resume(self, reason: str) -> None:
        self.pause_ends_ns = self.pause_until = None
        LOG.warning("RESUMED, bans are made again (%s)", reason)

    def paused(self, now_ns: int) -> bool:
        if self.pause_ends_ns is not None and now_ns >= self.pause_ends_ns:
            self.resume("the pause is over")
        return self.pause_ends_ns is not None

    def handle_settings(self, argument: str) -> None:
        try:
            changes = check_changes(json.loads(argument), vars(self.config))
            # Change the file, not our copy of it: it may hold keys unknown to this version.
            stored = json.loads(self.config_path.read_text(encoding="utf-8"))
            save_config(self.config_path, {**stored, **changes})
        except Exception as error:  # including whatever a half-edited file may cause
            LOG.warning("Settings from the monitoring panel rejected: %s: %s", type(error).__name__, error)
            return
        LOG.warning("Settings changed by the monitoring panel: %s", json.dumps(changes))
        # The file may have been replaced within the resolution of its mtime.
        self.config_mtime = None
        self.reload_config()

    def panel_settings(self) -> dict:
        shown = (*PANEL_LIMITS, "smart_ban_urgent_factor", "smart_global_enabled")
        return {key: getattr(self.config, key) for key in shown}

    def banned(self, now_ns: int, limit: int = 100) -> List[dict]:
        """The latest bans, newest first, for the snapshot."""
        now, result = time.time(), []
        for key, expires_ns in islice(reversed(self.known_bans.items()), limit):
            since, reason, mbps, pps = self.ban_info.get(key, (None,) * 4)
            result.append({"ip": self.key_to_ip(key), "since": since, "reason": reason, "mbps": mbps, "pps": pps,
                           "until": round(now + (expires_ns - now_ns) / 1e9, 1) if expires_ns else None})
        return result

    def banned_ips(self, limit: int = 10000) -> List[str]:
        """The addresses alone, enough to tell where a large attack comes from."""
        return [self.key_to_ip(key) for key in islice(reversed(self.known_bans), limit)]

    def export_monitor(self, elapsed_s: float, rates: List[Rate], bans_done: int,
                       passed: Tuple[float, float], dropped: Tuple[float, float],
                       oversize: Optional[Tuple[float, float]],
                       directory: Path = MONITOR_DIR) -> None:
        # Reuse the sorted scan. Never make a slow reader or a failed export
        # a prerequisite for applying bans.
        gid = self.config.monitor_gid
        if gid is None:
            self.remove_monitor()
            return
        try:
            snapshot = {
                "version": 1, "time": time.time(), "interval": self.config.interval_seconds,
                "elapsed": elapsed_s, "pass": passed,
                "drop": dropped if self.dropped_stats is not None else None,
                "drop_oversize": oversize,
                "dry_run": self.config.dry_run, "bans": len(self.known_bans),
                "banned": self.banned(time.monotonic_ns()), "banned_ips": self.banned_ips(),
                "unban": self.control is not None and self.config.monitor_unban, "cleared": self.cleared,
                "config": self.control is not None and self.config.monitor_config,
                "settings": self.panel_settings(), "limits": PANEL_LIMITS, "paused_until": self.pause_until,
                "new_bans": bans_done, "active_sources": len(rates),
                "scan_limited": len(self.prev_ip) >= self.config.max_scan_entries,
                "sources": {r.ip: [round(r.mbps, 6), round(r.pps, 2)] for r in rates[:128]},
                "tick_ms": (time.monotonic_ns() - self.prev_tick_ns) / 1e6,
            }
            directory.mkdir(mode=0o755, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=directory, delete=False) as out:
                temp = Path(out.name)
                try:
                    out.write(json.dumps(snapshot, separators=(",", ":")).encode())
                    out.flush()
                    os.fchown(out.fileno(), -1, gid)
                    os.fchmod(out.fileno(), 0o640)
                    target = directory / (self.iface + ".json")
                    os.replace(temp, target)
                    self.monitor_path = target
                finally:
                    temp.unlink(missing_ok=True)
            self.last_export_error = None
        except OSError as error:
            if self.last_export_error != error.errno:
                LOG.warning("Monitor export failed: %s", error)
                self.last_export_error = error.errno

    def tick(self) -> None:
        self.reload_config(force=False)
        now_ns = time.monotonic_ns()
        if self.prev_tick_ns is None:
            self.prev_tick_ns = now_ns
            self.read_global_rate(1.0)
            self.read_dropped_rate(1.0)
            self.read_oversize_rate(1.0)
            self.read_rates(1.0)
            return

        elapsed_s = max(0.001, (now_ns - self.prev_tick_ns) / 1_000_000_000.0)
        self.prev_tick_ns = now_ns

        self.cleanup_expired_bans(now_ns)
        self.forget_removed_bans(now_ns)
        self.serve_requests()
        paused = self.paused(now_ns)

        global_mbps, global_pps = self.read_global_rate(elapsed_s)
        dropped_mbps, dropped_pps = self.read_dropped_rate(elapsed_s)
        oversize = self.read_oversize_rate(elapsed_s)
        rates = self.read_rates(elapsed_s)

        candidates: Dict[bytes, Tuple[Rate, str]] = {}

        for r in rates:
            if self.rate_hits_direct_limit(r):
                candidates[r.key] = (r, "direct-per-ip")

        global_exceeded = False
        if self.config.smart_global_enabled:
            global_exceeded = self.over(global_mbps, self.config.global_mbps_limit) or self.over(global_pps, self.config.global_pps_limit)
            # Counted while the global gate is closed too, so a source that was
            # already noisy is banned as soon as the gate opens.
            noisy = [r for r in rates if self.rate_hits_smart_minimum(r)]
            self.smart_streak = {r.key: self.smart_streak.get(r.key, 0) + 1 for r in noisy}
            if global_exceeded:
                factor = self.config.smart_ban_urgent_factor
                urgent = (self.over(global_mbps, self.config.global_mbps_limit * factor)
                          or self.over(global_pps, self.config.global_pps_limit * factor))
                for r in noisy:
                    if urgent or self.smart_streak[r.key] >= self.config.smart_ban_min_ticks:
                        candidates.setdefault(r.key, (r, "smart-global"))

        ordered = sorted(candidates.values(), key=lambda x: (x[0].mbps, x[0].pps), reverse=True)
        bans_done = 0
        for r, reason in ordered:
            if paused or bans_done >= self.config.max_bans_per_tick:
                break
            if self.ban(r, reason, now_ns):
                bans_done += 1

        self.export_monitor(elapsed_s, rates, bans_done, (global_mbps, global_pps),
                            (dropped_mbps, dropped_pps), oversize)

        # Idle = the limiter has nothing to do: nobody banned, nobody worth banning,
        # nothing dropped, global gate not crossed. The moment any of that changes we fall back to the
        # normal interval, and since the last summary is then long overdue, the first
        # tick of an event logs immediately.
        # dry_run opts out: it exists to watch the numbers while picking thresholds,
        # and until those are set the limiter is idle by definition.
        idle = not global_exceeded and not candidates and not self.known_bans and not dropped_pps
        slow_mode = self.config.idle_summary_log_interval_seconds > 0 and not self.config.dry_run
        summary_interval = self.config.summary_log_interval_seconds
        if idle and slow_mode:
            summary_interval = self.config.idle_summary_log_interval_seconds

        if now_ns - self.last_summary_ns >= summary_interval * 1_000_000_000:
            self.last_summary_ns = now_ns
            top = ", ".join(f"{r.ip}={r.mbps:.2f}Mbps/{r.pps:.0f}pps" for r in rates[: self.config.log_top_n])
            dropped = "n/a" if self.dropped_stats is None else f"{dropped_mbps:.3f}Mbps/{dropped_pps:.0f}pps"
            # The iface is in the syslog identifier (xdp-rate-limit@<iface>), not repeated here.
            LOG.info(
                "global=%.3fMbps/%.0fpps dropped=%s smart_exceeded=%s active_bans=%d top=[%s]",
                global_mbps,
                global_pps,
                dropped,
                global_exceeded,
                len(self.known_bans),
                top,
            )

    def run(self) -> None:
        LOG.info("Daemon started for iface=%s pin_dir=%s", self.iface, self.pin_dir)
        while not self.stop:
            try:
                self.tick()
            except Exception:
                LOG.exception("tick failed")
            time.sleep(self.config.interval_seconds)
        self.remove_monitor()
        self.close_control()
        LOG.info("Daemon stopped")

    def request_stop(self, *_args: object) -> None:
        self.stop = True


def under_journald() -> bool:
    # systemd sets JOURNAL_STREAM to "<dev>:<ino>" of the stream it handed us;
    # it only means "journald owns our log" if stderr is that same stream.
    spec = os.environ.get("JOURNAL_STREAM")
    if not spec:
        return False
    try:
        dev, ino = spec.split(":", 1)
        st = os.fstat(sys.stderr.fileno())
        return st.st_dev == int(dev) and st.st_ino == int(ino)
    except (ValueError, OSError):
        return False


def configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    # journald timestamps every line itself, so asctime would print the time twice.
    fmt = "%(levelname)s %(message)s" if under_journald() else "%(asctime)s %(levelname)s %(message)s"
    logging.basicConfig(level=level, format=fmt)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Smart XDP rate-limit daemon")
    p.add_argument("iface", help="network interface name, e.g. eth0")
    p.add_argument("--config", default="/etc/xdp-rate-limit/config.json", help="path to config.json")
    p.add_argument("--pin-dir", default=None, help="BPF pin dir; default /sys/fs/bpf/xdp-rate-limit/<iface>")
    p.add_argument("--verbose", action="store_true")
    return p.parse_args()


def active_bans(blacklist: BpfMap, now_ns: int) -> Dict[str, Optional[int]]:
    """Banned addresses with the seconds left, None for a permanent ban."""
    result: Dict[str, Optional[int]] = {}
    for key, raw in blacklist.items():
        (expires_ns,) = struct.unpack("<Q", raw)
        if not expires_ns:
            result[socket.inet_ntoa(key)] = None
        elif expires_ns > now_ns:
            result[socket.inet_ntoa(key)] = (expires_ns - now_ns) // 1_000_000_000
    return result


def bans_main(argv: List[str], base: Path = PIN_BASE) -> int:
    p = argparse.ArgumentParser(prog="xdp-bans", description="List active bans of the XDP filter or remove them")
    p.add_argument("-i", "--iface", help="only this interface; default: every filtered one")
    commands = p.add_subparsers(dest="command")
    commands.add_parser("list", help="list active bans (default)")
    remove = commands.add_parser("remove", help="remove the ban of the given addresses")
    remove.add_argument("ip", nargs="*", type=ipaddress.IPv4Address)
    remove.add_argument("--all", action="store_true", help="remove every ban")
    args = p.parse_args(argv)
    if args.command == "remove" and bool(args.ip) == args.all:
        p.error("give the addresses to remove or --all")
    if os.geteuid() != 0:
        print("Run as root: sudo xdp-bans", file=sys.stderr)
        return 1

    maps = [path for path in sorted(base.glob("*/blacklist_map")) if args.iface in (None, path.parent.name)]
    if not maps:
        print("The filter is not running" + (f" on {args.iface}" if args.iface else ""), file=sys.stderr)
        return 1
    wanted = {str(ip) for ip in args.ip} if args.command == "remove" else set()
    found = set()
    for path in maps:
        iface, blacklist = path.parent.name, BpfMap(path, 4, 8)
        try:
            bans = active_bans(blacklist, time.monotonic_ns())
            if args.command == "remove":
                for ip in bans if args.all else sorted(wanted & bans.keys()):
                    blacklist.delete(socket.inet_aton(ip))
                    print(f"{iface}: removed the ban of {ip}")
            else:
                for ip, left in sorted(bans.items(), key=lambda ban: (ban[1] is None, ban[1])):
                    until = "permanent" if left is None else f"{left // 60}m {left % 60:02}s left"
                    print(f"{iface:<10} {ip:<15}  {until}")
            found |= bans.keys()
        finally:
            blacklist.close()
    missing = sorted(wanted - found)
    for ip in missing:
        print(f"{ip} is not banned", file=sys.stderr)
    if not found and not missing:
        print("No active bans")
    return 1 if missing else 0


def main() -> int:
    if Path(sys.argv[0]).name == "xdp-bans":
        return bans_main(sys.argv[1:])
    args = parse_args()
    configure_logging(args.verbose)

    if os.geteuid() != 0:
        print("This daemon must run as root.", file=sys.stderr)
        return 1

    pin_dir = Path(args.pin_dir) if args.pin_dir else PIN_BASE / args.iface
    daemon = XdpRateDaemon(args.iface, Path(args.config), pin_dir)
    signal.signal(signal.SIGTERM, daemon.request_stop)
    signal.signal(signal.SIGINT, daemon.request_stop)
    daemon.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
