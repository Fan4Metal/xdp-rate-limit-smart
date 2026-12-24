"""Merge new defaults once, retaining explicit settings including null."""
from dataclasses import asdict
import ipaddress
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

from .xdp_rate_daemon import Config


def configure(path, template, ssh_ip=""):
    path = path.resolve()
    existing = path.exists()
    if existing:
        Config.from_json(path)
        original = json.loads(path.read_text(encoding="utf-8"))
        # Preserve the effective policy even if the packaged example changes.
        settings = {**asdict(Config()), **original}
        if settings.keys() == original.keys():
            return False
    else:
        settings = json.loads(template.read_text(encoding="utf-8"))
        if ssh_ip:
            try:
                address = str(ipaddress.IPv4Address(ssh_ip))
            except ValueError:
                address = None
            if address and address not in settings["whitelist"]:
                settings["whitelist"].append(address)
                print("Added current SSH client to whitelist:", address)

    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            json.dump(settings, out, indent=2)
            out.write("\n")
            out.flush()
            Config.from_json(tmp)
            if existing:
                info = path.stat()
                os.fchown(out.fileno(), info.st_uid, info.st_gid)
                os.fchmod(out.fileno(), stat.S_IMODE(info.st_mode))
            os.fsync(out.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    return True


if __name__ == "__main__":
    target = Path("/etc/xdp-rate-limit/config.json")
    changed = configure(target, Path("etc/config.json"), sys.argv[1])
    print("Updated" if changed else "Keeping", target)
    gid = Config.from_json(target).monitor_gid
    print("Monitor export:", "disabled (monitor_gid is null)" if gid is None else f"group {gid} (check group membership)")
