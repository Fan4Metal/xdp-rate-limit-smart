"""Merge new defaults once, retaining explicit settings including null."""
from dataclasses import asdict
import ipaddress
import json
from pathlib import Path
import sys

from .xdp_rate_daemon import Config, save_config


def configure(path, template, ssh_ip=""):
    if path.exists():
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

    save_config(path, settings)
    return True


if __name__ == "__main__":
    target = Path("/etc/xdp-rate-limit/config.json")
    changed = configure(target, Path("etc/config.json"), sys.argv[1])
    print("Updated" if changed else "Keeping", target)
    gid = Config.from_json(target).monitor_gid
    print("Monitor export:", "disabled (monitor_gid is null)" if gid is None else f"group {gid} (check group membership)")
