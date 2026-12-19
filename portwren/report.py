"""Build scan reports and save them as JSON."""

import json

from . import __version__


def build_report(target, ip, ports_scanned, results, elapsed, started):
    """Turn raw scan results into a plain dictionary we can save."""
    open_ports = [
        {"port": port, "banner": banner}
        for port, state, banner in results
        if state == "open"
    ]
    counts = {"open": 0, "closed": 0, "filtered": 0}
    for _, state, _ in results:
        counts[state] += 1

    return {
        "tool": "portwren",
        "version": __version__,
        "target": target,
        "ip": ip,
        "started": started,
        "seconds": round(elapsed, 2),
        "ports_scanned": ports_scanned,
        "counts": counts,
        "open": open_ports,
    }


def save_report(report, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
