"""Build scan reports and save them as JSON."""

import json

from . import __version__


def build_report(target, ip, ports_scanned, results, elapsed, started,
                 udp_results=None):
    """Turn raw scan results into a plain dictionary we can save."""
    open_ports = [
        {"port": port, "banner": banner}
        for port, state, banner in results
        if state == "open"
    ]
    counts = {"open": 0, "closed": 0, "filtered": 0}
    for _, state, _ in results:
        counts[state] += 1

    report = {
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

    # UDP results are kept apart from the TCP ones, so a UDP port 53 is
    # never mixed up with a TCP port 53 (and old reports still load)
    if udp_results is not None:
        udp_counts = {"open": 0, "closed": 0, "filtered": 0, "open|filtered": 0}
        for _, state, _ in udp_results:
            udp_counts[state] += 1
        report["udp_ports_scanned"] = len(udp_results)
        report["udp_counts"] = udp_counts
        report["open_udp"] = [
            {"port": port, "banner": banner}
            for port, state, banner in udp_results
            if state == "open"
        ]
    return report


def save_report(report, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
