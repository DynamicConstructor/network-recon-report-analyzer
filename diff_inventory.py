"""Compare two existing authorized Nmap XML snapshots without scanning a network."""
import argparse
import json
from pathlib import Path
from analyze_nmap import analyze


def normalize(report):
    if not isinstance(report, dict) or not isinstance(report.get("hosts"), list):
        raise ValueError("Expected an inventory report with hosts")
    indexed = {}
    for host in report["hosts"]:
        address = host.get("address")
        if not isinstance(address, str) or not address:
            raise ValueError("Every host needs a nonempty address")
        if address in indexed:
            raise ValueError(f"Duplicate host address: {address}")
        services = set()
        for service in host.get("open_services", []):
            protocol, port, name = service["protocol"], service["port"], service["service"]
            if protocol not in {"tcp", "udp"} or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError("Invalid service protocol or port")
            services.add((protocol, port, str(name)))
        indexed[address] = services
    return indexed


def compare(before, after):
    older, newer = normalize(before), normalize(after)
    changes = []
    for address in sorted(older.keys() | newer.keys()):
        added = sorted(newer.get(address, set()) - older.get(address, set()))
        removed = sorted(older.get(address, set()) - newer.get(address, set()))
        state = "new host" if address not in older else "removed host" if address not in newer else "existing host"
        if not added and not removed and state == "existing host":
            continue
        changes.append({"address": address, "state": state,
                        "added_services": [dict(protocol=p, port=port, service=name) for p, port, name in added],
                        "removed_services": [dict(protocol=p, port=port, service=name) for p, port, name in removed]})
    return {"old_hosts": len(older), "new_hosts": len(newer), "changed_hosts": len(changes),
            "changes": changes,
            "disclaimer": "Inventory delta only; port changes do not establish exploitable vulnerabilities."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        result = json.dumps(compare(analyze(args.before), analyze(args.after)), indent=2) + "\n"
        if args.output:
            args.output.write_text(result, encoding="utf-8")
        else:
            print(result, end="")
    except (ValueError, OSError, KeyError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
