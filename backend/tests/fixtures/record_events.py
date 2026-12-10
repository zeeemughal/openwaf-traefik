# SPDX-License-Identifier: Apache-2.0
"""Turn audit log entries recorded by tests/e2e/record-fixtures.sh into tests/fixtures/events.json.

Each request carries a marker (fx-<attack>-<site>); the expected label and category come from the table below,
not from the classifier. Addresses are replaced with documentation addresses.
Usage: python3 record_events.py AUDIT_LOG OUTPUT_JSON
"""

import ipaddress
import json
import re
import sys

EXPECTED = {  # marker -> (action, category)
    "sqli": "SQL injection",
    "xss": "XSS",
    "lfi": "Local file inclusion",
    "rfi": "Remote file inclusion",
    "rce": "Remote code execution",
    "scanner": "Scanner",
    "access": "Access rule",
    "sqliform": "SQL injection",  # form body
    "sqlijson": "SQL injection",  # JSON body
    "sqlinested": "SQL injection",  # nested JSON body
}
CLIENT, SERVER = "203.0.113.7", "192.0.2.10"
DOCUMENTATION = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def _sanitise(text: str) -> str:
    """Every IPv4 address that is not a documentation address becomes CLIENT (the recording host's real address
    can appear in headers and rule messages)."""

    def replace(match: re.Match[str]) -> str:
        try:
            address = ipaddress.ip_address(match.group(0))
        except ValueError:
            return match.group(0)
        return match.group(0) if any(address in n for n in DOCUMENTATION) else CLIENT

    return IPV4_RE.sub(replace, text)


def main(audit_log: str, output: str) -> int:
    events = []
    with open(audit_log, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(_sanitise(line))
            found = re.search(r"fx[-=](\w+)-(block|monitor)", entry.get("request", {}).get("request_line", ""))
            if not found:
                continue
            attack, site = found.groups()
            entry["transaction"]["remote_address"] = CLIENT
            entry["transaction"]["local_address"] = SERVER
            entry["audit_data"].pop("stopwatch", None)
            action = "blocked" if site == "block" else "monitored"
            events.append({"expect_action": action, "expect_category": EXPECTED[attack], "entry": entry})
    with open(output, "w", encoding="utf-8") as f:
        json.dump(events, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"{len(events)} events written to {output}")
    return 0 if events else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
