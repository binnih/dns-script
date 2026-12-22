#!/usr/bin/env python3
"""Run the tool's checks against real public domains and look for the right answer.

Needs the network, so it is not part of the unit tests. A failed check is tried
once more, since one lost packet is not a bug.

Run with:  python3 live_checks.py
"""

import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HEADERS = ("Received: from mx.example.net (mx.example.net [8.8.4.4]) by mx.example.com\n"
           "Subject: Íslenska\n")

# (arguments, text that must be in the output, text for stdin). example.com is
# IANA's; zonetransfer.me is run for testing zone transfers. No port scan:
# neither is ours to scan.
CHECKS = [
    (["example.com"], ["IPv4 address", "v=spf1 -all"], None),
    (["example.com", "-r", "A", "--json"], ['"ttl"'], None),
    # dns.google is always 8.8.8.8 and 8.8.4.4; example.org can share example.com's addresses.
    (["--compare", "example.com", "dns.google", "-r", "A", "SRV"],
     ["Differences in: A", "1 type(s) identical"], None),
    (["example.com", "-r", "A", "--whois"], ["Registrar", "Expires"], None),
    (["nominet.uk", "-r", "A", "--whois"], ["Registrar", "dns1.nominetdns.uk"], None),
    (["example.com", "-r", "A", "--mail-audit"], ["hard fail", "p=reject"], None),
    (["example.com", "-r", "A", "--http"], ["final=200"], None),
    (["example.com", "-r", "A", "--ssl"], ["Certificate is trusted"], None),
    (["example.com", "-r", "A", "--cert-chain"], ["chain validates successfully"], None),
    (["example.com", "-r", "A", "--rbl"], ["blacklists that answered"], None),
    (["example.com", "-r", "A", "--cdn"], ["Cloudflare"], None),
    (["example.com", "-r", "A", "--mx-ports"], ["Null MX"], None),
    (["example.com", "-r", "A", "--subdomains"], ["www.example.com"], None),
    (["example.com", "-r", "A", "--dns-timing"], ["Auth:", " ms"], None),
    (["example.com", "-r", "A", "--propagation"], ["Auth:", "✔"], None),
    (["example.com", "-r", "A", "--dnssec"], ["chain of trust validated"], None),
    (["example.com", "-r", "A", "--ipv6"], ["AAAA record(s) found"], None),
    (["dns.google", "-r", "A", "--rdns"], ["Forward-confirmed"], None),
    (["google.com", "-r", "A", "--caa"], ["pki.goog"], None),
    (["example.com", "-r", "A", "--summary"], ["BULK SUMMARY", "reject"], None),
    (["zonetransfer.me", "-r", "NS", "--axfr"], ["ZONE TRANSFER SUCCEEDED"], None),
    (["example.com", "-r", "A", "--zone-file", "{zone}"], ["OWNED", "trusted certificate"], None),
    (["--mail-headers"], ["Íslenska", "Originating IP: 8.8.4.4"], HEADERS),
]


def run(args, stdin):
    """(exit code, everything printed) of one run of the tool.

    The time limit, twice for every check, must fit in live.yml's timeout-minutes.
    """
    try:
        done = subprocess.run([sys.executable, os.path.join(HERE, "dns_lookup.py"), *args],
                              input=(stdin or "").encode(), stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=20)
    except subprocess.TimeoutExpired as e:
        return None, f"no answer in {e.timeout} seconds"
    return done.returncode, done.stdout.decode("utf-8", errors="replace")


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        zone = os.path.join(tmp, "zone.txt")
        with open(zone, "w", encoding="utf-8") as f:
            f.write("www.example.com. 300 IN A 192.0.2.1\n")
        for args, wanted, stdin in CHECKS:
            args = [a.format(zone=zone) if a == "{zone}" else a for a in args]
            for _ in range(2):
                code, out = run(args, stdin)
                missing = [w for w in wanted if w not in out]
                good = code == 0 and not missing and "Traceback" not in out
                if good:
                    break
            print("ok  " if good else "FAIL", " ".join(args), flush=True)
            if not good:
                failed += 1
                print(f"     exit {code}, missing {missing}\n{out}", flush=True)
    print(f"{len(CHECKS) - failed} of {len(CHECKS)} live checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
