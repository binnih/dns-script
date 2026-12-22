#!/usr/bin/env python3
"""
dns_lookup.py - Comprehensive DNS lookup tool.

Usage:
  python3 dns_lookup.py example.com [--all-checks] [--output FILE]
  python3 dns_lookup.py -f domains.txt [--summary] [--hide-empty]
  python3 dns_lookup.py --compare domain-a.com domain-b.com
  python3 dns_lookup.py --watch 30 example.com
  python3 dns_lookup.py --mail-headers
  python3 dns_lookup.py --init-config

Run with --help for the full list of options.
"""

import sys
import argparse
import json
import socket
import string
import re
import urllib.request
import urllib.error
import ssl
import time
import threading
import secrets
import ipaddress
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import Counter
from functools import lru_cache
from itertools import dropwhile, takewhile
from types import SimpleNamespace
from urllib.parse import urljoin, urlparse, quote
import os
import configparser

# ── Dependency check ──────────────────────────────────────────────────────────

try:
    import dns.resolver
    import dns.reversename
    import dns.exception
    import dns.query
    import dns.zone
    import dns.flags
    import dns.rdatatype
    import dns.message
except ImportError:
    print("Missing dependency: dnspython")
    print("Install with: pip3 install dnspython")
    sys.exit(1)

WHOIS_AVAILABLE = False
try:
    import whois as pywhois
    WHOIS_AVAILABLE = True
except ImportError:
    pass

# ── Colors ────────────────────────────────────────────────────────────────────

class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"

def no_color():
    for attr in vars(C):
        if not attr.startswith("_"):
            setattr(C, attr, "")

# ── Record types ──────────────────────────────────────────────────────────────

ALL_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR",
             "SRV", "CAA", "DNSKEY", "DS", "TLSA", "NAPTR", "SSHFP"]

DESCRIPTIONS = {
    "A":      "IPv4 address",
    "AAAA":   "IPv6 address",
    "MX":     "Mail exchange",
    "NS":     "Name servers",
    "TXT":    "Text / SPF / DKIM / DMARC",
    "CNAME":  "Canonical name alias",
    "SOA":    "Start of authority",
    "PTR":    "Reverse DNS pointer",
    "SRV":    "Service locator",
    "CAA":    "Cert Authority Authorization",
    "DNSKEY": "DNSSEC public key",
    "DS":     "DNSSEC delegation signer",
    "TLSA":   "TLS cert association (DANE)",
    "NAPTR":  "Naming auth pointer (VoIP)",
    "SSHFP":  "SSH fingerprint",
}

PROPAGATION_RESOLVERS = [
    ("Cloudflare",   "1.1.1.1"),
    ("Google",       "8.8.8.8"),
    ("Quad9",        "9.9.9.9"),
    ("OpenDNS",      "208.67.222.222"),
    ("Comodo",       "8.26.56.26"),
    ("Level3",       "209.244.0.3"),
]

# Common RBLs to check. zen already covers Spamhaus SBL, XBL (which now
# includes CBL) and PBL, so those are not listed separately.
RBL_LISTS = [
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "b.barracudacentral.org",
    "dnsbl-1.uceprotect.net",
]

def networks(text):
    return [ipaddress.ip_network(n) for n in text.split()]


# CDN/hosting fingerprints: (name, field, pattern). "a" takes IP networks, the
# rest (and Google) a regex; "ptr" is the reverse DNS name of the first A record.
CDN_SIGNATURES = [
    ("Cloudflare",      "ns",    r"\.cloudflare\.com$"),
    # https://www.cloudflare.com/ips-v4/
    ("Cloudflare",      "a",     networks("""
        173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22
        141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20
        197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13
        104.24.0.0/14 172.64.0.0/13 131.0.72.0/22""")),
    ("AWS CloudFront",  "cname", r"\.cloudfront\.net$"),
    # CloudFront has some 180 networks that keep changing; its reverse DNS does not.
    ("AWS CloudFront",  "ptr",   r"\.cloudfront\.net$"),
    ("AWS",             "ns",    r"\.awsdns-"),
    ("Azure",           "ns",    r"\.azure-dns\."),
    ("Azure CDN",       "cname", r"\.(azureedge\.net|azurefd\.net)$"),
    ("Fastly",          "cname", r"\.fastly\.net$"),
    # https://api.fastly.com/public-ip-list
    ("Fastly",          "a",     networks("""
        23.235.32.0/20 43.249.72.0/22 90.98.0.0/17 90.98.128.0/18
        103.244.50.0/24 103.245.222.0/23 103.245.224.0/24 104.156.80.0/20
        140.248.64.0/18 140.248.128.0/17 146.75.0.0/17 151.101.0.0/16
        157.52.64.0/18 167.82.0.0/17 167.82.128.0/20 167.82.160.0/20
        167.82.224.0/20 172.111.64.0/18 185.31.16.0/22 199.27.72.0/21
        199.232.0.0/16""")),
    ("Akamai",          "cname", r"\.(akamaiedge\.net|akamaicd\.net|akamai\.net|edgesuite\.net|edgekey\.net)$"),
    ("Akamai",          "ptr",   r"\.akamaitechnologies\.com$"),
    ("Google Cloud",    "ns",    r"\.googledomains\.com$"),
    ("Google Cloud",    "a",     r"^(34\.49\.|34\.50\.|34\.8[0-9]\.|34\.9[0-9]\.|34\.1[0-1][0-9]\.|34\.12[0-7]\.)"),
    ("Google Cloud",    "ptr",   r"\.bc\.googleusercontent\.com$"),
    ("Vercel",          "cname", r"\.(vercel\.app|vercel-dns(-\d+)?\.com)$"),
    # Registered to Vercel (whois, 2026-12-18); it publishes no list.
    ("Vercel",          "a",     networks("76.76.21.0/24 66.33.60.0/24 64.239.109.0/24 64.239.123.0/24")),
    ("Netlify",         "cname", r"\.netlify\.app$"),
    ("GitHub Pages",    "cname", r"\.github\.io$"),
    ("Bunny CDN",       "cname", r"\.b-cdn\.net$"),
    ("StackPath",       "cname", r"\.stackpathcdn\.com$"),
    # The rest of 208.109.0.0/16 is ordinary GoDaddy hosting.
    ("Sucuri",          "a",     networks("192.124.249.0/24 192.88.134.0/23 185.93.228.0/22 "
                                          "66.248.200.0/22 208.109.0.0/22")),
]

# Common subdomains to probe
COMMON_SUBDOMAINS = [
    "www", "mail", "smtp", "pop", "pop3", "imap",
    "ftp", "sftp", "ssh", "vpn", "remote", "rdp",
    "api", "dev", "staging", "test", "beta", "demo",
    "admin", "portal", "dashboard", "panel", "cpanel", "whm", "plesk",
    "ns1", "ns2", "ns3", "ns4",
    "mx", "mx1", "mx2",
    "webmail", "autodiscover", "autoconfig",
    "shop", "store", "blog", "forum", "wiki",
    "git", "gitlab", "jenkins", "jira", "confluence",
    "monitor", "nagios", "grafana", "kibana",
    "cdn", "static", "assets", "media", "img",
    "app", "mobile", "m",
]

# ── Record formatting ─────────────────────────────────────────────────────────

def format_record(rtype, rdata):
    if rtype == "MX":
        return f"[prio {rdata.preference:>5}]  {rdata.exchange}"
    if rtype == "SOA":
        return (f"mname={rdata.mname}  rname={rdata.rname}  "
                f"serial={rdata.serial}  refresh={rdata.refresh}  "
                f"retry={rdata.retry}  expire={rdata.expire}  "
                f"minimum={rdata.minimum}")
    if rtype == "SRV":
        return f"[prio {rdata.priority} w {rdata.weight}]  {rdata.target}:{rdata.port}"
    if rtype == "CAA":
        return f"[flags {rdata.flags}]  {rdata.tag.decode()} = {printable(rdata.value.decode(errors='replace'))}"
    if rtype == "TXT":
        return decode_txt(rdata)
    return str(rdata)


def structure_record(rtype, rdata):
    """Return a record's parts as a dict, for JSON output.

    format_record renders records for a terminal — padded, labelled, meant to
    be read. Consumers of --json need the parts themselves, so compound types
    get typed fields here and the display string is kept separate. Types with
    nothing to decompose keep the single "value" key they have always had.
    """
    if rtype == "MX":
        return {"preference": rdata.preference,
                "exchange": str(rdata.exchange).rstrip(".")}
    if rtype == "SOA":
        return {"mname": str(rdata.mname).rstrip("."),
                "rname": str(rdata.rname).rstrip("."),
                "serial": rdata.serial, "refresh": rdata.refresh,
                "retry": rdata.retry, "expire": rdata.expire,
                "minimum": rdata.minimum}
    if rtype == "SRV":
        return {"priority": rdata.priority, "weight": rdata.weight,
                "port": rdata.port, "target": str(rdata.target).rstrip(".")}
    if rtype == "CAA":
        return {"flags": rdata.flags, "tag": rdata.tag.decode(),
                "value": printable(rdata.value.decode(errors="replace"))}
    if rtype == "TXT":
        return {"value": decode_txt(rdata)}
    return {"value": str(rdata)}


def lookup(domain, rtype, resolver):
    """Return (ttl, display_string, fields_dict) for each record."""
    answers = resolver.resolve(domain, rtype)
    return [(answers.rrset.ttl, format_record(rtype, r), structure_record(rtype, r))
            for r in answers]


def printable(text):
    """Replace control characters (tab aside) in text someone else wrote.

    Escape codes in a record or certificate could clear the screen or fake
    output in the terminal, and a newline could fake a whole line.
    """
    return re.sub(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]", "\ufffd", str(text))


def decode_txt(rdata):
    """Join all strings in a TXT record into a single string.

    Records over 255 bytes are split into several strings, which concatenate
    with no separator (RFC 7208 §3.3, RFC 6376 §3.6.2.2). Joining with a space
    instead would splice one into the middle of a long DKIM key or an SPF
    mechanism that happens to straddle the boundary.
    """
    return printable("".join(
        p.decode(errors="replace") if isinstance(p, bytes) else p
        for p in rdata.strings
    ))


def resolve_ips(domain, resolver, rtype="A"):
    """IP strings for a domain; [] when it has none. A failed lookup raises:
    a timeout says nothing about whether the record exists."""
    try:
        return [str(r) for r in resolver.resolve(domain, rtype)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []


def a_records(domain, resolver):
    """The A records for a check that needs them, or [] after printing why not."""
    try:
        ips = resolve_ips(domain, resolver)
    except Exception as e:
        print(f"  {warn(f'A record lookup failed, not checked: {e}')}")
        return []
    if not ips:
        print(f"  {info('No A records — nothing to check')}")
    return ips


def resolve_ns(domain, resolver):
    """Nameservers of the zone named domain; [] when domain is not a zone.

    The resolver follows a CNAME, so the NS of an alias are those of its
    target's zone and say nothing about domain. A failed lookup raises.
    """
    try:
        answers = resolver.resolve(domain, "NS")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    if answers.canonical_name != answers.qname:
        return []
    return [str(r.target).rstrip(".") for r in answers]


def zone_of(domain, resolver):
    """The zone domain sits in (cmu.edu for www.cmu.edu). A failed lookup raises.

    NS, DS and DNSKEY exist only at the top of a zone, so a subdomain must be
    checked there.
    """
    return str(dns.resolver.zone_for_name(domain, resolver=resolver)).rstrip(".")


def is_spf(txt):
    """RFC 7208 §4.5: v=spf1 (any case) then a space or the end of the record."""
    return re.match(r"v=spf1(\s|$)", txt, re.IGNORECASE) is not None


def is_dmarc(txt):
    """RFC 7489 §6.3-6.4: v=DMARC1 first, in exactly that case; spaces may surround "="."""
    return re.match(r"[vV]\s*=\s*DMARC1\s*(;|$)", txt) is not None


def parse_tags(txt):
    """"v=DMARC1; p = none" → {"v": "DMARC1", "p": "none"}; the first of a repeated tag wins."""
    tags = {}
    for part in txt.split(";"):
        key, sep, val = part.partition("=")
        if sep:
            tags.setdefault(key.strip().lower(), val.strip())
    return tags


def reverse_ip(ip):
    """Reverse an IPv4 address for PTR / RBL lookups: 1.2.3.4 → 4.3.2.1."""
    return ".".join(reversed(ip.split(".")))


# ── Pretty printer ────────────────────────────────────────────────────────────

def display_name(domain):
    """xn--sland-ysa.is → "ísland.is (xn--sland-ysa.is)"; plain names unchanged.

    A mistyped xn-- name is not detectable here: "xn--invalid" is well-formed
    punycode for a string of rare Han characters, exactly as "xn--fiqs8s" is
    for 中国, and it round-trips. So the decoded form can be meaningless, and
    the ASCII name is always printed beside it for that reason.
    """
    try:
        native = domain.encode("ascii").decode("idna")
    except UnicodeError:
        return domain
    return f"{native} ({domain})" if native != domain else domain


def print_domain_header(domain, index=None, total=None):
    name = display_name(domain)
    label = f"  {name}  "
    if index is not None:
        label = f"  [{index}/{total}] {name}  "
    width = max(len(label) + 4, 60)
    bar = "─" * width
    print(f"\n{C.BOLD}{C.CYAN}┌{bar}┐{C.RESET}")
    pad = width - len(label)
    lpad = pad // 2
    rpad = pad - lpad
    print(f"{C.BOLD}{C.CYAN}│{' ' * lpad}{C.WHITE}{label}{C.CYAN}{' ' * rpad}│{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}└{bar}┘{C.RESET}")


def print_section_header(title, color=None):
    color = color or C.YELLOW
    pad = max(1, 50 - len(title))
    print(f"\n  {C.BOLD}{color}── {title} {'─' * pad}{C.RESET}")


def print_section(rtype, records):
    desc = DESCRIPTIONS.get(rtype, "")
    print(f"\n  {C.BOLD}{C.YELLOW}{rtype:<8}{C.DIM}{C.WHITE}  {desc}{C.RESET}")
    print(f"  {C.DIM}{'─' * 56}{C.RESET}")
    for ttl, val, _fields in records:
        ttl_str = f"{C.DIM}[TTL {ttl:>6}]{C.RESET}"
        print(f"  {ttl_str}  {C.GREEN}{val}{C.RESET}")


def print_no_record(rtype):
    desc = DESCRIPTIONS.get(rtype, "")
    print(f"\n  {C.DIM}{rtype:<8}  {desc}  —  no record{C.RESET}")


def print_error(rtype, err):
    print(f"\n  {C.RED}{rtype:<8}  ERROR: {err}{C.RESET}")


def ok(msg):   return f"{C.GREEN}✔  {msg}{C.RESET}"
def warn(msg): return f"{C.YELLOW}⚠  {msg}{C.RESET}"
def fail(msg): return f"{C.RED}✘  {msg}{C.RESET}"
def info(msg): return f"{C.BLUE}ℹ  {msg}{C.RESET}"


def print_findings(findings):
    """Print a list of (level, message) tuples using ok/warn/fail/info ("unknown" warns)."""
    dispatch = {"ok": ok, "warn": warn, "unknown": warn, "fail": fail, "info": info}
    for level, msg in findings:
        print(f"  {dispatch.get(level, info)(msg)}")


# ── Core DNS lookup ───────────────────────────────────────────────────────────

class Pool(ThreadPoolExecutor):
    """A thread pool whose "with" block does not wait for running lookups after
    Ctrl+C: with a dead resolver that took over a minute."""
    def __exit__(self, exc_type, *_):
        self.shutdown(wait=exc_type is None)


def query_domain(domain, types, resolver):
    def query_one(rtype):
        try:
            return {"status": "ok", "records": lookup(domain, rtype, resolver)}
        except dns.resolver.NXDOMAIN as e:
            # NXDOMAIN behind an alias is about the target: the name itself exists.
            target = dangling_cname_target(e)
            msg = f"alias (CNAME) to {target}, which does not resolve" if target else ""
            return {"status": "nxdomain", "msg": msg}
        except dns.resolver.NoAnswer:
            return {"status": "noanswer"}
        except dns.resolver.NoNameservers:
            return {"status": "error", "msg": "No nameservers available"}
        except dns.exception.Timeout:
            return {"status": "error", "msg": "Query timed out"}
        except Exception as e:
            return {"status": "error", "msg": str(e)}

    # All types at once: a dead resolver then costs one timeout, not 15.
    # map() keeps the results in the order the types were asked for.
    with Pool(max_workers=max(1, len(types))) as ex:
        return dict(zip(types, ex.map(query_one, types)))


def display_results(domain, results, hide_empty=False):
    dangling = next((d["msg"] for d in results.values()
                     if d["status"] == "nxdomain" and d.get("msg")), None)
    if dangling:
        print(f"\n  {C.RED}{domain} is an {dangling}{C.RESET}")
    for rtype, data in results.items():
        status = data["status"]
        if status == "ok":
            print_section(rtype, data["records"])
        elif status == "noanswer":
            if not hide_empty:
                print_no_record(rtype)
        elif status == "nxdomain":
            if dangling:
                continue
            print(f"\n  {C.RED}NXDOMAIN — domain does not exist{C.RESET}")
            break
        else:
            print_error(rtype, data.get("msg", "unknown error"))
    private = private_nameservers(results)
    if private:
        print(f"\n  {warn(f'Nameserver {private[0]} has a private name: your resolver may serve an internal copy of this zone (split-horizon DNS)')}")
        print(f"    Records the public sees may differ; compare with --resolver 1.1.1.1")


PRIVATE_SUFFIXES = (".local", ".lan", ".internal", ".home.arpa", ".localdomain", ".corp", ".home")


def private_nameservers(results):
    """NS names that only resolve inside a private network."""
    ns = results.get("NS", {})
    names = [r[1].rstrip(".").lower() for r in ns.get("records", [])] if ns.get("status") == "ok" else []
    return [n for n in names if n.endswith(PRIVATE_SUFFIXES)]


# ── WHOIS ─────────────────────────────────────────────────────────────────────

def rdap_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "dns-lookup-tool/1.0"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


@lru_cache(maxsize=None)
def rdap_servers():
    """{TLD: base URL of its registry's RDAP server}, from IANA's list."""
    services = rdap_json("https://data.iana.org/rdap/dns.json")["services"]
    return {tld: urls[0] for tlds, urls in services for tld in tlds}


class NotRegistered(Exception):
    """The registry answered that it has no such domain."""


def rdap_lookup(domain):
    """Ask the registry over RDAP, the successor of WHOIS (RFC 9083).

    Returns a record with python-whois's field names, or None when the TLD has
    no RDAP server. Raises NotRegistered when the registry does not know domain.
    """
    server = rdap_servers().get(domain.rsplit(".", 1)[-1])
    if not server:
        return None
    try:
        found = rdap_json(f"{server.rstrip('/')}/domain/{quote(domain, safe='')}")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise NotRegistered(domain)
        raise
    events = {e.get("eventAction"): e.get("eventDate") for e in found.get("events", [])}

    def date(action):
        try:
            return datetime.fromisoformat(events.get(action))
        except (TypeError, ValueError):
            return events.get(action)

    return SimpleNamespace(
        registrar=next((field[3] for e in found.get("entities", []) if "registrar" in e.get("roles", [])
                        for field in e.get("vcardArray", [None, []])[1] if field[0] == "fn"), None),
        creation_date=date("registration"), updated_date=date("last changed"),
        expiration_date=date("expiration"), status=found.get("status"),
        name_servers=[n["ldhName"].rstrip(".") for n in found.get("nameservers", []) if n.get("ldhName")])


def whois_record(domain):
    """(record, None), or (None, why there is none). Asks RDAP when WHOIS gives no data."""
    problem = "No WHOIS data — the registry has no WHOIS server, or it could not be reached"
    try:
        w = pywhois.whois(domain)
        # python-whois can hand back a failed connection as an empty record.
        if any((w.registrar, w.creation_date, w.updated_date, w.expiration_date, w.status, w.name_servers)):
            return w, None
    except Exception as e:
        problem = f"WHOIS failed: {printable(e)}"
    name = pywhois.extract_domain(domain)  # www.example.co.uk is registered as example.co.uk
    if "." not in name:  # python-whois does not know this TLD: a new one, or any in punycode
        name = ".".join(domain.split(".")[-2:])
    try:
        w = rdap_lookup(name)
    except NotRegistered:
        # ox.ac.uk and www.nhs.uk get this too, and both work.
        return None, f"RDAP has no record of {name}: not registered, a subdomain, or run by another registry"
    except Exception as e:
        return None, f"{problem}; RDAP failed: {printable(e)}"
    if w:
        print(f"  {C.DIM}WHOIS gave no data; this is from RDAP, its successor{C.RESET}")
    return w, problem


def do_whois(domain):
    print_section_header("WHOIS", C.MAGENTA)
    if not WHOIS_AVAILABLE:
        print(f"  {warn('python-whois not installed — run: pip3 install python-whois')}")
        return
    try:
        w, problem = whois_record(domain)
        if not w:
            print(f"  {fail(problem)}")
            return

        def fmt_date(d):
            if d is None: return "—"
            if isinstance(d, list): d = d[0]
            return d.strftime("%Y-%m-%d") if hasattr(d, "strftime") else str(d)

        registrar   = w.registrar or "—"
        created     = fmt_date(w.creation_date)
        updated     = fmt_date(w.updated_date)
        expires     = fmt_date(w.expiration_date)
        status      = w.status or "—"
        nameservers = w.name_servers or []
        if isinstance(nameservers, str):
            # python-whois gives a lone value bare, and .eu's as one text: names, an empty line, DNSSEC keys.
            nameservers = takewhile(str.strip, nameservers.splitlines())

        exp_color = C.GREEN
        try:
            exp_dt = w.expiration_date
            if isinstance(exp_dt, list): exp_dt = exp_dt[0]
            # python-whois may return zone-aware dates; a naive now() can't subtract them.
            days_left = (exp_dt - datetime.now(exp_dt.tzinfo)).days
            if days_left < 30:   exp_color = C.RED
            elif days_left < 90: exp_color = C.YELLOW
            expires = f"{expires}  ({days_left} days)"
        except Exception:
            pass

        print(f"  {C.DIM}Registrar   :{C.RESET}  {printable(registrar)}")
        print(f"  {C.DIM}Created     :{C.RESET}  {printable(created)}")
        print(f"  {C.DIM}Updated     :{C.RESET}  {printable(updated)}")
        print(f"  {C.DIM}Expires     :{C.RESET}  {exp_color}{printable(expires)}{C.RESET}")
        statuses = status if isinstance(status, list) else [status]
        for s in statuses[:3]:
            print(f"  {C.DIM}Status      :{C.RESET}  {printable(s)}")
        for ns in sorted(set(str(n).strip().lower() for n in nameservers)):
            print(f"  {C.DIM}Nameserver  :{C.RESET}  {printable(ns)}")
    except Exception as e:
        print(f"  {fail(f'WHOIS failed: {printable(e)}')}")


# ── Mail audit: SPF / DKIM / DMARC ───────────────────────────────────────────

SPF_ALL = re.compile(r"(?:^|\s)([+~?-]?)all(?:\s|$)", re.IGNORECASE)
# Each of these costs a DNS lookup, bare or with a value ("a", "mx:h", "a/24").
SPF_LOOKUP = re.compile(r"(?:^|\s)(?:[+~?-]?(?:include|a|mx|ptr|exists)(?=[:/\s]|$)|redirect=)",
                        re.IGNORECASE)
SPF_NESTED = re.compile(r"(?:^|\s)(?:[+~?-]?include:|redirect=)(\S+)", re.IGNORECASE)


def spf_records(name, resolver):
    """The SPF records of name; [] when it has none. A failed lookup raises."""
    try:
        return [t for t in map(decode_txt, resolver.resolve(name, "TXT")) if is_spf(t)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []


def spf_follow_redirect(txt, resolver):
    """The record whose "all" decides: redirect= hands over to its target when
    there is no "all" (RFC 7208 §6.1). Returns (record, target name or None,
    None), or (None, target, finding) when the target cannot be judged."""
    target = None
    for _ in range(11):  # this record and the 10 lookups RFC 7208 §4.6.4 allows
        m = re.search(r"\sredirect=(\S+)", txt, re.IGNORECASE)
        if SPF_ALL.search(txt) or not m:
            return txt, target, None
        target = m.group(1)
        if "%" in target:
            return None, target, ("unknown", f"Redirect target {target} depends on each mail, so its policy is not judged")
        try:
            records = spf_records(target, resolver)
        except Exception as e:
            return None, target, ("unknown", f"Redirect target {target} could not be read, so the policy is unknown: {e}")
        if len(records) != 1:
            return None, target, ("fail", f"Redirect target {target} has {len(records)} SPF records, must be exactly one — receivers may reject the whole record")
        txt = records[0]
    return None, target, ("fail", "more than 10 redirects in a row — receivers reject the whole record")


def spf_lookup_count(txt, resolver=None):
    """(DNS lookups, records not read, names without SPF) to evaluate an SPF record in full.

    Lookups inside included records count towards the limit of 10 as well
    (RFC 7208 §4.6.4). Without a resolver only txt itself is counted.
    Stops past 50, so records that include each other in a circle end too.
    """
    total, unread, missing, queue = 0, 0, [], [txt]
    while queue:
        rec = queue.pop(0)
        end = SPF_ALL.search(rec)
        if end:  # receivers ignore what follows "all", and redirect= anywhere next to it
            rec = re.sub(r"\sredirect=\S+", "", rec[:end.start()], flags=re.IGNORECASE)
        total += len(SPF_LOOKUP.findall(rec))
        if resolver is None or total > 50:
            break
        for target in SPF_NESTED.findall(rec):
            if "%" in target:
                continue  # a macro depends on the mail
            try:
                nested = spf_records(target, resolver)
            except Exception:
                unread += 1
                continue
            queue += nested
            if not nested and target not in missing:
                missing.append(target)
    return total, unread, missing


def parse_spf(txt, resolver=None):
    findings = []
    policy, target, problem = spf_follow_redirect(txt, resolver) if resolver else (txt, None, None)
    via = f" (from redirect target {target})" if target else ""
    m = SPF_ALL.search(policy or "")
    q = (m.group(1) or "+") if m else None  # a bare 'all' means '+all'
    if problem:
        findings.append(problem)
    elif q == "+":
        findings.append(("fail", f"'+all' allows ANY server to send — no SPF protection{via}"))
    elif q == "~":
        findings.append(("warn", f"'~all' softfail — servers may still accept spoofed mail{via}"))
    elif q == "-":
        findings.append(("ok",   f"'-all' hard fail — only listed servers may send{via}"))
    elif q == "?":
        findings.append(("warn", f"'?all' neutral — no guidance, treat as no SPF{via}"))
    elif re.search(r"\bredirect=", policy, re.IGNORECASE):
        # Without a resolver the target cannot be read; the record is complete.
        findings.append(("ok", "redirect= stands in for 'all' — the policy comes from the redirect target"))
    else:
        findings.append(("warn", f"No 'all' mechanism — incomplete SPF record{via}"))

    for inc in re.findall(r"include:(\S+)", txt):
        findings.append(("info", f"Includes: {inc}"))
    for r in re.findall(r"redirect=(\S+)", txt):
        findings.append(("info", f"Redirects to: {r}"))

    lc, unread, missing = spf_lookup_count(txt, resolver)
    for name in missing:  # RFC 7208 §5.2 and §6.1: PermError
        if problem and name == target:
            continue  # said above
        findings.append(("fail", f"Includes {name}, which has no SPF record — receivers may reject the whole record"))
    if lc > 10:
        findings.append(("warn", f"~{lc} DNS lookups, included records counted — SPF limit is 10, may cause PermError"))
    if unread:
        findings.append(("warn", f"{unread} included record(s) could not be read — the real lookup count may be higher"))
    return findings


def dmarc_lookup(domain, resolver):
    """Return (records, source): the v=DMARC1 TXT strings that govern domain.

    With no record of its own, receivers use the organisational domain's
    record (RFC 7489 §6.6.3), and then source is that domain.
    shortcut: the zone apex stands in for the organisational domain, which
    RFC 7489 takes from the Public Suffix List. They differ for delegated
    subzones and for shared hosting suffixes: user.netlify.app falls back to
    netlify.app here, while RFC 7489 receivers see no policy (DMARCbis's tree
    walk does fall back). Output marks every inherited policy so it can be judged.
    Lookup errors other than "no such record" propagate.
    """
    def get(name):
        try:
            answers = resolver.resolve(f"_dmarc.{name}", "TXT")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        return [t for t in (decode_txt(r) for r in answers) if is_dmarc(t)]

    records = get(domain)
    if records:
        return records, domain
    zone = zone_of(domain, resolver)
    if zone != domain:
        parent = get(zone)
        if parent:
            return parent, zone
    return [], domain


def dmarc_policy(txt, inherited=False):
    """(tag, policy) that applies: sp= when inherited by a subdomain, else p=."""
    tags = parse_tags(txt)
    if inherited and tags.get("sp"):
        return "sp", tags["sp"].lower()
    return "p", (tags.get("p") or "").lower() or None


def parse_dmarc(txt, inherited=False):
    findings = []
    tag, policy = dmarc_policy(txt, inherited)
    if policy == "none":
        findings.append(("warn", f"{tag}=none — monitoring only, no enforcement"))
    elif policy == "quarantine":
        findings.append(("ok",   f"{tag}=quarantine — failing mail goes to spam"))
    elif policy == "reject":
        findings.append(("ok",   f"{tag}=reject — failing mail is rejected"))
    else:
        findings.append(("warn", f"Unknown or missing policy: {policy}"))

    tags = parse_tags(txt)
    if tags.get("sp"):
        findings.append(("info", f"Subdomain policy: sp={tags['sp']}"))

    pct = tags.get("pct", "")
    if re.fullmatch(r"[0-9]+", pct) and int(pct) < 100:
        findings.append(("warn", f"pct={pct} — policy only applied to {pct}% of mail"))

    if tags.get("rua"):
        findings.append(("info", f"Aggregate reports → {tags['rua']}"))
    else:
        findings.append(("warn", "No rua= tag — not receiving aggregate reports"))
    return findings


COMMON_DKIM_SELECTORS = [
    "default", "google", "k1", "k2", "k3", "mail", "mx",
    "selector1", "selector2", "dkim", "smtp", "email",
    "proofpoint", "mimecast", "s1", "s2",
    "cf2024-1",                                     # Cloudflare
    "fm1", "fm2", "fm3", "mesmtp",                  # Fastmail
    "pm", "mandrill", "krs", "mailjet",             # Postmark / Mandrill / Mailgun / Mailjet
    "zmail", "zoho",                                # Zoho
    "protonmail", "protonmail2", "protonmail3",     # Proton
    "hs1", "hs2",                                   # HubSpot
    "sig1",                                         # iCloud custom domain
    "s1024", "s2048",                               # Yahoo / AOL
    "mte1", "mte2",                                 # Mailchimp Transactional
    "brevo1", "brevo2",                             # Brevo
    "ctct1", "ctct2",                               # Constant Contact
    "zendesk1", "zendesk2",                         # Zendesk
    "sf1", "sf2",                                   # Salesforce
    "kl", "kl2",                                    # Klaviyo
    "key1", "key2", "dkim1", "mail1", "selector",   # common hand-picked names
]


# How many selectors the summary table probes per domain. Guessing the whole
# list costs ~60 DNS queries a domain, and a few hundred domains then hammer the
# resolver hard enough to get rate-limited — which shows up as "?" and reads as
# the domain's fault. The summary only needs one word, and "?" already means
# "unknown", so it stops here; --mail-audit still probes every selector.
QUICK_DKIM_SELECTORS = 25


def date_dkim_selectors(year=None):
    """Selectors named after the key's rotation year ("2025", "dkim2025").

    Kept out of COMMON_DKIM_SELECTORS because they move with the calendar:
    the current year and the two before it cover a normal rotation cycle.
    """
    if year is None:
        year = time.localtime().tm_year
    years = range(year, year - 3, -1)
    return [f"{y}" for y in years] + [f"dkim{y}" for y in years]

# (substring to match in MX targets or SPF record, provider name, selectors)
PROVIDER_DKIM_HINTS = [
    ("mx.cloudflare.net",      "Cloudflare Email Routing", ["cf2024-1"]),
    ("google.com",             "Google Workspace",         ["google"]),
    ("protection.outlook.com", "Microsoft 365",            ["selector1", "selector2"]),
    ("mx.microsoft",           "Microsoft 365",            ["selector1", "selector2"]),
    ("onmicrosoft.com",        "Microsoft 365",            ["selector1", "selector2"]),
    ("messagingengine.com",    "Fastmail",                 ["fm1", "fm2", "fm3", "mesmtp"]),
    ("zoho",                   "Zoho Mail",                ["zmail", "zoho"]),
    ("sendgrid.net",           "SendGrid",                 ["s1", "s2"]),
    ("mailgun",                "Mailgun",                  ["smtp", "mx", "k1", "krs"]),
    ("mandrillapp",            "Mandrill",                 ["mandrill", "mte1", "mte2"]),
    ("mcsv.net",               "Mailchimp",                ["k1", "k2", "k3", "mte1", "mte2"]),
    ("mtasv.net",              "Postmark",                 ["pm"]),
    ("pphosted.com",           "Proofpoint",               ["proofpoint"]),
    ("mimecast",               "Mimecast",                 ["mimecast"]),
    ("proton",                 "Proton Mail",              ["protonmail", "protonmail2", "protonmail3"]),
    ("hubspot",                "HubSpot",                  ["hs1", "hs2"]),
    ("icloud.com",             "iCloud Mail",              ["sig1"]),
    ("mailjet",                "Mailjet",                  ["mailjet"]),
    ("sendinblue",             "Brevo/Sendinblue",         ["mail", "brevo1", "brevo2"]),
    ("brevo",                  "Brevo",                    ["mail", "brevo1", "brevo2"]),
    ("yahoodns.net",           "Yahoo Mail",               ["s1024", "s2048"]),
    ("constantcontact",        "Constant Contact",         ["ctct1", "ctct2"]),
    ("zendesk.com",            "Zendesk",                  ["zendesk1", "zendesk2"]),
    ("salesforce.com",         "Salesforce",               ["sf1", "sf2"]),
    ("amazonses",              "Amazon SES (random selectors — cannot guess)", []),
]


def dkim_provider_hints(domain, resolver, spf_txt=None):
    """Inspect MX targets + SPF record; return (provider_names, selectors).

    spf_txt lets a caller that already fetched the SPF record hand it over
    instead of paying for the same TXT lookup twice.
    """
    haystack = []
    try:
        for r in resolver.resolve(domain, "MX"):
            haystack.append(str(r.exchange).lower())
    except Exception:
        pass
    if spf_txt:
        haystack.append(spf_txt.lower())
    else:
        try:
            haystack += [t.lower() for t in spf_records(domain, resolver)]
        except Exception:
            pass

    blob = " ".join(haystack)
    providers, selectors = [], []
    for pattern, name, sels in PROVIDER_DKIM_HINTS:
        if pattern in blob:
            # A provider can match on several patterns — Microsoft 365 fronts
            # both protection.outlook.com and the newer *.mx.microsoft — so
            # name it once however many of them hit.
            if name not in providers:
                providers.append(name)
            selectors.extend(s for s in sels if s not in selectors)
    return providers, selectors


def classify_dkim_txt(txt):
    """Classify a TXT record found under _domainkey.

    Returns "ok", "revoked" (empty p= tag, RFC 6376 §3.6.1), "malformed", or
    None when the record is not a DKIM key record at all. Matching is on parsed
    tags rather than substrings, so an unrelated record (a wildcard TXT, say)
    that happens to contain "p=" is not mistaken for a key.
    """
    tags = parse_tags(txt)
    version = tags.get("v")
    if version and version.upper() != "DKIM1":
        return None
    if "p" not in tags:
        return "malformed" if version else None
    # tags[] values are already stripped, so an empty p= is a revoked key.
    return "ok" if tags["p"] else "revoked"


def dangling_cname_target(exc):
    """Return the CNAME target when a lookup died partway along a CNAME chain.

    A selector whose CNAME is published but whose target does not resolve is a
    different problem from a selector that was never set up. In Microsoft 365 it
    is the usual one: the tenant's selector1/selector2 CNAMEs get created in DNS
    but DKIM signing is never enabled for the domain, so nothing is published
    behind them. The failed response already carries the CNAME, so recovering it
    costs no extra query.
    """
    try:
        responses = exc.responses().values()
    except Exception:
        return None
    for resp in responses:
        for rrset in resp.answer:
            if rrset.rdtype == dns.rdatatype.CNAME and len(rrset):
                return str(rrset[0].target).rstrip(".")
    return None


def _probe_dkim_selector(sel, domain, resolver, stop=None):
    """Probe one selector.

    Returns (sel, txt, status) on a hit, (sel, target, "dangling") when the
    selector's CNAME leads nowhere, (sel, None, "error") when the lookup itself
    failed, or None when the name does not exist. Keeping those apart stops a
    resolver timeout — or a half-finished setup — from reading as "no DKIM".
    """
    if stop is not None and stop.is_set():
        return None
    try:
        answers = resolver.resolve(f"{sel}._domainkey.{domain}", "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as e:
        target = dangling_cname_target(e)
        return (sel, target, "dangling") if target else None
    except Exception:
        return (sel, None, "error")

    for r in answers:
        txt = decode_txt(r)
        status = classify_dkim_txt(txt)
        if status:
            return (sel, txt, status)
    return None


def dkim_namespace_state(domain, resolver):
    """Say whether anything at all is published under _domainkey.<domain>.

    Selectors cannot be listed, but their parent can be tested: under RFC 8020
    a name with records below it exists even when it holds none itself, so
    _domainkey.<domain> answers NOERROR/NODATA when any selector is published
    and NXDOMAIN when none is. That turns "no guessed selector matched" into
    either "keys exist under a selector we did not guess" or "nothing there".

    Only "present" is conclusive. Some authoritative servers break RFC 8020 and
    answer NXDOMAIN for a name that exists only because of the records below
    it — AWS Route 53 does this for python.org, whose google._domainkey key
    resolves while _domainkey.python.org is NXDOMAIN — so "absent" means
    "probably nothing published", never "DKIM is missing".

    Returns "present", "absent", or "unknown". A random sibling name is asked
    as a control: a wildcard, or a server that answers NOERROR for everything,
    makes the control exist too, and then the answer proves nothing.
    """
    def exists(name):
        try:
            resolver.resolve(name, "TXT")
        except dns.resolver.NoAnswer:
            pass
        except dns.resolver.NXDOMAIN as e:
            # A CNAME that leads nowhere still means the name was published.
            return dangling_cname_target(e) is not None
        return True

    try:
        if not exists(f"_domainkey.{domain}"):
            return "absent"
        control = f"_nx-{secrets.token_hex(6)}.{domain}"
        return "unknown" if exists(control) else "present"
    except Exception:
        return "unknown"


def check_dkim(domain, resolver, extra_selectors=None, quick=False, spf_txt=None):
    """Probe DKIM selectors in parallel.

    Selector priority: user-supplied > provider-derived (from MX/SPF) > common
    list. Note that selectors cannot be enumerated via DNS, so an empty result
    is inconclusive, not proof that DKIM is absent.

    Args:
        extra_selectors: additional selectors to probe first.
        quick: stop at the first hit, and probe only the most likely
            QUICK_DKIM_SELECTORS names (used by the summary table).
    Returns:
        (found, probed_selectors, providers, errors, wildcard) where found is a
        list of (selector, txt, status), errors counts selectors whose lookup
        failed, and wildcard is (txt, status) when *._domainkey answers for any
        selector at all, else None. Selectors that only echo the wildcard are
        left out of found: they are the wildcard, not keys of their own.
    """
    providers, provider_sels = dkim_provider_hints(domain, resolver, spf_txt)

    selectors = []
    for group in ((extra_selectors or []), provider_sels, COMMON_DKIM_SELECTORS,
                  date_dkim_selectors()):
        for s in group:
            if s and s not in selectors:
                selectors.append(s)
    if quick:
        selectors = selectors[:QUICK_DKIM_SELECTORS]

    found, errors = [], 0
    stop = threading.Event()
    ex = ThreadPoolExecutor(max_workers=min(len(selectors), 10))
    try:
        futures = [ex.submit(_probe_dkim_selector, s, domain, resolver, stop)
                   for s in selectors]
        for fut in futures:  # in priority order, so every run gives the same result
            result = fut.result()
            if not result:
                continue
            status = result[2]
            if status == "error":
                errors += 1
                continue
            found.append(result)
            if quick and status == "ok":
                # Only a real key ends the search — a revoked or dangling
                # selector is worth reporting but the domain may still have a
                # working one. Queued probes see the event and exit without
                # querying; the handful already in flight finish on their own.
                stop.set()
                break
    finally:
        ex.shutdown(wait=False)

    wildcard = dkim_wildcard(domain, resolver) if found else None
    if wildcard:
        found = [f for f in found if (f[1], f[2]) != wildcard]
    return found, selectors, providers, errors, wildcard


def dkim_wildcard(domain, resolver):
    """Return (txt, status) if a made-up selector resolves, else None.

    A *._domainkey wildcard answers every probe with the same record —
    commonly an empty p= key, published to say the domain sends no mail
    (M3AAWG's advice for parked domains) — which would otherwise be reported
    once per probed selector. A failed lookup returns None, leaving the hits
    unmerged rather than guessing.
    """
    result = _probe_dkim_selector(f"_nx-{secrets.token_hex(6)}", domain, resolver)
    if not result or result[2] == "error":
        return None
    return (result[1], result[2])


def do_mail_audit(domain, resolver, dkim_selector=None):
    print_section_header("MAIL AUDIT  (SPF / DKIM / DMARC)", C.MAGENTA)

    # SPF
    print(f"\n  {C.BOLD}SPF{C.RESET}")
    spf_txts, spf_error = [], None
    try:
        spf_txts = spf_records(domain, resolver)
    except Exception as e:
        spf_error = e  # a timeout says nothing about whether SPF exists

    spf_findings = parse_spf(spf_txts[0], resolver) if len(spf_txts) == 1 else []
    if spf_error:
        print(f"  {warn(f'SPF lookup failed: {spf_error}')}")
    elif not spf_txts:
        print(f"  {fail('No SPF record found')}")
    elif len(spf_txts) > 1:
        print(f"  {fail(f'{len(spf_txts)} SPF records found — must be exactly one')}")
        for r in spf_txts:
            print(f"  {C.DIM}  {r}{C.RESET}")
    else:
        print(f"  {C.DIM}  {spf_txts[0]}{C.RESET}")
        print_findings(spf_findings)

    # Mail deliverability score
    spf_levels = {l for l, _ in spf_findings}
    spf_score  = 1 if "ok" in spf_levels and "fail" not in spf_levels else 0
    dmarc_score = 0
    dkim_score  = 0

    # DMARC
    print(f"\n  {C.BOLD}DMARC{C.RESET}")
    dmarc_error = False
    try:
        dmarc_records, source = dmarc_lookup(domain, resolver)
        inherited = source != domain
        if inherited:
            print(f"  {info(f'No record at _dmarc.{domain} — receivers apply the policy of {source}')}")
            print(f"  {C.DIM}  Except where {source} is a shared hosting domain (netlify.app,"
                  f" blogspot.com…): older receivers then see no policy at all{C.RESET}")
        if not dmarc_records:
            print(f"  {fail(f'No DMARC record at _dmarc.{domain}')}")
        elif len(dmarc_records) > 1:
            # RFC 7489 §6.6.3: more than one record means the set is ignored.
            print(f"  {fail(f'{len(dmarc_records)} DMARC records found — the set is ignored, must be exactly one')}")
            for txt in dmarc_records:
                print(f"  {C.DIM}  {txt}{C.RESET}")
        else:
            txt = dmarc_records[0]
            print(f"  {C.DIM}  {txt}{C.RESET}")
            findings = parse_dmarc(txt, inherited)
            print_findings(findings)
            if any(l == "ok" for l, _ in findings):
                dmarc_score = 1
    except Exception as e:
        dmarc_error = True
        print(f"  {fail(f'DMARC lookup failed: {e}')}")

    # DKIM
    extra = [dkim_selector] if dkim_selector else None
    dkim_found, probed, providers, dkim_errors, dkim_wild = check_dkim(
        domain, resolver, extra_selectors=extra,
        spf_txt=spf_txts[0] if len(spf_txts) == 1 else None)
    print(f"\n  {C.BOLD}DKIM  ({len(probed)} selectors probed){C.RESET}")
    if providers:
        print(f"  {C.DIM}  Provider hints (MX/SPF): {', '.join(providers)}{C.RESET}")
    dkim_ns = None if dkim_found or dkim_wild else dkim_namespace_state(domain, resolver)
    if dkim_wild:
        wtxt, wstatus = dkim_wild
        name = f"*._domainkey.{domain}"
        if wstatus == "revoked":
            print(f"  {fail(f'Wildcard {name} returns an empty (revoked) key for every selector')}")
            print(f"  {C.DIM}  The usual way to say a domain sends no mail: any signature claiming it fails."
                  f" Fine for a parked domain, wrong for one that sends.{C.RESET}")
        elif wstatus == "ok":
            dkim_score = 1
            print(f"  {warn(f'Wildcard {name} returns the same key for every selector')}")
            print(f"  {C.DIM}  Signatures verify whatever selector they name; selectors below are only"
                  f" those with a key of their own.{C.RESET}")
        elif wstatus == "dangling":
            print(f"  {fail(f'Wildcard {name} is a CNAME to {wtxt}, which does not resolve')}")
        else:
            print(f"  {warn(f'Wildcard {name} returns v=DKIM1 with no p= tag for every selector')}")
        if wstatus != "dangling":
            display = wtxt if len(wtxt) < 100 else wtxt[:97] + "..."
            print(f"  {C.DIM}  {display}{C.RESET}")
    if dkim_ns == "absent":
        print(f"  {warn(f'No DKIM key found in {len(probed)} probed selectors, and _domainkey.{domain} is NXDOMAIN')}")
        print(f"  {C.DIM}  Probably nothing is published, but some DNS hosts (AWS Route 53, for one) answer NXDOMAIN"
              f" there even when selectors exist; use --dkim-selector SELECTOR if known{C.RESET}")
    elif dkim_ns == "present":
        print(f"  {warn(f'Records exist under _domainkey.{domain}, but none of the {len(probed)} probed selectors match')}")
        print(f"  {C.DIM}  DKIM is probably set up under a selector that cannot be guessed; find it in the s= tag of a"
              f" DKIM-Signature header and pass --dkim-selector SELECTOR{C.RESET}")
    elif not dkim_found and not dkim_wild:
        print(f"  {warn(f'No DKIM key found in {len(probed)} probed selectors — inconclusive')}")
        print(f"  {C.DIM}  Selectors cannot be enumerated via DNS; use --dkim-selector SELECTOR if known{C.RESET}")
    else:
        for sel, txt, status in dkim_found:
            if status == "ok":
                dkim_score = 1
                print(f"  {ok(f'selector={sel}')}")
            elif status == "revoked":
                print(f"  {fail(f'selector={sel} — empty p= tag, key is revoked')}")
            elif status == "dangling":
                print(f"  {fail(f'selector={sel} — CNAME to {txt}, which does not resolve')}")
                print(f"  {C.DIM}  The CNAME is published but has no key behind it. In Microsoft 365"
                      f" this usually means DKIM was never enabled for the domain.{C.RESET}")
                continue
            else:
                print(f"  {warn(f'selector={sel} — v=DKIM1 but no p= tag')}")
            display = txt if len(txt) < 100 else txt[:97] + "..."
            print(f"  {C.DIM}  {display}{C.RESET}")
    if dkim_errors:
        print(f"  {C.DIM}  {dkim_errors} selector lookup(s) failed (timeout / SERVFAIL){C.RESET}")

    # Deliverability score. A failed lookup is unknown, not a zero.
    unknown = [name for name, failed in (("SPF", spf_error or "unknown" in spf_levels), ("DMARC", dmarc_error),
                                         ("DKIM", probed and dkim_errors == len(probed))) if failed]
    if unknown:
        print(f"\n  {warn('Deliverability score incomplete — could not check ' + ', '.join(unknown))}")
        return
    score = spf_score + dmarc_score + dkim_score
    score_colors = [C.RED, C.RED, C.YELLOW, C.GREEN]
    labels       = ["Poor", "Weak", "Fair", "Good"]
    sc = score_colors[score]
    lb = labels[score]
    print(f"\n  {C.BOLD}Deliverability score:{C.RESET}  {sc}{C.BOLD}{score}/3  {lb}{C.RESET}")
    if not dkim_found and not dkim_wild:
        print(f"  {C.DIM}  DKIM counted as 0 — no selector matched, which is inconclusive"
              f" rather than proof DKIM is absent{C.RESET}")


# ── Zone transfer (AXFR) ──────────────────────────────────────────────────────

def do_axfr(domain, resolver):
    """Try AXFR on every nameserver address; return the first zone transferred, or None."""
    print_section_header("ZONE TRANSFER (AXFR)", C.MAGENTA)
    try:
        ns_list = resolve_ns(domain, resolver)
        zone = domain if ns_list else zone_of(domain, resolver)
    except Exception as e:
        print(f"  {warn(f'NS lookup failed, not tested: {e}')}")
        return None
    if not ns_list:
        if zone != domain:
            # A transfer moves a whole zone; a name inside one has none of its own.
            print(f"  {info(f'{domain} is inside zone {zone} — run --axfr {zone} to test its transfer')}")
        else:
            print(f"  {fail('No NS records found')}")
        return None

    zone = None
    any_success = False
    untested = 0
    for ns in ns_list:
        # One failed lookup must not stop the test of the other kind's addresses.
        ns_ips, lookup_failed = [], False
        for rtype in ("A", "AAAA"):
            try:
                ns_ips += resolve_ips(ns, resolver, rtype)
            except Exception as e:
                lookup_failed = True
                print(f"  {warn(f'{ns}: {rtype} lookup failed, those addresses not tested: {e}')}")
        if not ns_ips:
            untested += 1
            if not lookup_failed:
                print(f"  {warn(f'{ns}: could not test — no A or AAAA record')}")
            continue
        # Every address, not just the first: AXFR open on the second IP of a
        # multi-homed nameserver is just as open, and testing one address only
        # reported the domain as safe. Costs one more query per extra IP.
        refused = 0
        opened = False
        for ip in ns_ips:
            where = ns if len(ns_ips) == 1 else f"{ns} [{ip}]"
            try:
                # timeout is per message: without lifetime a slow server keeps this going for ever.
                z = dns.zone.from_xfr(dns.query.xfr(ip, domain, timeout=10, lifetime=30))
            except (dns.exception.FormError, dns.query.TransferError, ConnectionResetError):
                # The server answered and said no (Route 53 does it by resetting TCP).
                refused += 1
                continue
            except Exception as e:
                err = str(e)
                if "refused" in err.lower():
                    refused += 1
                else:
                    print(f"  {warn(f'{where}: could not test — {err}')}")
                continue
            print(f"  {C.YELLOW}{C.BOLD}?  ZONE TRANSFER SUCCEEDED on {where} — is this host meant to be allowed?{C.RESET}")
            opened = True
            if zone is not None:
                continue  # the records were printed for the first open address
            zone = z
            names = sorted(z.nodes.keys())
            for name in names[:50]:
                for rdataset in z[name].rdatasets:
                    rtype = dns.rdatatype.to_text(rdataset.rdtype)
                    for rdata in rdataset:
                        value = rdata.to_text(origin=z.origin, relativize=False)
                        print(f"  {C.YELLOW}  {name.derelativize(z.origin)}  {rdataset.ttl}  {rtype}  {value}{C.RESET}")
            if len(names) > 50:
                print(f"  {C.DIM}  ... and {len(names) - 50} more names{C.RESET}")
        if opened:
            any_success = True
        elif refused == len(ns_ips) and not lookup_failed:
            print(f"  {ok(f'AXFR refused by {ns}')}")
        else:
            # One address answered neither way, so this nameserver is untested:
            # a refusal from its other IPs says nothing about that one.
            untested += 1

    if any_success:
        return zone
    if untested:
        print(f"  {warn(f'Could not test {untested} of {len(ns_list)} nameservers — result incomplete')}")
    else:
        print(f"  {ok('Zone transfer blocked on all nameservers — good')}")
    return None


# ── HTTP / HTTPS check ────────────────────────────────────────────────────────

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """HTTP handler that does not follow redirects."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_check_one(url, timeout=8):
    chain = []
    current = url
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    method = "HEAD"
    for _ in range(10):
        try:
            req = urllib.request.Request(
                current,
                headers={"User-Agent": "dns-lookup-tool/1.0"},
                method=method
            )
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=ctx),
                _NoRedirect()
            )
            try:
                resp = opener.open(req, timeout=timeout)
                resp.close()
                chain.append((current, resp.status))
                return current, resp.status, chain, None
            except urllib.error.HTTPError as e:
                if e.code in (405, 501) and method == "HEAD":
                    method = "GET"  # some servers refuse HEAD but serve the page
                    continue
                if e.code in (301, 302, 303, 307, 308):
                    location = e.headers.get("Location", "")
                    chain.append((current, e.code))
                    if not location:
                        return current, e.code, chain, None
                    # Raw í or a space in Location: encode it, as urllib's own redirects do.
                    current = quote(urljoin(current, location),
                                    encoding="iso-8859-1", safe=string.punctuation)
                    if urlparse(current).scheme not in ("http", "https"):
                        # urllib would open file:// on this machine.
                        return current, None, chain, f"Redirect to {current} not followed: not a web address"
                    continue
                chain.append((current, e.code))
                return current, e.code, chain, None
        except urllib.error.URLError as e:
            return current, None, chain, printable(e.reason)
        except Exception as e:
            return current, None, chain, printable(e)  # may quote the server's own bytes
    return current, None, chain, "Too many redirects"


def status_color(code):
    if code is None:      return C.RED
    if 200 <= code < 300: return C.GREEN
    if 300 <= code < 400: return C.YELLOW
    if code >= 400:       return C.RED
    return C.WHITE


def do_http_check(domain, timeout=8):
    print_section_header("HTTP / HTTPS", C.MAGENTA)
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        final, code, chain, err = http_check_one(url, timeout)

        if err and not chain:
            print(f"  {fail(f'{scheme.upper()}  {err}')}")
            continue

        for i, (u, c) in enumerate(chain):
            sc = status_color(c)
            arrow = "→ " if i < len(chain) - 1 else "  "
            print(f"  {sc}{c}{C.RESET}  {arrow}{C.DIM}{u}{C.RESET}")

        if err:
            print(f"  {fail(err)}")
        else:
            sc = status_color(code)
            label = "Live" if code and 200 <= code < 400 else "Problem"
            print(f"  {sc}{C.BOLD}{label}{C.RESET}  final={sc}{code}{C.RESET}  {C.DIM}{final}{C.RESET}")


def _decode_der_cert(der_bytes):
    """Parse a DER-encoded cert into the dict shape ssl.getpeercert() returns.

    _test_decode_cert is private — the leading underscore means Python makes no
    promise it will stay — and it is the only way the standard library can read
    a certificate the handshake would not validate. Say so plainly if it goes,
    rather than failing the whole SSL check with a bare AttributeError.
    """
    import tempfile
    decode_cert = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decode_cert is None:
        raise RuntimeError("this Python can no longer decode an untrusted "
                           "certificate (ssl._ssl._test_decode_cert is gone)")
    pem = ssl.DER_cert_to_PEM_cert(der_bytes)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(pem)
            tmp = f.name
        return decode_cert(tmp)
    finally:
        if tmp:
            os.remove(tmp)


def ssl_get_cert(domain, timeout=8, verify=True, port=443):
    """Open a TLS connection and return (cert_dict, protocol).

    Always returns a populated certificate dict. When verify=False, the
    handshake skips validation and getpeercert() comes back empty, so the
    certificate is recovered from its DER form instead. Raises on connection
    failure, or on validation failure when verify=True.
    """
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    conn = ctx.wrap_socket(
        socket.create_connection((domain, port), timeout=timeout),
        server_hostname=domain
    )
    try:
        protocol = conn.version()
        cert = conn.getpeercert()
        if not cert:
            der = conn.getpeercert(binary_form=True)
            cert = _decode_der_cert(der) if der else {}
    finally:
        conn.close()
    return cert, protocol


def cert_days_left(not_after):
    """Days until a cert's notAfter string expires, or None if unparseable."""
    try:
        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        return (exp_dt.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
    except Exception:
        return None


# ── SSL / TLS certificate check ───────────────────────────────────────────────

def do_ssl_check(domain, timeout=8):
    print_section_header("SSL / TLS CERTIFICATE", C.MAGENTA)
    try:
        cert, protocol = ssl_get_cert(domain, timeout, verify=False)
        if not cert:
            print(f"  {fail('Could not read certificate')}")
            return

        subject   = dict(x[0] for x in cert.get("subject", []))
        issuer    = dict(x[0] for x in cert.get("issuer", []))
        not_before = cert.get("notBefore", "")
        not_after  = cert.get("notAfter",  "")
        sans       = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]

        cn       = printable(subject.get("commonName", "—"))
        issuer_o = printable(issuer.get("organizationName", issuer.get("commonName", "—")))

        # Parse expiry
        exp_color = C.GREEN
        days_left = cert_days_left(not_after)
        if days_left is not None:
            if days_left < 14:   exp_color = C.RED
            elif days_left < 30: exp_color = C.YELLOW

        # Check domain match
        # SANs only: browsers ignore the CN, and "*" covers exactly one label.
        domain_match = any(
            re.fullmatch(re.escape(s).replace(r"\*", "[^.]+"), domain, re.IGNORECASE)
            for s in sans
        )

        print(f"  {C.DIM}Common Name :{C.RESET}  {cn}")
        print(f"  {C.DIM}Issuer      :{C.RESET}  {issuer_o}")
        print(f"  {C.DIM}Protocol    :{C.RESET}  {protocol or 'unknown'}")
        print(f"  {C.DIM}Valid from  :{C.RESET}  {not_before}")
        exp_str = not_after
        if days_left is not None:
            exp_str = f"{not_after}  ({days_left} days)"
        print(f"  {C.DIM}Expires     :{C.RESET}  {exp_color}{exp_str}{C.RESET}")
        print(f"  {C.DIM}SANs        :{C.RESET}  {printable(', '.join(sans[:10]))}{'...' if len(sans) > 10 else ''}")

        if domain_match:
            print(f"  {ok(f'Certificate matches {domain}')}")
        else:
            print(f"  {fail(f'Certificate does NOT match {domain}')}")

        # Self-signed check
        if subject == issuer:
            print(f"  {warn('Self-signed certificate')}")
        else:
            print(f"  {ok(f'Signed by: {issuer_o}')}")

        # Trust / chain validation (separate verifying handshake)
        try:
            ssl_get_cert(domain, timeout, verify=True)
            print(f"  {ok('Certificate is trusted (chain validates)')}")
        except ssl.SSLCertVerificationError as e:
            reason = getattr(e, "verify_message", None) or str(e)
            print(f"  {fail(f'Not trusted: {reason}')}")
        except Exception as e:
            print(f"  {warn(f'Trust check failed: {e or type(e).__name__}')}")

    except ConnectionRefusedError:
        print(f"  {fail('Port 443 refused — no HTTPS listener')}")
    except socket.timeout:
        print(f"  {fail('Connection timed out')}")
    except Exception as e:
        print(f"  {fail(f'SSL check failed: {e}')}")


# ── RBL / blacklist check ─────────────────────────────────────────────────────

@lru_cache(maxsize=None)
def rbl_answers(rbl, resolver):
    """Whether rbl really answers this resolver: every list must list its test
    entry 127.0.0.2 (RFC 5782 §5). Spamhaus tells some public resolvers, such
    as 8.8.8.8, NXDOMAIN for everything, which looks just like "not listed".
    A failed lookup raises, so it is not cached."""
    try:
        return any(str(r).startswith("127.0.0.") for r in resolver.resolve(f"2.0.0.127.{rbl}", "A"))
    except dns.resolver.NXDOMAIN:
        return False


def rbl_check_one(ip_rev, rbl, resolver=None):
    query = f"{ip_rev}.{rbl}"
    # Blacklists answer differently depending on who asks, so use the
    # resolver the user chose rather than whatever the system is set to.
    resolver = resolver or dns.resolver
    try:
        try:
            answers = [str(r) for r in resolver.resolve(query, "A")]
        except dns.resolver.NXDOMAIN:
            if rbl_answers(rbl, resolver):
                return rbl, False, None
            return rbl, None, "the list does not answer this resolver"
        # Real listings are encoded in 127.0.0.x. Codes like 127.255.255.254
        # mean the query was blocked/rate-limited (e.g. Spamhaus refusing a
        # public resolver) — that's an error, not a listing.
        if any(a.startswith("127.0.0.") for a in answers):
            return rbl, True, None
        return rbl, None, f"blocked/non-listing response ({', '.join(answers)})"
    except Exception as e:
        return rbl, None, str(e)


def rbl_verdict(results):
    """Turn rbl_check_one results into one word for the summary column.

    A list that refused the query answered nothing, so it must not read as
    clean: "partial" when some refused, "?" when every one did.
    """
    errs = [e for _, _, e in results if e]
    if any(hit for _, hit, _ in results):
        return "LISTED"
    if len(errs) == len(results):
        return "?"
    return "partial" if errs else "clean"


def do_rbl_check(domain, resolver):
    print_section_header("BLACKLIST / RBL CHECK", C.MAGENTA)

    # Collect IPs from A records
    ips = a_records(domain, resolver)

    for ip in ips:
        print(f"\n  {C.BOLD}IP: {ip}{C.RESET}")
        rev = reverse_ip(ip)

        listed_on = []
        errors    = []
        with Pool(max_workers=20) as ex:
            futures = {ex.submit(rbl_check_one, rev, rbl, resolver): rbl
                       for rbl in RBL_LISTS}
            for fut in as_completed(futures):
                rbl, listed, err = fut.result()
                if listed:
                    listed_on.append(rbl)
                elif err:
                    errors.append((rbl, err))

        # A list that refused the query was not checked, so it is neither
        # clean nor listed. Count only the ones that answered.
        checked = len(RBL_LISTS) - len(errors)
        if listed_on:
            for rbl in sorted(listed_on):
                print(f"  {fail(f'LISTED on {rbl}')}")
            print(f"  {C.DIM}  {checked - len(listed_on)} of {checked} answering lists clean{C.RESET}")
        elif checked:
            print(f"  {ok(f'Clean on all {checked} blacklists that answered')}")
        else:
            print(f"  {warn('Not one blacklist could be checked')}")

        if errors:
            print(f"  {C.DIM}  {len(errors)} of {len(RBL_LISTS)} lists could not be checked"
                  f" (refused this resolver, or timed out){C.RESET}")


# ── CDN / hosting detection ───────────────────────────────────────────────────

def detect_cdn(field_map):
    """Match NS/A/CNAME/PTR values against CDN_SIGNATURES.

    field_map maps lowercase field names ("ns", "a", "cname", "ptr") to lists
    of string values. A pattern is a regex, or a list of IP networks.
    Returns the set of detected provider names.
    """
    def hit(pattern, val):
        # Strip the root dot here, not in the callers: a value straight from
        # dnspython ends in "." and every signature anchored with $ would miss.
        val = str(val).rstrip(".")
        if isinstance(pattern, str):
            return re.search(pattern, val, re.IGNORECASE)
        try:
            ip = ipaddress.ip_address(val)
        except ValueError:
            return False
        return any(ip in net for net in pattern)
    return {
        name
        for name, field, pattern in CDN_SIGNATURES
        for val in field_map.get(field, [])
        if hit(pattern, val)
    }


def do_cdn_detect(domain, resolver):
    print_section_header("CDN / HOSTING DETECTION", C.MAGENTA)

    # Gather NS, A, CNAME values, and the reverse DNS of the first address
    field_map, failed = {}, []
    for rtype in ("NS", "A", "CNAME", "PTR"):
        field_map[rtype.lower()] = []
        name = domain
        if rtype == "PTR":
            if not field_map["a"]:
                break
            name = dns.reversename.from_address(field_map["a"][0])
        try:
            field_map[rtype.lower()] = [str(r).rstrip(".").lower()
                                        for r in resolver.resolve(name, rtype)]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass
        except Exception:
            failed.append(rtype)
    if failed:
        print(f"  {warn('Lookup failed for ' + '/'.join(failed) + ' — result incomplete')}")

    detected = detect_cdn(field_map)

    if detected:
        for name in sorted(detected):
            print(f"  {ok(name)}")
    else:
        print(f"  {info('No known CDN/hosting provider detected')}")
        if field_map.get("a"):
            print(f"  {C.DIM}  A record(s): {', '.join(field_map['a'][:4])}{C.RESET}")


# ── MX port reachability ──────────────────────────────────────────────────────

# An MX target of "." is RFC 7505's way of saying the domain takes no mail.
# str(exchange).rstrip(".") leaves it as "", which must not read as a broken host.
NULL_MX_NOTE = "Null MX (.) — this domain accepts no mail by design (RFC 7505)"


def do_mx_ports(domain, resolver):
    print_section_header("MX REACHABILITY", C.MAGENTA)

    mx_hosts = []
    try:
        answers = resolver.resolve(domain, "MX")
        mx_hosts = sorted([(r.preference, str(r.exchange).rstrip(".")) for r in answers])
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        # RFC 5321 §5.1; only a null MX says the domain takes no mail.
        print(f"  {info('No MX records — mail goes to the address (A/AAAA) of the domain itself, if it has one')}")
        return
    except Exception as e:
        print(f"  {fail(f'Could not get MX records: {e}')}")
        return

    ports = [25, 465, 587]
    port_labels = {25: "SMTP", 465: "SMTPS", 587: "Submission"}

    host_ip = {}
    for _, host in mx_hosts:
        try:
            host_ip[host] = (resolve_ips(host, resolver) or resolve_ips(host, resolver, "AAAA")
                             or [None])[0] if host else None
        except Exception:
            host_ip[host] = None  # reported below as "could not resolve"
    # All hosts and ports at once: filtered ports each wait out the full timeout.
    with Pool(max_workers=20) as ex:
        jobs = {(ip, port): ex.submit(scan_port, ip, port, 5)
                for ip in set(host_ip.values()) if ip for port in ports}
    is_open = {key: fut.result()[1] for key, fut in jobs.items()}

    for prio, host in mx_hosts:
        if not host:
            print(f"\n  {info(NULL_MX_NOTE)}")
            continue
        print(f"\n  {C.BOLD}[prio {prio:>5}]  {host}{C.RESET}")
        ip = host_ip[host]
        if not ip:
            print(f"  {warn(f'  Could not resolve {host}')}")
            continue
        print(f"  {C.DIM}  resolves to {ip}{C.RESET}")

        for port in ports:
            open_ = is_open[(ip, port)]
            label = port_labels.get(port, str(port))
            if open_:
                print(f"  {ok(f'Port {port:<4} ({label}) open')}")
            else:
                print(f"  {C.DIM}✘  Port {port:<4} ({label}) closed/filtered{C.RESET}")


# ── Subdomain probe ───────────────────────────────────────────────────────────

def probe_subdomain(sub, domain, resolver):
    """(sub, fqdn, rtype, values); rtype is None for a missing name. Raises if
    nothing was found and a lookup failed: the name may exist all the same."""
    fqdn = f"{sub}.{domain}"
    error = None
    for rtype in ("A", "AAAA", "CNAME"):
        try:
            answers = resolver.resolve(fqdn, rtype)
            vals = [str(a) for a in answers]
            return sub, fqdn, rtype, vals
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass
        except Exception as e:
            error = e
    if error:
        raise error
    return sub, fqdn, None, []


def do_subdomain_check(domain, resolver):
    print_section_header("SUBDOMAIN PROBE", C.MAGENTA)

    # A made-up name that resolves means a wildcard record answers for every
    # name. Three of them, since some wildcards answer each name differently.
    wild = []
    try:
        for _ in range(3):
            _, _, rtype, vals = probe_subdomain(f"nx-{secrets.token_hex(6)}", domain, resolver)
            if not rtype:
                break
            if (rtype, sorted(vals)) not in wild:
                wild.append((rtype, sorted(vals)))
    except Exception:
        print(f"  {warn('Wildcard test failed — names below may only echo a wildcard record')}")

    subs = list(COMMON_SUBDOMAINS)
    found, same, failed = [], [], []
    with Pool(max_workers=30) as ex:
        futures = {ex.submit(probe_subdomain, sub, domain, resolver): sub for sub in subs}
        for fut in as_completed(futures):
            try:
                sub, fqdn, rtype, vals = fut.result()
            except Exception:
                failed.append(futures[fut])
                continue
            if rtype and (rtype, sorted(vals)) in wild:
                same.append(sub)
            elif rtype:
                found.append((sub, fqdn, rtype, vals))

    if wild:
        w_rtype, w_vals = wild[0]
        w_str = ", ".join(w_vals[:3])
        print(f"  {warn(f'Wildcard *.{domain} answers every name ({w_rtype} {w_str})')}")
        if len(wild) > 1:
            print(f"  {warn('Its answer changes from name to name, so any name below may be the wildcard too')}")
        if len(same) == len(subs):
            print(f"  {C.DIM}  All {len(subs)} probed names gave that answer{C.RESET}")
        elif same:
            # DNS can't tell these apart from the wildcard, e.g. proxied names
            # behind Cloudflare share its IPs, so name them rather than hide them.
            print(f"  {C.DIM}  Same answer as the wildcard (may still be real): "
                  f"{', '.join(sorted(same))}{C.RESET}")

    if failed:
        print(f"  {warn(f'Lookup failed for {len(failed)} of {len(subs)} names, they may exist: ')}"
              f"{', '.join(sorted(failed)[:10])}{'...' if len(failed) > 10 else ''}")
    if not found:
        if len(failed) < len(subs):
            print(f"  {info('No common subdomains found')}")
        return

    found.sort(key=lambda x: x[0])
    print(f"  {C.DIM}Found {len(found)} subdomain(s):{C.RESET}")
    for sub, fqdn, rtype, vals in found:
        val_str = ", ".join(vals[:3])
        if len(vals) > 3: val_str += "..."
        print(f"  {C.GREEN}{fqdn:<40}{C.RESET}  {C.DIM}{rtype}  {val_str}{C.RESET}")


# ── Subdomain verification (from AXFR) ───────────────────────────────────────

# (CNAME target pattern, regex for that provider's "nothing configured here" page).
# A CNAME to one of these that shows the page can be claimed by anyone.
# Checked against the live pages 2026-12-17. Zendesk is left out: it answers
# scripts with a Cloudflare bot check, so its page can never be seen.
TAKEOVER_SIGNATURES = [
    (r"(^|\.)s3[.-]([a-z0-9-]+\.)*amazonaws\.com$", r"NoSuchBucket"),
    (r"\.github\.io$",                 r"There isn't a GitHub Pages site here"),
    (r"\.(herokuapp|herokudns)\.com$", r"no-such-app"),
    # Gone store: "Store unavailable"; domain no store has connected: Cloudflare 1001.
    (r"\.myshopify\.com$",             r"<title>Store unavailable|error code: 1001\b"),
    (r"\.fastly\.net$",                r"Fastly error: unknown domain"),
]

# Subdomain name (letters before any digit or dash: mail2, smtp-out) → the
# ports of the service it names, tried as well as 80/443.
SERVICE_PORTS = {
    "ftp": [21], "sftp": [22], "ssh": [22], "git": [22],
    "mail": [25, 587, 465, 993], "email": [25, 587, 465, 993], "smtp": [25, 587, 465], "mx": [25],
    "imap": [143, 993], "pop": [110, 995],
    "ns": [53], "dns": [53], "ldap": [389, 636], "ldaps": [636],
    "rdp": [3389], "remote": [3389], "vpn": [1194, 1723],
    "mysql": [3306], "db": [3306, 5432], "postgres": [5432], "sql": [1433],
}
# Ports that start with TLS: no banner, but a certificate to check.
TLS_SERVICE_PORTS = {465, 636, 993, 995}

# Names Microsoft 365 has customers CNAME to its services: name → (target
# pattern, what it is). Proof of ownership is the domain being verified in a
# Microsoft 365 tenant, since the target's certificate is Microsoft's.
# Each pattern covers the global cloud, the US government cloud (GCC High,
# DoD: .us) and Microsoft 365 China (21Vianet: .cn).
M365_NAMES = {
    "autodiscover":           (r"(^|\.)(outlook\.com|office365\.us|partner\.outlook\.cn)$",
                               "Microsoft 365 autodiscover"),
    "enterpriseenrollment":   (r"(^|\.)(manage(-beta)?\.microsoft\.com|manage\.microsoft\.us|"
                               r"manage\.microsoftonline\.cn)$", "Intune enrollment"),
    "enterpriseregistration": (r"(^|\.)enterpriseregistration\.(windows\.net|microsoftonline\.us|"
                               r"partner\.microsoftonline\.cn)$", "Entra device registration"),
    "msoid":                  (r"(^|\.)(microsoftonline-p\.net|partner\.microsoftonline\.cn)$",
                               "Microsoft 365 sign-in (msoid)"),
    "lyncdiscover":           (r"(^|\.)(online\.lync\.com|skypeforbusiness\.us)$", "Skype/Teams discovery"),
    "sip":                    (r"(^|\.)(online\.lync\.com|skypeforbusiness\.us)$", "Skype/Teams SIP"),
}
# Global first, then the US government cloud, whose tenants the global
# lookup calls Unknown (checked with army.mil).
REALM_HOSTS = ("login.microsoftonline.com", "login.microsoftonline.us")

# Mail filtering services: an MX here hides where the mail is really read.
# Each host was seen live 2026-12-17, most in the vendor's own MX.
MAIL_FILTERS = {
    "mimecast.com", "mimecast.co.za",             # Mimecast
    "pphosted.com", "ppe-hosted.com",             # Proofpoint, Proofpoint Essentials
    "barracudanetworks.com",                      # Barracuda
    "antispameurope.com",                         # Hornetsecurity
    "sophos.com",                                 # Sophos
    "trendmicro.com", "trendmicro.eu",            # Trend Micro
    "mailcontrol.com",                            # Forcepoint
    "messagelabs.com",                            # Symantec / Broadcom
    "iphmx.com",                                  # Cisco Secure Email
    "titanhq.com",                                # SpamTitan
    "antispamcloud.com", "spamexperts.com",       # SpamExperts
    "mtaroutes.com",                              # N-able Mail Assure
    "arsmtp.com",                                 # AppRiver / Zix (OpenText)
    "cf-emailsecurity.net", "mxrecord.io",        # Cloudflare Email Security (Area 1)
    "mailchannels.net",                           # MailChannels
    "shield.security",                            # Mailprotector
    "email-protect.gosecure.net",                 # GoSecure (EdgeWave)
    "ik2.com", "ik2.io",                          # MX Guarddog
    "securence.com",                              # Securence
    "fortimailcloud.com",                         # FortiMail Cloud
}
# MX sites that are the same provider as another site: Microsoft 365 is
# moving MX from mail.protection.outlook.com to <tenant>.mx.microsoft.
SAME_PROVIDER = {"mx.microsoft": "outlook.com"}
# Names mail clients look up settings at, and then send passwords to.
CREDENTIAL_CLIENTS = {"autodiscover": "Outlook", "autoconfig": "Thunderbird"}

# Worst first: the report lists findings in this order.
VERDICTS = ["DANGLING", "UNVERIFIED", "INTERNAL", "DEAD", "LIKELY", "OWNED"]


def zone_hosts(zone):
    """Map each name in a zone that can serve a site to its A/AAAA/CNAME values.

    Skips the apex (it is the reference), wildcards (no single name to probe)
    and _underscore names (DKIM, DMARC, SRV), which never serve a site.
    """
    hosts = {}
    for name, node in zone.nodes.items():
        rel = name.relativize(zone.origin).to_text()
        if rel == "@" or any(l == "*" or l.startswith("_") for l in rel.split(".")):
            continue
        fqdn = name.derelativize(zone.origin).to_text().rstrip(".").lower()
        for rds in node.rdatasets:
            rtype = dns.rdatatype.to_text(rds.rdtype)
            if rtype in ("A", "AAAA", "CNAME"):
                hosts.setdefault(fqdn, {})[rtype] = [
                    rd.to_text(origin=zone.origin, relativize=False).rstrip(".").lower()
                    for rd in rds]
    return hosts


def fetch_body(url, timeout=8, limit=65536):
    """GET a page and return the start of its body, error pages included; '' on failure."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "dns-lookup-tool/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.read(limit).decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.read(limit).decode(errors="replace")
    except Exception:
        return ""


def cert_org(cert):
    return dict(x[0] for x in cert.get("subject", [])).get("organizationName")


def under(host, domain):
    return host == domain or host.endswith("." + domain)


def same_net(ip, others):
    """True if ip shares a /24 (IPv4) or /48 (IPv6) with any of others."""
    a = ipaddress.ip_address(ip)
    net = ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 48}", strict=False)
    return any(ipaddress.ip_address(o) in net for o in others)


def ptr_names(ip, resolver):
    try:
        return [str(r.target).rstrip(".").lower()
                for r in resolver.resolve(dns.reversename.from_address(ip), "PTR")]
    except Exception:
        return []


def service_ports(fqdn):
    m = re.match(r"[a-z]+", fqdn.split(".")[0])
    return SERVICE_PORTS.get(m.group() if m else "", [])


def grab_banner(ip, port, timeout=5):
    """Connect; return the server's first line ('' if it sends none), or None if closed."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            if port in TLS_SERVICE_PORTS:
                return ""
            s.settimeout(min(timeout, 3))  # SSH, FTP, SMTP, POP, IMAP speak first
            try:
                data = s.recv(256)
            except socket.timeout:
                return ""
    except OSError:
        return None
    line = data.decode(errors="replace").splitlines()[0] if data.strip() else ""
    # Printable only: a hostile banner must not send escape codes to the terminal.
    return "".join(c for c in line if c.isprintable()).strip()


def names_domain(text, domain):
    """True if text mentions domain or a name under it, not a lookalike."""
    return bool(re.search(rf"(?<![\w-]){re.escape(domain)}(?![\w-]|\.\w)", text, re.I))


@lru_cache(maxsize=None)
def m365_realm(domain, timeout=8):
    """Ask Microsoft whether domain is verified in a Microsoft 365 tenant.

    Returns "Managed" or "Federated" (it is: the owner proved it with a DNS
    record), "Unknown" (no cloud knows it), or None if a cloud could not be asked.
    """
    answers = []
    for host in REALM_HOSTS:
        url = f"https://{host}/getuserrealm.srf?login=user@{quote(domain)}&json=1"
        req = urllib.request.Request(url, headers={"User-Agent": "dns-lookup-tool/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                answer = json.load(r).get("NameSpaceType")
        except Exception:
            answer = None
        if answer in ("Managed", "Federated"):
            return answer
        answers.append(answer)
    # Unknown only when every cloud answered so: an unreachable one might know it.
    return "Unknown" if all(a == "Unknown" for a in answers) else None


def autoconfig_summary(fqdn, mail_domain, timeout=8):
    """Describe the Thunderbird mail settings served at fqdn, as a one-item list, or []."""
    for scheme in ("https", "http"):
        xml = fetch_body(f"{scheme}://{fqdn}/mail/config-v1.1.xml", timeout)
        if "<clientConfig" not in xml:
            continue
        hosts = sorted(set(re.findall(r"<hostname>\s*([^<\s]+)\s*</hostname>", xml)))
        hosts = "".join(c for c in ", ".join(hosts[:3]) if c.isprintable())
        mine = re.search(rf"<domain>\s*{re.escape(mail_domain)}\s*</domain>", xml, re.I)
        note = "" if mine else f", not listed for {mail_domain}"
        return [f"mail autoconfig ({hosts or 'no servers'}{note})"]
    return []


def apex_context(domain, resolver, timeout=8):
    """What the subdomains are compared against: the apex's IPs and cert org."""
    ips = []
    for rtype in ("A", "AAAA"):
        try:
            ips += resolve_ips(domain, resolver, rtype)
        except Exception as e:
            print(f"  {warn(f'{rtype} lookup for {domain} failed, so names on its network may read UNVERIFIED: {e}')}")
    try:
        org = cert_org(ssl_get_cert(domain, timeout, verify=False)[0])
    except Exception:
        org = None
    return {"domain": domain, "ips": set(ips), "org": org}


def site(host):
    """The registered domain of host: mail.protection.outlook.com → outlook.com."""
    # shortcut: last two labels, wrong for co.uk-style suffixes; use a public suffix list if those matter.
    return ".".join(host.rstrip(".").lower().split(".")[-2:])


def mail_provider_note(fqdn, cnames, resolver):
    """Flag a mail-settings name that points to another provider than the domain's MX."""
    first, mail_domain = fqdn.split(".", 1)
    if first not in CREDENTIAL_CLIENTS or not cnames:
        return ""
    try:
        hosts = [str(r.exchange).rstrip(".").lower() for r in resolver.resolve(mail_domain, "MX")]
    except Exception:
        return ""
    hosts = [h for h in hosts if h]  # null MX ".": the domain takes no mail
    # Full hostnames, not site(): mimecast.co.za would shrink to co.za.
    if any(h.endswith("." + f) for h in hosts for f in MAIL_FILTERS):
        return ""
    mx = {SAME_PROVIDER.get(site(h), site(h)) for h in hosts}
    target = site(cnames[0])
    if not mx or target in mx:
        return ""
    return (f"; points to {target}, but mail (MX) is at {', '.join(sorted(mx))}: "
            "leftover from an old mail provider?")


def verify_host(fqdn, records, apex, resolver, timeout=8):
    """Return (verdict, detail) for one subdomain taken from the zone."""
    verdict, detail = judge_host(fqdn, records, apex, resolver, timeout)
    if verdict == "OWNED":
        # Proof beats a provider mismatch: Microsoft 365 behind a mail filter
        # (MX at Mimecast, autodiscover at Outlook) is a correct setup.
        return verdict, detail
    return verdict, detail + mail_provider_note(fqdn, records.get("CNAME", []), resolver)


def judge_host(fqdn, records, apex, resolver, timeout=8):
    domain = apex["domain"]
    cnames = records.get("CNAME", [])
    ips, nxdomain, error, end = [], False, None, fqdn
    for rtype in ("A", "AAAA"):
        try:
            answers = resolver.resolve(fqdn, rtype)
            ips += [str(r) for r in answers]
            end = answers.canonical_name
        except dns.resolver.NXDOMAIN as e:
            nxdomain = True
            end = e.canonical_name
            break
        except dns.resolver.NoAnswer:
            pass
        except Exception as e:
            error = e

    # An alias can lead to another alias: who can claim the name depends on the last one.
    end = str(end).rstrip(".").lower()
    if end == fqdn and cnames:
        end = cnames[0]  # live DNS no longer shows the alias the zone file has
    path = " → ".join(dict.fromkeys(cnames[:1] + [end]))

    # The domain this name serves: eu.example.com for autodiscover.eu.example.com.
    # It can be set up in Microsoft 365 or a mail client without the apex.
    first, mail_domain = fqdn.split(".", 1)
    m365 = M365_NAMES.get(first)
    m365 = m365 if m365 and any(re.search(m365[0], c) for c in cnames) else None

    if cnames and nxdomain:
        if m365:
            # The target is in Microsoft's own zone, so nobody else can claim it.
            return "DEAD", f"{m365[1]} CNAME → {cnames[0]}, which Microsoft no longer serves; remove the record"
        if under(end, domain):
            # Only the zone's owner can create the missing name, so no takeover.
            return "DEAD", f"CNAME → {path} does not exist in this zone; remove or fix the record"
        return "DANGLING", f"CNAME → {path} does not resolve (takeover risk)"
    if not ips and error:
        # Not DEAD: a timeout must not get a live record deleted.
        return "UNVERIFIED", f"address lookup failed, try again: {error}"
    if not ips:
        return "DEAD", "no A/AAAA address" + (f" (CNAME → {cnames[0]})" if cnames else "")
    private = [ip for ip in ips if not ipaddress.ip_address(ip).is_global]
    if private:
        # Not probed directly: connecting would reach into the network this runs from.
        return "INTERNAL", f"private address {private[0]} in public DNS"

    if m365 and any(c.endswith(".cn") for c in cnames):
        # Microsoft's global lookup does not know China tenants, so it cannot vouch.
        return "LIKELY", f"{m365[1]} for Microsoft 365 China (21Vianet); not checked with Microsoft"
    if m365:
        realm = m365_realm(mail_domain, timeout)
        if realm in ("Managed", "Federated"):
            return "OWNED", f"{m365[1]}; {mail_domain} is verified in a Microsoft 365 tenant"
        if realm == "Unknown":
            return "UNVERIFIED", (f"{m365[1]} CNAME, but {mail_domain} is in no "
                                  "Microsoft 365 tenant (stale record?)")
        # None: Microsoft could not be asked, so judge it like any other name.

    for scheme in ("https", "http"):
        final, code, chain, _ = http_check_one(f"{scheme}://{fqdn}", timeout)
        if code is None and chain:
            code = chain[-1][1]  # the name answered; only the page it redirects to did not
        if code is not None:
            break

    sig = next((text for pat, text in TAKEOVER_SIGNATURES
                for c in cnames + [end] if re.search(pat, c, re.IGNORECASE)), None)
    # Both schemes: over HTTPS some providers fail the TLS name check first
    # (Fastly answers 421) and only the HTTP page carries the fingerprint.
    if sig and code is not None and any(
            re.search(sig, fetch_body(f"{s}://{fqdn}", timeout), re.IGNORECASE)
            for s in ("https", "http")):
        return "DANGLING", f"CNAME → {path} shows the provider's unclaimed page (takeover risk)"

    owned = []
    if code is not None and scheme == "https":  # no HTTPS answer: skip waiting out a second timeout
        try:
            # verify=True checks the chain and the name, so success means a CA
            # saw someone prove control of this exact name.
            cert, _ = ssl_get_cert(fqdn, timeout, verify=True)
            org = cert_org(cert)
            same = f", same organisation as {domain} ({org})" if org and org == apex["org"] else ""
            owned.append(f"trusted certificate{same}")
        except Exception:
            pass
    if code is not None and len(chain) > 1:
        host = (urlparse(final).hostname or "").lower()
        if host != fqdn and under(host, domain):
            owned.append(f"redirects to {host}")

    # Names like ftp. or mail. serve their own protocol, not (only) the web.
    ports = service_ports(fqdn)
    services, likely = [], []
    port_names = dict(COMMON_PORTS)
    for port in ports:
        banner = grab_banner(ips[0], port, timeout)
        if banner is None:
            continue
        label = f"{port_names.get(port, 'port')} {port} open"
        services.append(f"{label} ({banner[:40]})" if banner else label)
        if port in TLS_SERVICE_PORTS:
            try:
                ssl_get_cert(fqdn, timeout, verify=True, port=port)
                owned.append(f"trusted certificate on {port}")
            except Exception:
                pass
        elif names_domain(banner, domain):
            likely.append(f"{port_names.get(port, port)} banner names {domain}")

    if code is None:
        # Port open but no web reply (wants a client certificate, old TLS…): something is there.
        services += [f"{port_names[port]} {port} open" for port in (443, 80)
                     if scan_port(ips[0], port)[1]]

    if first == "autoconfig" and code is not None:
        services += autoconfig_summary(fqdn, mail_domain, timeout)

    status = "; ".join([f"HTTP {code}" if code is not None else "no web response"] + services)
    if owned:
        return "OWNED", f"{status}; " + ", ".join(owned)

    if apex["ips"] & set(ips):
        likely.append(f"same IP as {domain}")
    elif any(same_net(ip, apex["ips"]) for ip in ips):
        likely.append(f"same network as {domain}")
    if any(under(p, domain) for ip in ips for p in ptr_names(ip, resolver)):
        likely.append(f"reverse DNS under {domain}")
    if likely:
        return "LIKELY", f"{status}; " + ", ".join(likely)

    if code is not None or services:
        client = CREDENTIAL_CLIENTS.get(first)
        risk = f"; {client} may send mail passwords here" if client else ""
        return "UNVERIFIED", f"{status}; nothing ties it to {domain}{risk}"
    # Say where it points: a name that resolves but stays silent is easy to misread as missing.
    where = f" at {ips[0]}" + (f" via {cnames[0]}" if cnames else "")
    if ports:
        return "DEAD", f"no answer on 80/443/{'/'.join(map(str, ports))}{where}"
    return "DEAD", f"no answer on 80/443{where} (may be a non-web service)"


def load_zone_file(path, domain):
    """Read saved zone data for domain: `dig axfr` output or a BIND zone file.

    Raises ValueError when the file cannot be read or holds no names under
    domain, so a file for the wrong domain is never verified.
    """
    try:
        with open(path, encoding="utf-8-sig") as f:  # Notepad may add a BOM
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise ValueError(f"cannot read zone file {path}: {e}")
    # dig still writes a file when the server refuses the transfer.
    if "; Transfer failed." in text:
        raise ValueError(f"zone file {path} is a failed transfer: dig could not get the zone")
    try:
        zone = dns.zone.from_text(text, origin=domain, relativize=True, check_origin=False)
    except dns.exception.DNSException as e:
        raise ValueError(f"cannot read zone file {path}: {e}")
    # dnspython silently drops names outside the origin, so a file for another
    # domain comes back empty rather than failing.
    if not zone.nodes:
        raise ValueError(f"zone file {path} holds no names under {domain}")
    return zone


def do_verify_subdomains(domain, zone, resolver, timeout=8):
    print_section_header("SUBDOMAIN VERIFICATION", C.MAGENTA)
    if zone is None:
        print(f"  {fail('Needs a zone transfer, and AXFR was not allowed from here')}")
        return
    hosts = zone_hosts(zone)
    if not hosts:
        print(f"  {info('Zone has no subdomains with A/AAAA/CNAME records')}")
        return

    apex = apex_context(domain, resolver, timeout)

    def check(fqdn):
        try:
            return (fqdn, *verify_host(fqdn, hosts[fqdn], apex, resolver, timeout))
        except Exception as e:
            return fqdn, "UNVERIFIED", f"check failed: {e}"

    with Pool(max_workers=20) as ex:
        rows = list(ex.map(check, hosts))
    rows.sort(key=lambda r: (VERDICTS.index(r[1]), r[0]))

    colors = {"DANGLING": C.RED, "UNVERIFIED": C.YELLOW, "INTERNAL": C.YELLOW,
              "DEAD": C.DIM, "LIKELY": C.BLUE, "OWNED": C.GREEN}
    width = min(max(len(r[0]) for r in rows), 45)
    for fqdn, verdict, detail in rows:
        print(f"  {colors[verdict]}{verdict:<10}{C.RESET}  {fqdn:<{width}}  {C.DIM}{detail}{C.RESET}")

    counts = Counter(v for _, v, _ in rows)
    tally = ", ".join(f"{counts[v]} {v.lower()}" for v in VERDICTS if counts[v])
    print(f"\n  {C.DIM}{len(rows)} subdomain(s): {tally}{C.RESET}")
    if counts["DANGLING"]:
        print(f"  {fail('Remove or repoint DANGLING records: anyone can claim what they point to')}")


@lru_cache(maxsize=None)
def get_resolver_list(domain, resolver):
    """Return PROPAGATION_RESOLVERS + authoritative NS resolvers for the domain.

    Cached because --dns-timing and --propagation both need it, and building it
    costs an NS lookup plus an A lookup per nameserver. Under --all-checks that
    was paid twice per domain for an answer that cannot have changed in between.
    """
    resolvers = list(PROPAGATION_RESOLVERS)
    used = {label for label, _ in resolvers}
    # A subdomain has no NS of its own: its zone's servers answer for it.
    try:
        ns_hosts = resolve_ns(domain, resolver) or resolve_ns(zone_of(domain, resolver), resolver)
    except Exception:
        ns_hosts = []  # the callers say when no authoritative server is listed
    for ns_host in ns_hosts:
        try:
            ns_ips = resolve_ips(ns_host, resolver)
        except Exception:
            continue
        if not ns_ips:
            continue
        ns_ip = ns_ips[0]
        # Keep labels unique — nameservers can share a first label
        # (ns1.a.com and ns1.b.com would both be "Auth:ns1").
        short = ns_host.split(".")[0]
        label = f"Auth:{short}"
        n = 2
        while label in used:
            label = f"Auth:{short}#{n}"
            n += 1
        used.add(label)
        resolvers.append((label, ns_ip))
    return tuple(resolvers)  # immutable: a cached list a caller edits is a trap


# ── DNS timing ────────────────────────────────────────────────────────────────

def time_query(label, ns_ip, domain, rtype, timeout):
    r = build_resolver(ns_ip, timeout)
    start = time.monotonic()
    err = None
    try:
        r.resolve(domain, rtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        pass  # "no such record" is an answer, and it was timed
    except Exception as e:
        err = str(e)
    return label, (time.monotonic() - start) * 1000, err


def bar(ms, max_ms=500, width=20):
    filled = int(min(ms / max_ms, 1.0) * width)
    b = "█" * filled + "░" * (width - filled)
    if ms < 100:  color = C.GREEN
    elif ms < 250: color = C.YELLOW
    else:          color = C.RED
    return f"{color}{b}{C.RESET}"


def do_dns_timing(domain, resolver, timeout=5.0):
    print_section_header("DNS TIMING", C.MAGENTA)

    resolvers = get_resolver_list(domain, resolver)
    if len(resolvers) == len(PROPAGATION_RESOLVERS):
        print(f"  {warn('No authoritative nameserver found — public resolvers only')}")

    results = {}
    with Pool(max_workers=len(resolvers)) as ex:
        futures = {
            ex.submit(time_query, label, ip, domain, "A", timeout): label
            for label, ip in resolvers
        }
        for fut in as_completed(futures):
            label, ms, err = fut.result()
            results[label] = (ms, err)

    print(f"  {C.DIM}Query type: A  |  bar scale: 0–500ms{C.RESET}\n")
    for label, ip in resolvers:
        ms, err = results.get(label, (0, "no result"))
        label_str = f"{label:<22}"
        if err:
            print(f"  {C.DIM}{label_str}  ERROR: {err}{C.RESET}")
        else:
            b = bar(ms)
            ms_str = f"{ms:>6.1f} ms"
            col = C.GREEN if ms < 100 else (C.YELLOW if ms < 250 else C.RED)
            print(f"  {C.DIM}{label_str}{C.RESET}  {b}  {col}{ms_str}{C.RESET}")


# ── Propagation check ─────────────────────────────────────────────────────────

def propagation_query(label, ns_ip, domain, rtype, timeout):
    r = build_resolver(ns_ip, timeout)
    try:
        answers = r.resolve(domain, rtype)
        vals = sorted(set(format_record(rtype, rd) for rd in answers))
        return label, vals, None
    except dns.resolver.NXDOMAIN:
        return label, [], "NXDOMAIN"
    except dns.resolver.NoAnswer:
        return label, [], "NOANSWER"
    except dns.exception.Timeout:
        return label, [], "TIMEOUT"
    except Exception as e:
        return label, [], str(e)


def do_propagation(domain, types, resolver, timeout=5.0):
    print_section_header("PROPAGATION CHECK", C.MAGENTA)

    resolvers = get_resolver_list(domain, resolver)
    if len(resolvers) == len(PROPAGATION_RESOLVERS):
        print(f"  {warn('No authoritative nameserver found — public resolvers only')}")

    check_types = types if types != ALL_TYPES else ["A", "AAAA", "MX", "NS"]

    for rtype in check_types:
        print(f"\n  {C.BOLD}{C.YELLOW}{rtype}{C.RESET}  {C.DIM}{DESCRIPTIONS.get(rtype, '')}{C.RESET}")
        print(f"  {C.DIM}{'─' * 56}{C.RESET}")

        results = {}
        with Pool(max_workers=len(resolvers)) as ex:
            futures = {
                ex.submit(propagation_query, label, ip, domain, rtype, timeout): label
                for label, ip in resolvers
            }
            for fut in as_completed(futures):
                label, vals, err = fut.result()
                results[label] = (vals, err)

        answer_strs = [
            tuple(sorted(v)) for v, e in results.values() if e is None and v
        ]
        top = Counter(answer_strs).most_common(1)
        consensus_vals = set(top[0][0]) if top else set()
        # No answer shared by more than half: geo-DNS/CDN hands out IPs by
        # location, so a difference there is expected, not a propagation fault.
        varies = bool(top) and top[0][1] * 2 <= len(answer_strs)
        miss_col = C.YELLOW if varies else C.RED

        for label, ip in resolvers:
            vals, err = results.get(label, ([], "no result"))
            label_str = f"{label:<22}"
            if err:
                # No record is only normal when nobody has one.
                color = C.DIM if err == "NOANSWER" and not consensus_vals else C.RED
                print(f"  {C.DIM}{label_str}{C.RESET}  {color}{err}{C.RESET}")
            else:
                match = set(vals) == consensus_vals
                indicator = f"{C.GREEN}✔{C.RESET}" if match else f"{miss_col}{'~' if varies else '✘'}{C.RESET}"
                val_str = ", ".join(vals) if vals else "—"
                if len(val_str) > 70: val_str = val_str[:67] + "..."
                col = C.GREEN if match else miss_col
                print(f"  {C.DIM}{label_str}{C.RESET}  {indicator}  {col}{val_str}{C.RESET}")

        if varies:
            print(f"  {warn('Answers vary by location (geo-DNS/CDN) — differences are expected')}")
        elif consensus_vals:
            cs = ", ".join(sorted(consensus_vals))
            if len(cs) > 100: cs = cs[:97] + "..."
            print(f"  {C.DIM}  consensus: {cs}{C.RESET}")



# ── Email header analyser ─────────────────────────────────────────────────────

def unfold_headers(raw):
    """Join folded header lines into one line each.

    A header can span several lines; every line after the first starts with a
    space or tab. Hosts and IPs often sit on those continuation lines, so
    parsing line by line misses them. The first empty line ends the headers:
    what follows is the mail body, where a sender can write anything.
    """
    raw_lines = list(dropwhile(lambda l: not l.strip(), raw.splitlines()))
    # A terminal can turn each pasted CRLF into two line breaks.
    if not any(l.strip() for l in raw_lines[1::2]):
        raw_lines = raw_lines[::2]
    lines = []
    for line in takewhile(bool, raw_lines):
        if line[:1] in (" ", "\t") and lines:
            lines[-1] += " " + line.strip()
        else:
            lines.append(line)
    return lines


def do_mail_headers(raw_headers=None, resolver=None):
    """Parse raw email headers from stdin or a file and analyse the auth results."""
    print_section_header("EMAIL HEADER ANALYSIS", C.MAGENTA)

    cut = False
    if raw_headers is None:
        end_key = "Ctrl+Z and Enter" if sys.platform == "win32" else "Ctrl+D"
        print(f"  {C.DIM}Paste raw email headers below, then press {end_key}:{C.RESET}")
        pasted = sys.stdin.isatty()
        if pasted and sys.platform == "darwin":  # takes no typed line of 1,024 characters or more
            print(f"  {C.DIM}If Ctrl+D does nothing, a line is too long: press Ctrl+C and pipe the headers in.{C.RESET}")
        try:
            raw_headers = sys.stdin.read()
        except KeyboardInterrupt:
            print(f"  {warn('Cancelled')}")
            return
        # Linux drops what a typed line holds past 4,095 bytes, and says nothing.
        cut = pasted and sys.platform == "linux" and any(
            len(l.encode()) >= 4095 for l in raw_headers.splitlines())

    if not raw_headers.strip():
        print(f"  {fail('No headers provided')}")
        return
    # UTF-16 (PowerShell's ">" writes it) puts a NUL beside every plain letter.
    if "\0" in raw_headers[:10]:
        print(f"  {fail('Headers are not UTF-8 text — save them as UTF-8')}")
        return
    if cut:
        print(f"  {warn('The terminal cut off a very long line, so results may be missing — pipe the headers in')}")

    lines = [printable(l) for l in unfold_headers(raw_headers)]

    # ── Authentication-Results ──
    auth_blocks = [l for l in lines
                   if re.match(r"^Authentication-Results:", l, re.IGNORECASE)]

    if auth_blocks:
        print(f"\n  {C.BOLD}Authentication-Results{C.RESET}")
        print(f"  {C.DIM}  Trust only those your own mail server added, normally no. 1: a sender can forge the rest{C.RESET}")
        for n, block in enumerate(auth_blocks, 1):
            # Microsoft 365 leaves the server name out and starts with the results.
            server = re.match(r"[^:]*:\s*([^\s;=]+)\s*(?:\d+\s*)?;", block)
            print(f"  {C.DIM}  {n}.  {'says it is from ' + server.group(1) if server else 'names no server'}{C.RESET}")
            # SPF
            spf = re.search(r"\bspf=(\w+)", block, re.IGNORECASE)
            if spf:
                r = spf.group(1).lower()
                col = C.GREEN if r == "pass" else (C.YELLOW if r in ("neutral", "softfail") else C.RED)
                print(f"  {col}SPF     {r}{C.RESET}")

            # DKIM
            # One result per ";" part. Gmail names the signer with header.i=@dom,
            # most others with header.d=dom.
            for part in block.split(";"):
                m = re.search(r"\bdkim=(\w+)", part, re.IGNORECASE)
                if not m:
                    continue
                d = (re.search(r"header\.d=(\S+)", part, re.IGNORECASE)
                     or re.search(r"header\.i=\S*@(\S+)", part, re.IGNORECASE))
                signer = d.group(1) if d else "?"
                r = m.group(1).lower()
                col = C.GREEN if r == "pass" else C.RED
                print(f"  {col}DKIM    {r}  (d={signer}){C.RESET}")

            # DMARC
            dmarc = re.search(r"\bdmarc=(\w+)", block, re.IGNORECASE)
            if dmarc:
                r = dmarc.group(1).lower()
                col = C.GREEN if r == "pass" else C.RED
                print(f"  {col}DMARC   {r}{C.RESET}")
    else:
        print(f"  {C.DIM}  No Authentication-Results header found{C.RESET}")

    # ── Received hops ──
    received = [l for l in lines if re.match(r"^Received:", l, re.IGNORECASE)]
    if received:
        print(f"\n  {C.BOLD}Received hops ({len(received)}){C.RESET}")
        for i, hop in enumerate(received, 1):
            # Extract from/by
            # Not the end of a host name: mail.example.by is a host in Belarus.
            frm = re.search(r"[\s:]from\s+(\S+)", hop, re.IGNORECASE)
            by  = re.search(r"[\s:]by\s+(\S+)",   hop, re.IGNORECASE)
            frm_str = frm.group(1) if frm else "?"
            by_str  = by.group(1)  if by  else "?"
            print(f"  {C.DIM}  {i}.{C.RESET}  {frm_str}  {C.DIM}→{C.RESET}  {by_str}")

    # ── Key headers ──
    print(f"\n  {C.BOLD}Key headers{C.RESET}")
    key_headers = ["From", "To", "Subject", "Date", "Message-ID",
                   "Return-Path", "Reply-To", "X-Mailer", "X-Originating-IP"]
    for h in key_headers:
        for line in lines:
            if line.lower().startswith(h.lower() + ":"):
                val = line[len(h)+1:].strip()
                if len(val) > 80: val = val[:77] + "..."
                print(f"  {C.DIM}{h:<20}{C.RESET}  {val}")
                break

    # ── Originating IP check ──
    IP4_RE = r"(\d{1,3}(?:\.\d{1,3}){3})"

    def is_public(ip):
        # Skip hops like "localhost [127.0.0.1]" added by a local spam filter.
        try:
            return ipaddress.ip_address(ip).is_global
        except ValueError:
            return False

    orig_ip = next(
        (ip for l in lines if l.lower().startswith("x-originating-ip:")
         for ip in re.findall(IP4_RE, l) if is_public(ip)),
        None
    ) or next(
        (ip for l in lines if re.match(r"^Received:", l, re.IGNORECASE)
         # Microsoft 365 writes (1.2.3.4). After "by" comes the server that took the mail.
         for ip in re.findall(r"[\[(]" + IP4_RE + r"[\])]",
                              re.split(r"[\s:]by\s", l, flags=re.IGNORECASE)[0]) if is_public(ip)),
        None
    )

    if orig_ip:
        print(f"\n  {C.BOLD}Originating IP: {orig_ip}{C.RESET}")
        rev = reverse_ip(orig_ip)
        results = [rbl_check_one(rev, rbl, resolver) for rbl in RBL_LISTS]
        listed = [rbl for rbl, hit, _ in results if hit]
        if listed:
            for rbl in listed:
                print(f"  {fail(f'Originating IP listed on {rbl}')}")
        elif rbl_verdict(results) == "?":
            print(f"  {warn('Originating IP could not be checked on any blacklist')}")
        elif rbl_verdict(results) == "partial":
            refused = ", ".join(rbl for rbl, _, err in results if err)
            print(f"  {warn(f'Originating IP not listed where checked, but no answer from {refused}')}")
        else:
            print(f"  {ok(f'Originating IP clean on all {len(results)} blacklists')}")
    else:
        print(f"\n  {info('No public IPv4 sender address in the headers — blacklists not checked')}")


# ── Bulk summary table ────────────────────────────────────────────────────────

def print_summary_table(summary_rows):
    """Print a one-line-per-domain summary of all check results."""
    if not summary_rows:
        return

    # Header
    col_domain  = 35
    col_a       = 16
    col_ssl     = 12
    col_http    = 8
    col_dmarc   = 10
    col_dkim    = 12
    col_rbl     = 8
    col_cdn     = 16

    # Measured, not guessed: every cell below is printed as two spaces + the
    # padded value, so hardcoded rules drifted shorter than the rows they frame.
    cols  = (col_domain, col_a, col_ssl, col_http,
             col_dmarc, col_dkim, col_rbl, col_cdn)
    width = sum(cols) + 2 * len(cols)
    rule  = "─" * (width - 2)

    print(f"\n\n{C.BOLD}{C.CYAN}{'═' * width}{C.RESET}")
    print(f"{C.BOLD}{C.WHITE}  BULK SUMMARY{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}{'═' * width}{C.RESET}")

    hdr = (
        f"  {'DOMAIN':<{col_domain}}"
        f"  {'A RECORD':<{col_a}}"
        f"  {'SSL EXPIRY':<{col_ssl}}"
        f"  {'HTTP':<{col_http}}"
        f"  {'DMARC':<{col_dmarc}}"
        f"  {'DKIM':<{col_dkim}}"
        f"  {'RBL':<{col_rbl}}"
        f"  {'CDN/HOST':<{col_cdn}}"
    )
    print(f"\n{C.BOLD}{C.DIM}{hdr}{C.RESET}")
    print(f"  {C.DIM}{rule}{C.RESET}")

    for row in summary_rows:
        domain   = row.get("domain",   "—")[:col_domain]
        a_rec    = row.get("a",        "—")[:col_a]
        ssl_exp  = row.get("ssl",      "—")
        http_st  = row.get("http",     "—")
        dmarc    = row.get("dmarc",    "—")
        dkim     = row.get("dkim",     "—")[:col_dkim]
        rbl      = row.get("rbl",      "—")
        cdn      = row.get("cdn",      "—")[:col_cdn]

        def ssl_color(v):
            if v.startswith("ERR") or v in ("—", "untrusted"): return C.RED
            try:
                d = int(v.rstrip("d"))
                return C.RED if d < 14 else (C.YELLOW if d < 30 else C.GREEN)
            except ValueError:
                return C.GREEN

        http_color  = (C.RED    if http_st[0] in "45" or http_st in ("—","ERR")
                       else C.YELLOW if http_st.startswith("3") else C.GREEN)
        dmarc_base  = dmarc.rstrip("*")
        dmarc_color = (C.GREEN if dmarc_base == "reject"
                       else C.YELLOW if dmarc_base in ("quarantine", "ERR") else C.RED)
        dkim_color  = (C.YELLOW if dkim in ("?", "—", "unguessed")
                       else C.RED if dkim in ("revoked", "malformed", "cname-err") else C.GREEN)
        rbl_color   = (C.GREEN if rbl == "clean"
                       else C.YELLOW if rbl in ("partial", "?", "—") else C.RED)

        line = (
            f"  {C.WHITE}{domain:<{col_domain}}{C.RESET}"
            f"  {C.DIM}{a_rec:<{col_a}}{C.RESET}"
            f"  {ssl_color(ssl_exp)}{ssl_exp:<{col_ssl}}{C.RESET}"
            f"  {http_color}{http_st:<{col_http}}{C.RESET}"
            f"  {dmarc_color}{dmarc:<{col_dmarc}}{C.RESET}"
            f"  {dkim_color}{dkim:<{col_dkim}}{C.RESET}"
            f"  {rbl_color}{rbl:<{col_rbl}}{C.RESET}"
            f"  {C.DIM}{cdn:<{col_cdn}}{C.RESET}"
        )
        print(line)

    print(f"  {C.DIM}{rule}{C.RESET}")
    if any(r.get("dmarc", "").endswith("*") for r in summary_rows):
        print(f"  {C.DIM}DMARC * = no record of its own; policy taken from the parent domain{C.RESET}")
    print(f"  {C.DIM}{len(summary_rows)} domain(s){C.RESET}\n")


def dkim_verdict(found, wildcard, ns_state):
    """One word for the summary's DKIM column.

    found: [(selector, txt, status)]; wildcard: (txt, status) or None;
    ns_state: dkim_namespace_state() result, only needed when nothing was found.
    """
    if wildcard:
        # Judge the wildcard like any other hit; "*" stands in for a selector.
        found = found + [("*", wildcard[0], wildcard[1])]
    statuses = [status for _, _, status in found]
    ok_sels = [s for s, _, status in found if status == "ok"]
    if ok_sels:
        return ok_sels[0]
    if "dangling" in statuses:
        return "cname-err"
    if found:
        return "revoked" if "revoked" in statuses else "malformed"
    if ns_state == "present":
        return "unguessed"  # keys exist, just not under any selector we know
    # "?" not "—": an unmatched selector is unknown, not known-absent.
    return "?"


def collect_summary_row(domain, dns_results, resolver, timeout, dkim_selector=None):
    """Collect summary data for a domain non-interactively."""
    row = {"domain": domain}

    # The columns need A, NS and CNAME even when -r left them out.
    missing = [t for t in ("A", "NS", "CNAME") if t not in dns_results]
    if missing:
        dns_results = {**dns_results, **query_domain(domain, missing, resolver)}

    # A record
    a_data = dns_results.get("A", {})
    if a_data.get("status") == "ok" and a_data.get("records"):
        row["a"] = a_data["records"][0][1]  # first IP
    else:
        row["a"] = "ERR" if a_data.get("status") == "error" else "—"

    # SSL expiry
    try:
        cert, _ = ssl_get_cert(domain, timeout, verify=True)
        days = cert_days_left(cert.get("notAfter", ""))
        row["ssl"] = f"{days}d" if days is not None else "ERR"
    except ssl.SSLCertVerificationError:
        # Reachable but not trusted: expired shows as negative days, so it
        # can be told apart from self-signed/wrong-name ("untrusted").
        try:
            cert, _ = ssl_get_cert(domain, timeout, verify=False)
            days = cert_days_left(cert.get("notAfter", ""))
            row["ssl"] = f"{days}d" if days is not None and days < 0 else "untrusted"
        except Exception:
            row["ssl"] = "ERR"
    except Exception:
        row["ssl"] = "ERR"

    # HTTP status
    try:
        _, code, _, err = http_check_one(f"https://{domain}", timeout=timeout)
        row["http"] = str(code) if code else "ERR"
    except Exception:
        row["http"] = "ERR"

    # DMARC policy
    try:
        records, source = dmarc_lookup(domain, resolver)
        if not records:
            row["dmarc"] = "missing"
        elif len(records) > 1:
            row["dmarc"] = "invalid"  # RFC 7489 §6.6.3: the set is ignored
        else:
            _, policy = dmarc_policy(records[0], inherited=source != domain)
            # "*" marks a policy taken from the parent domain (see dmarc_lookup).
            row["dmarc"] = (policy or "found") + ("*" if source != domain else "")
    except Exception:
        row["dmarc"] = "ERR"  # lookup failed: unknown, not missing

    # DKIM — probe provider-derived and common selectors
    dkim_found, _, _, _, dkim_wild = check_dkim(
        domain, resolver, extra_selectors=[dkim_selector], quick=True)
    ns_state = (dkim_namespace_state(domain, resolver)
                if not dkim_found and not dkim_wild else None)
    row["dkim"] = dkim_verdict(dkim_found, dkim_wild, ns_state)

    # RBL — quick check on first A IP
    a_ip = row["a"]
    if a_ip == "ERR":
        row["rbl"] = "?"
    elif a_ip != "—":
        rev = reverse_ip(a_ip)
        row["rbl"] = rbl_verdict(
            [rbl_check_one(rev, rbl, resolver) for rbl in RBL_LISTS])
    else:
        row["rbl"] = "—"

    # CDN
    field_map = {}
    for rtype in ("NS", "A", "CNAME"):
        data = dns_results.get(rtype, {})
        field_map[rtype.lower()] = (
            [r[1] for r in data.get("records", [])] if data.get("status") == "ok" else []
        )
    if field_map["a"]:
        field_map["ptr"] = ptr_names(field_map["a"][0], resolver)
    detected = detect_cdn(field_map)
    row["cdn"] = ", ".join(sorted(detected)) if detected else "—"

    return row


# ── DNSSEC validation ─────────────────────────────────────────────────────────

def dnssec_resolver(ns, lifetime):
    """A resolver on ns with Checking Disabled (CD), so broken signatures still
    let us read the DS and DNSKEY records and say what is wrong with them."""
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [ns]
    r.lifetime = lifetime
    r.set_flags(dns.flags.RD | dns.flags.CD)
    return r


def dnssec_query(name, ns, timeout, cd=False):
    """Ask ns for name's A records with DNSSEC data; returns the response."""
    req = dns.message.make_query(name, dns.rdatatype.A, want_dnssec=True)
    req.flags |= dns.flags.AD | (dns.flags.CD if cd else 0)
    resp, _ = dns.query.udp_with_fallback(req, ns, timeout=timeout)
    return resp


# RFC 8624: algorithms and DS digests that must not or should not be used.
WEAK_DNSSEC_ALGS = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1",
                    7: "RSASHA1-NSEC3-SHA1", 12: "ECC-GOST"}
WEAK_DS_DIGESTS = {1: "SHA-1", 3: "GOST"}


def do_dnssec(domain, resolver, ad_server=None):
    print_section_header("DNSSEC VALIDATION", C.MAGENTA)

    # Whether a zone is signed is best judged by a resolver that actually
    # validates. Honour --resolver when the user named one, since then they
    # are testing that resolver; otherwise ask a known validating one,
    # because many system and corporate resolvers do not validate.
    # When 1.1.1.1 is blocked, fall back to the system resolver.
    servers = [ad_server] if ad_server else ["1.1.1.1"] + [
        str(n) for n in resolver.nameservers[:1] if str(n) != "1.1.1.1"]
    timeout = resolver.lifetime
    resp = None
    for ns in servers:
        try:
            resp = dnssec_query(domain, ns, timeout)
            break
        except Exception as e:
            print(f"  {warn(f'{ns} did not answer: {e}')}")
    if resp is None:
        print(f"  {fail('No resolver answered — try another --resolver')}")
        return
    if ns != servers[0]:
        print(f"  {info(f'Using the system resolver {ns} — it may not validate DNSSEC')}")
    if resp.rcode() == dns.rcode.NXDOMAIN:
        alias = next((r for r in resp.answer if r.rdtype == dns.rdatatype.CNAME), None)
        if alias:
            target = str(alias[0].target).rstrip(".")
            print(f"  {fail(f'{domain} is an alias (CNAME) to {target}, which does not resolve (NXDOMAIN)')}")
        else:
            print(f"  {fail(f'{domain} does not exist (NXDOMAIN)')}")
        return

    # DS and DNSKEY exist only at the top of a zone, never at www.example.com.
    cd = dnssec_resolver(ns, timeout)
    try:
        zone = zone_of(domain, cd)
    except Exception:
        zone = domain
    if zone != domain:
        print(f"  {C.DIM}  {domain} is inside zone {zone} — checking the zone's keys{C.RESET}")

    ds_found = dnskey_found = lookup_failed = False
    weak = set()
    try:
        for r in cd.resolve(zone, "DS"):
            ds_found = True
            print(f"  {C.DIM}  DS     tag={r.key_tag}  alg={r.algorithm}  digest_type={r.digest_type}{C.RESET}")
            if r.digest_type in WEAK_DS_DIGESTS:
                weak.add(f"DS digest {WEAK_DS_DIGESTS[r.digest_type]} ({r.digest_type})")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        pass
    except Exception as e:
        lookup_failed = True
        print(f"  {info(f'DS lookup failed: {e}')}")
    try:
        keys = cd.resolve(zone, "DNSKEY")
        dnskey_found = True
        ksks = sum(1 for r in keys if r.flags & 0x0001)  # SEP bit = KSK
        algs = sorted({int(r.algorithm) for r in keys})
        print(f"  {C.DIM}  DNSKEY {ksks} KSK, {len(keys) - ksks} ZSK  alg={','.join(map(str, algs))}{C.RESET}")
        weak |= {f"algorithm {WEAK_DNSSEC_ALGS[a]} ({a})" for a in algs if a in WEAK_DNSSEC_ALGS}
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        pass
    except Exception as e:
        lookup_failed = True
        print(f"  {info(f'DNSKEY lookup failed: {e}')}")

    if weak:
        print(f"  {warn('Outdated crypto (RFC 8624): ' + ', '.join(sorted(weak)) + ' — move to algorithm 13 and SHA-256 digests')}")
    # A failed lookup is not a missing record: let the SERVFAIL and AD
    # verdicts below speak instead (resolvers that ignore CD fail here).
    if lookup_failed:
        pass
    elif not ds_found and not dnskey_found:
        print(f"  {warn(f'{zone} is not signed — DNSSEC is not in use (optional; it guards against forged answers)')}")
        return
    elif not ds_found:
        print(f"  {warn('Zone is signed but the parent has no DS record — nobody validates it; add the DS at the registrar')}")
        return
    elif not dnskey_found:
        print(f"  {fail('BROKEN: the parent has a DS record but the zone has no DNSKEY — validating resolvers will fail to resolve it')}")
        return
    else:
        print(f"  {ok('DS at the parent and DNSKEY in the zone')}")

    if resp.rcode() == dns.rcode.SERVFAIL:
        # SERVFAIL that goes away with CD means the signatures failed to validate.
        try:
            unchecked = dnssec_query(domain, ns, timeout, cd=True).rcode() != dns.rcode.SERVFAIL
        except Exception:
            unchecked = False
        if unchecked:
            print(f"  {fail(f'BROKEN: signatures fail validation at {ns} — users of validating resolvers cannot reach {domain}')}")
        else:
            print(f"  {fail(f'{ns} answers SERVFAIL even without validation — a nameserver problem, or {ns} ignores the checking-disabled flag')}")
        return

    # Signatures arrive with the answer, or with the denial when there is no A.
    for rrset in resp.answer + resp.authority:
        if rrset.rdtype == dns.rdatatype.RRSIG:
            for sig in rrset:
                expires = datetime.fromtimestamp(sig.expiration, timezone.utc).strftime("%Y-%m-%d")
                print(f"  {C.DIM}  RRSIG  covers {dns.rdatatype.to_text(sig.type_covered)}  "
                      f"alg={sig.algorithm}  expires {expires}{C.RESET}")
    if resp.flags & dns.flags.AD:
        print(f"  {ok(f'AD (Authenticated Data) flag set — chain of trust validated by {ns}')}")
    elif any(rrset.rdtype == dns.rdatatype.CNAME for rrset in resp.answer):
        # AD covers the whole chain, so one unsigned zone along it clears the flag.
        target = str(resp.resolve_chaining().canonical_name).rstrip(".")
        print(f"  {warn(f'{zone} is signed, but {domain} is an alias for {target}, so the answer as a whole is not validated')}")
        print(f"  {C.DIM}  Usually the alias leads into a zone that is not signed{C.RESET}")
    else:
        print(f"  {warn(f'AD flag not set — {ns} may not validate DNSSEC')}")


# ── Port scan ─────────────────────────────────────────────────────────────────

COMMON_PORTS = [
    (21,   "FTP"),
    (22,   "SSH"),
    (25,   "SMTP"),
    (53,   "DNS"),
    (80,   "HTTP"),
    (110,  "POP3"),
    (143,  "IMAP"),
    (443,  "HTTPS"),
    (465,  "SMTPS"),
    (587,  "Submission"),
    (993,  "IMAPS"),
    (995,  "POP3S"),
    (1433, "MSSQL"),
    (3306, "MySQL/MariaDB"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
    (8080, "HTTP-alt"),
    (8443, "HTTPS-alt"),
    (8888, "HTTP-alt2"),
]

def scan_port(ip, port, timeout=2):
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.close()
        return port, True
    except Exception:
        return port, False

def do_port_scan(domain, resolver, timeout=2):
    print_section_header("PORT SCAN", C.MAGENTA)

    ips = a_records(domain, resolver)

    for ip in ips:
        print(f"\n  {C.BOLD}IP: {ip}{C.RESET}")
        open_ports = []
        with Pool(max_workers=20) as ex:
            futures = {ex.submit(scan_port, ip, port, timeout): (port, label)
                       for port, label in COMMON_PORTS}
            for fut in as_completed(futures):
                port, label = futures[fut]
                _, is_open = fut.result()
                if is_open:
                    open_ports.append((port, label))

        open_ports.sort()
        if not open_ports:
            print(f"  {C.DIM}  No common ports open{C.RESET}")
        else:
            for port, label in open_ports:
                risk = ""
                if port in (21, 3306, 1433, 5432, 6379, 3389):
                    risk = f"  {C.YELLOW}⚠ potentially exposed{C.RESET}"
                print(f"  {C.GREEN}✔  {port:<6}{C.DIM}{label}{C.RESET}{risk}")


# ── Certificate chain check ───────────────────────────────────────────────────

def cert_cn(dn):
    """CN from an openssl subject/issuer line ("C=BE, O=X, CN=Y" or "/C=BE/CN=Y")."""
    dn = printable(dn)
    m = re.search(r"CN\s*=\s*([^,/]+)", dn)
    return m.group(1).strip() if m else dn.strip()


def do_cert_chain(domain, timeout=8):
    print_section_header("CERTIFICATE CHAIN", C.MAGENTA)
    try:
        import subprocess
        result = subprocess.run(
            ["openssl", "s_client", "-connect", f"{domain}:443",
             "-showcerts", "-servername", domain],
            input=b"", capture_output=True, timeout=timeout + 2
        )
        output = result.stdout.decode(errors="replace")

        # Count certificates in chain
        certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                           output, re.DOTALL)
        if not certs:
            print(f"  {fail('Could not retrieve certificate chain (openssl not available or connection failed)')}")
            return

        print(f"  {info(f'Chain length: {len(certs)} certificate(s)')}")

        # openssl prints " N s:<subject>" then "   i:<issuer>" for each cert sent.
        pairs = re.findall(r"^\s*(\d+) s:(.*)\n\s*i:(.*)$", output, re.MULTILINE)
        for n, subj, _ in pairs:
            label = "Leaf" if n == "0" else "Intermediate"
            print(f"  {C.DIM}  [{n}] {label:<12}: {cert_cn(subj)}{C.RESET}")
        if pairs:
            # The last cert's issuer is the root the client must already trust.
            print(f"  {C.DIM}      Signed by   : {cert_cn(pairs[-1][2])}{C.RESET}")

        # Verify chain
        try:
            ssl_get_cert(domain, timeout, verify=True)
            print(f"  {ok('Certificate chain validates successfully')}")
        except ssl.SSLCertVerificationError as e:
            print(f"  {fail(f'Chain validation failed: {e}')}")

    except FileNotFoundError:
        # openssl not available — fall back to ssl module only
        try:
            ssl_get_cert(domain, timeout, verify=False)  # connectivity check
            try:
                ssl_get_cert(domain, timeout, verify=True)
                print(f"  {ok('Certificate chain validates successfully')}")
                print(f"  {C.DIM}  Install openssl CLI for detailed chain inspection{C.RESET}")
            except ssl.SSLCertVerificationError as e:
                print(f"  {fail(f'Chain validation failed: {e}')}")
        except Exception as e:
            print(f"  {fail(f'Chain check failed: {e}')}")
    except Exception as e:
        print(f"  {fail(f'Chain check failed: {e}')}")


# ── Reverse DNS consistency ───────────────────────────────────────────────────

def do_rdns(domain, resolver):
    print_section_header("REVERSE DNS CONSISTENCY", C.MAGENTA)

    ips = a_records(domain, resolver)

    for ip in ips:
        print(f"\n  {C.BOLD}IP: {ip}{C.RESET}")
        try:
            rev = dns.reversename.from_address(ip)
            ptr_answers = resolver.resolve(rev, "PTR")
            for ptr in ptr_answers:
                ptr_host = str(ptr).rstrip(".")
                print(f"  {C.DIM}  PTR → {ptr_host}{C.RESET}")

                # Forward confirm: does the PTR host resolve back to the same IP?
                try:
                    fwd_answers = resolver.resolve(ptr_host, "A")
                    fwd_ips = [str(r) for r in fwd_answers]
                    if ip in fwd_ips:
                        print(f"  {ok(f'Forward-confirmed: {ptr_host} → {ip}')}")
                    else:
                        fwd_str = ", ".join(fwd_ips)
                        print(f"  {fail(f'Mismatch: {ptr_host} resolves to {fwd_str}, not {ip}')}")
                except Exception as e:
                    print(f"  {warn(f'Could not forward-confirm {ptr_host}: {e}')}")

                # Check if PTR matches or is related to the queried domain
                ptr_l = ptr_host.lower()
                if ptr_l == domain or ptr_l.endswith("." + domain):
                    print(f"  {ok(f'PTR matches domain {domain}')}")
                else:
                    print(f"  {info(f'PTR does not match {domain} — may be hosting provider PTR (normal for shared hosting)')}")

        except dns.resolver.NXDOMAIN:
            print(f"  {fail('No PTR record — reverse DNS not configured')}")
        except dns.resolver.NoAnswer:
            print(f"  {fail('No PTR record — reverse DNS not configured')}")
        except Exception as e:
            print(f"  {fail(f'PTR lookup failed: {e}')}")


# ── CAA ───────────────────────────────────────────────────────────────────────

# Tags a CA may know. A critical (flag 128) tag outside this set blocks issuance.
CAA_KNOWN_TAGS = {"issue", "issuewild", "iodef", "issuemail", "issuevmc",
                  "contactemail", "contactphone"}


def find_caa(domain, resolver):
    """Climb from domain towards the root as a CA does (RFC 8659).

    Returns (name, owner, records) for the first name with CAA, or
    (None, None, []). owner is where the records live: name itself, or the
    end of its CNAME chain, which the resolver follows as RFC 8659 asks.
    A lookup failure raises: CAs must refuse to issue then, so we must not
    guess past it.
    """
    labels = domain.rstrip(".").split(".")
    for i in range(len(labels)):
        name = ".".join(labels[i:])
        try:
            answers = resolver.resolve(name, "CAA")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        owner = str(answers.canonical_name).rstrip(".")
        # A value that is not UTF-8 must not read as a failed lookup.
        return name, owner, [(r.flags, r.tag.decode(errors="replace").lower(),
                              printable(r.value.decode(errors="replace"))) for r in answers]
    return None, None, []


def caa_issuers(records, tag):
    """CAs named by issue or issuewild records; [] means no CA may issue."""
    cas = [v.split(";")[0].strip() for _, t, v in records if t == tag]
    return [c for c in cas if c]


def do_caa_check(domain, resolver):
    print_section_header("CAA — WHO MAY ISSUE CERTIFICATES", C.MAGENTA)
    try:
        name, owner, records = find_caa(domain, resolver)
    except Exception as e:
        print(f"  {fail(f'CAA lookup failed: {e} — CAs must refuse to issue until it works')}")
        return

    if not name:
        print(f"  {warn('No CAA record on this name or any parent — any CA may issue')}")
        return
    via = f" (found on {owner} via CNAME — its owner controls this policy)" if owner.lower() != name.lower() else ""
    if name == domain.rstrip("."):
        print(f"  {info(f'CAA set for {name}{via}')}")
    else:
        print(f"  {info(f'No CAA on {domain} — the set for parent {name} applies{via}')}")
    for flags, tag, value in records:
        print(f"  {C.DIM}  [flags {flags}]  {tag} = {value}{C.RESET}")

    unknown = [t for f, t, _ in records if f & 128 and t not in CAA_KNOWN_TAGS]
    if unknown:
        print(f"  {fail('Critical tag CAs do not know: ' + ', '.join(unknown) + ' — no CA will issue')}")

    has_issue = any(t == "issue" for _, t, _ in records)
    has_wild = any(t == "issuewild" for _, t, _ in records)
    if has_issue:
        cas = caa_issuers(records, "issue")
        print(f"  {ok('Certificates: ' + ', '.join(cas)) if cas else warn('Certificates: no CA may issue')}")
    else:
        print(f"  {warn('No issue tag — any CA may issue normal certificates')}")
    # Without issuewild, the issue tags (or their absence) cover wildcards too.
    if has_wild:
        cas = caa_issuers(records, "issuewild")
        print(f"  {ok('Wildcards: ' + ', '.join(cas)) if cas else info('Wildcards: no CA may issue')}")
    elif has_issue:
        print(f"  {info('Wildcards: same CAs as above (no issuewild tag)')}")

    iodef = [v for _, t, v in records if t == "iodef"]
    if iodef:
        print(f"  {info('Violation reports go to ' + ', '.join(iodef))}")


# ── IPv6 readiness ────────────────────────────────────────────────────────────

def do_ipv6(domain, resolver):
    print_section_header("IPv6 READINESS", C.MAGENTA)

    # AAAA record
    aaaa_ips = []
    try:
        answers = resolver.resolve(domain, "AAAA")
        aaaa_ips = [str(r) for r in answers]
        print(f"  {ok(f'{len(aaaa_ips)} AAAA record(s) found')}")
        for ip in aaaa_ips:
            print(f"  {C.DIM}  {ip}{C.RESET}")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        print(f"  {fail('No AAAA record — domain not reachable over IPv6')}")
    except Exception as e:
        print(f"  {warn(f'AAAA lookup failed: {e}')}")

    # MX IPv6
    print(f"\n  {C.BOLD}Mail stack IPv6{C.RESET}")
    try:
        mx_answers = resolver.resolve(domain, "MX")
        mx_hosts = [(r.preference, str(r.exchange).rstrip(".")) for r in mx_answers]
        for prio, host in sorted(mx_hosts):
            if not host:
                print(f"  {info(NULL_MX_NOTE)}")
                continue
            try:
                mx6 = resolver.resolve(host, "AAAA")
                ipv6s = [str(r) for r in mx6]
                print(f"  {ok(f'[prio {prio}] {host} has AAAA: {ipv6s[0]}')}")
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                print(f"  {warn(f'[prio {prio}] {host} — no AAAA record')}")
            except Exception as e:
                print(f"  {warn(f'[prio {prio}] {host} — AAAA lookup failed: {e}')}")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        print(f"  {C.DIM}  No MX records to check{C.RESET}")
    except Exception as e:
        print(f"  {warn(f'MX lookup failed: {e}')}")

    # PTR for IPv6 IPs
    if aaaa_ips:
        print(f"\n  {C.BOLD}IPv6 PTR records{C.RESET}")
        for ip in aaaa_ips:
            try:
                rev = dns.reversename.from_address(ip)
                ptr_answers = resolver.resolve(rev, "PTR")
                for ptr in ptr_answers:
                    ptr_name = str(ptr).rstrip(".")
                    print(f"  {ok(f'{ip} → {ptr_name}')}")
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                print(f"  {warn(f'{ip} — no PTR record')}")
            except Exception as e:
                print(f"  {warn(f'{ip} — PTR lookup failed: {e}')}")



# ── Config file ───────────────────────────────────────────────────────────────

CONFIG_PATH = os.path.expanduser("~/.dns_lookup.conf")

DEFAULT_CONFIG = """\
[defaults]
# resolver =
timeout = 5.0
hide_empty = false
no_color = false

[checks]
# Default checks to always run (comma-separated)
# Example: always_run = whois,mail-audit,ssl
always_run =

[rbl]
# Extra RBL lists to check (comma-separated, in addition to built-ins)
extra_lists =

[subdomains]
# Extra subdomains to probe (comma-separated, in addition to built-ins)
extra_subs =
"""

def load_config():
    cfg = configparser.ConfigParser()
    if os.path.exists(CONFIG_PATH):
        cfg.read(CONFIG_PATH, encoding="utf-8-sig")  # Windows would guess cp1252; Notepad may add a BOM
    return cfg


# Flags that participate in --all-checks (and the only ones always_run may set)
ALL_CHECK_FLAGS = [
    "whois", "mail_audit", "axfr", "http", "ssl", "rbl", "cdn",
    "mx_ports", "subdomains", "dns_timing", "propagation", "dnssec",
    "portscan", "cert_chain", "rdns", "ipv6", "verify_subdomains", "caa",
]


def apply_config(args, cfg):
    """Apply config file defaults — CLI flags always win."""
    if cfg.has_section("defaults"):
        d = cfg["defaults"]

        if not args.resolver and d.get("resolver"):
            args.resolver = d.get("resolver")

        # None means no --timeout was typed; main fills the default afterwards.
        if args.timeout is None and d.get("timeout"):
            try:
                args.timeout = positive(float)(d.get("timeout"))
            except (ValueError, argparse.ArgumentTypeError) as e:
                print(f"{C.YELLOW}Config: timeout ignored: {e}{C.RESET}", file=sys.stderr)

        if not args.hide_empty and d.getboolean("hide_empty", fallback=False):
            args.hide_empty = True

        if not args.no_color and d.getboolean("no_color", fallback=False):
            args.no_color = True

    # Always-run checks
    if cfg.has_section("checks"):
        always = cfg["checks"].get("always_run", "")
        for flag in [f.strip() for f in always.split(",") if f.strip()]:
            attr = flag.replace("-", "_")
            if attr in ALL_CHECK_FLAGS:
                setattr(args, attr, True)
            else:
                print(f"{C.YELLOW}Config: always_run ignores unknown check '{flag}'{C.RESET}",
                      file=sys.stderr)

    # Extra entries, appended to the built-in lists before any check runs.
    for section, key, target in (("rbl", "extra_lists", RBL_LISTS),
                                 ("subdomains", "extra_subs", COMMON_SUBDOMAINS)):
        if cfg.has_section(section):
            extra = [v.strip() for v in cfg[section].get(key, "").split(",")]
            target.extend(v for v in extra if v and v not in target)


def create_default_config():
    if os.path.exists(CONFIG_PATH):
        print(f"{C.YELLOW}Config already exists: {CONFIG_PATH}{C.RESET}")
        return
    with open(CONFIG_PATH, "w") as f:
        f.write(DEFAULT_CONFIG)
    print(f"{C.GREEN}Created default config: {CONFIG_PATH}{C.RESET}")
    print(f"{C.DIM}Edit it to set your preferred resolver, always-on checks, etc.{C.RESET}")


# ── Watch mode ────────────────────────────────────────────────────────────────

def flatten_results(results):
    """Return a stable string representation of DNS results for diffing."""
    out = {}
    for rtype, data in sorted(results.items()):
        if data["status"] == "ok":
            out[rtype] = sorted(v for _, v, _f in data["records"])
        else:
            out[rtype] = [data["status"]]
    return out


def diff_results(old, new):
    """Return (added, removed) dicts of changed record values per rtype."""
    added   = {}
    removed = {}
    all_types = set(old) | set(new)
    for rtype in sorted(all_types):
        old_vals = set(old.get(rtype, []))
        new_vals = set(new.get(rtype, []))
        if old_vals != new_vals:
            if new_vals - old_vals:
                added[rtype]   = sorted(new_vals - old_vals)
            if old_vals - new_vals:
                removed[rtype] = sorted(old_vals - new_vals)
    return added, removed


def print_diff(added, removed):
    if not added and not removed:
        return False
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"\n  {C.BOLD}{C.YELLOW}── CHANGE DETECTED  {ts} {'─' * 28}{C.RESET}")
    for rtype, vals in removed.items():
        for v in vals:
            print(f"  {C.RED}−  {rtype:<8}  {v}{C.RESET}")
    for rtype, vals in added.items():
        for v in vals:
            print(f"  {C.GREEN}+  {rtype:<8}  {v}{C.RESET}")
    return True


def do_watch(domains, types, resolver, interval, args):
    """Continuously re-query and highlight changes."""
    print(f"\n{C.BOLD}{C.WHITE}Watch mode — interval {interval}s  (Ctrl+C to stop){C.RESET}")
    print(f"{C.DIM}Querying: {', '.join(types)}{C.RESET}")

    prev = {}
    first_run = True

    while True:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if not first_run:
            print(f"\n{C.DIM}── poll {ts} {'─' * 40}{C.RESET}")

        any_change = False
        for domain in domains:
            results = query_domain(domain, types, resolver)
            # A failed query says nothing about the records: leave it out, so
            # one timeout doesn't show as a change and back.
            known = prev.get(domain, {})
            flat  = {**known, **{t: v for t, v in flatten_results(results).items()
                                 if results[t]["status"] != "error"}}
            prev[domain] = flat

            if first_run:
                print_domain_header(domain)
                display_results(domain, results, hide_empty=args.hide_empty)
            else:
                # A type that failed until now: show it, but not as a change.
                for t in flat:
                    if t not in known:
                        print(f"  {C.GREEN}{domain}  {t} answers now: {', '.join(flat[t])}{C.RESET}")
                        any_change = True
                added, removed = diff_results({**flat, **known}, flat)
                if added or removed:
                    print(f"\n  {C.BOLD}{C.WHITE}{domain}{C.RESET}")
                    print_diff(added, removed)
                    any_change = True

        if not first_run and not any_change:
            print(f"  {C.DIM}No changes{C.RESET}")

        first_run = False
        time.sleep(interval)


# ── Comparison mode ───────────────────────────────────────────────────────────

def _pad(s, width):
    """Pad string to width, ignoring ANSI escape codes in length calculation."""
    visible_len = len(re.sub(r"\033\[[0-9;]*m", "", s))
    return s + " " * max(0, width - visible_len)


def do_compare(domain_a, domain_b, types, resolver):
    """Query two domains and print a side-by-side diff of their DNS records."""
    # Auto-size columns to terminal width
    # Layout: 2(indent) + 8(type) + 2(gap) + col + 2(gap) + 1(│) + 2(gap) + col + 1(margin)
    try:
        term_width = max(80, os.get_terminal_size().columns)
    except OSError:
        term_width = 120
    overhead    = 2 + 8 + 2 + 2 + 1 + 2 + 1   # fixed characters
    col         = max(20, (term_width - overhead) // 2)
    total_width = 8 + 2 + col + 2 + 1 + 2 + col

    # Header box
    print(f"\n{C.BOLD}{C.CYAN}┌{'─' * (total_width + 2)}┐{C.RESET}")
    da = display_name(domain_a)[:col]
    db = display_name(domain_b)[:col]
    left  = f"  {C.WHITE}{da}{C.CYAN}"
    right = f"  {C.WHITE}{db}{C.CYAN}"
    sep   = f"{C.CYAN}│{C.RESET}"
    print(f"{C.BOLD}{C.CYAN}│{C.RESET}  {C.DIM}{'TYPE':<8}{C.RESET}  {_pad(left, col + 9)}  {sep}  {right}")
    print(f"{C.BOLD}{C.CYAN}└{'─' * (total_width + 2)}┘{C.RESET}")

    results_a = query_domain(domain_a, types, resolver)
    results_b = query_domain(domain_b, types, resolver)

    flat_a = flatten_results(results_a)
    flat_b = flatten_results(results_b)

    all_types = [t for t in types if t in set(flat_a) | set(flat_b)]
    failed = [t for t in all_types
              if "error" in (results_a[t]["status"], results_b[t]["status"])]

    sep_line = f"  {C.DIM}{'─' * 8}  {'─' * col}  {C.CYAN}│{C.DIM}  {'─' * col}{C.RESET}"

    for rtype in all_types:
        vals_a = flat_a.get(rtype, [])
        vals_b = flat_b.get(rtype, [])

        if not vals_a and not vals_b:
            continue

        same = set(vals_a) == set(vals_b)

        # Separator line between record type groups
        print(sep_line)

        max_rows = max(len(vals_a), len(vals_b), 1)
        for row in range(max_rows):
            rtype_label = f"{C.BOLD}{C.YELLOW}{rtype}{C.RESET}" if row == 0 else ""
            a_val = vals_a[row] if row < len(vals_a) else ""
            b_val = vals_b[row] if row < len(vals_b) else ""

            a_raw = a_val[:col] if a_val else "—"
            b_raw = b_val[:col] if b_val else "—"

            if rtype in failed:
                a_disp = f"{C.YELLOW}{a_raw}{C.RESET}"
                b_disp = f"{C.YELLOW}{b_raw}{C.RESET}"
            elif same:
                a_disp = f"{C.GREEN}{a_raw}{C.RESET}"
                b_disp = f"{C.GREEN}{b_raw}{C.RESET}"
            else:
                if a_val and a_val not in set(vals_b):
                    a_disp = f"{C.RED}{a_raw}{C.RESET}"
                elif not a_val:
                    a_disp = f"{C.DIM}—{C.RESET}"
                else:
                    a_disp = f"{C.GREEN}{a_raw}{C.RESET}"

                if b_val and b_val not in set(vals_a):
                    b_disp = f"{C.RED}{b_raw}{C.RESET}"
                elif not b_val:
                    b_disp = f"{C.DIM}—{C.RESET}"
                else:
                    b_disp = f"{C.GREEN}{b_raw}{C.RESET}"

            type_col = _pad(rtype_label, 8)
            a_col    = _pad(a_disp, col)
            print(f"  {type_col}  {a_col}  {C.CYAN}│{C.RESET}  {b_disp}")

    print(sep_line)

    # Summary
    changed = [t for t in all_types if t not in failed and flat_a.get(t) != flat_b.get(t)]
    same_ct = len(all_types) - len(changed) - len(failed)
    print()
    if failed:
        print(f"  {C.YELLOW}⚠  Could not compare, lookup failed: {', '.join(failed)}{C.RESET}")
    if changed:
        print(f"  {C.YELLOW}⚠  Differences in: {', '.join(changed)}{C.RESET}")
    if same_ct:
        print(f"  {C.DIM}✔  {same_ct} type(s) identical{C.RESET}")
    print()



# ── JSON output ───────────────────────────────────────────────────────────────

def to_json(all_results):
    out = {}
    for domain, results in all_results.items():
        out[domain] = {}
        for rtype, data in results.items():
            if data["status"] == "ok":
                out[domain][rtype] = [
                    dict(ttl=ttl, **fields) for ttl, _display, fields in data["records"]
                ]
            else:
                out[domain][rtype] = {"error": data["status"], "msg": data.get("msg", "")}
    return json.dumps(out, indent=2)


# ── Resolver builder ──────────────────────────────────────────────────────────

def build_resolver(nameserver=None, timeout=5.0):
    r = dns.resolver.Resolver(configure=not nameserver)  # no system settings needed then
    r.lifetime = timeout
    if nameserver:
        try:
            resolved_ip = str(ipaddress.ip_address(nameserver))
        except ValueError:
            try:
                # Resolve hostname to an IPv4 or IPv6 address
                infos = socket.getaddrinfo(nameserver, 53, proto=socket.IPPROTO_UDP)
                resolved_ip = infos[0][4][0]
            except socket.gaierror as e:
                print(f"{C.RED}Error: could not resolve resolver hostname '{nameserver}': {e}{C.RESET}")
                sys.exit(1)
        r.nameservers = [resolved_ip]
    return r


# ── CLI ───────────────────────────────────────────────────────────────────────

def positive(cast):
    """argparse type: a number above 0 (--watch 0 meant "off", -5 crashed, --timeout nan never ended)."""
    def check(text):
        value = cast(text)
        if not 0 < value < float("inf"):
            raise argparse.ArgumentTypeError(f"must be greater than 0 and finite, got {text}")
        return value
    return check


def build_parser():
    p = argparse.ArgumentParser(
        description="Comprehensive DNS lookup tool",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""Examples:
  dns_lookup.py example.com
  dns_lookup.py example.com -r A MX TXT
  dns_lookup.py -f domains.txt
  dns_lookup.py example.com --whois
  dns_lookup.py example.com --mail-audit
  dns_lookup.py example.com --mail-audit --dkim-selector selector1
  dns_lookup.py example.com --axfr
  dns_lookup.py example.com --http
  dns_lookup.py example.com --ssl
  dns_lookup.py example.com --rbl
  dns_lookup.py example.com --cdn
  dns_lookup.py example.com --mx-ports
  dns_lookup.py example.com --subdomains
  dns_lookup.py example.com --dns-timing
  dns_lookup.py example.com --propagation -r A MX
  dns_lookup.py example.com --all-checks
  dns_lookup.py example.com --all-checks --output report.txt
""")
    p.add_argument("domains",          nargs="*", help="One or more domain names")
    p.add_argument("-f", "--file",     help="Text file with one domain per line")
    p.add_argument("-r", "--records",  nargs="+", metavar="TYPE", default=ALL_TYPES,
                   help=f"Record types to query (default: all)\nAvailable: {' '.join(ALL_TYPES)}")
    p.add_argument("--resolver",       help="DNS resolver IP or hostname (default: system)")
    p.add_argument("--timeout",        type=positive(float), default=None,
                   help="Query timeout in seconds (default: 5)")
    p.add_argument("--hide-empty",     action="store_true",
                   help="Don't show record types with no data")
    p.add_argument("--no-color",       action="store_true", help="Disable color output")
    p.add_argument("--json",           action="store_true", help="Output DNS records as JSON")
    p.add_argument("--output",         metavar="FILE",
                   help="Save output to file (in addition to stdout)")

    p.add_argument("--whois",          action="store_true",
                   help="Show WHOIS info (requires: pip3 install python-whois)")
    p.add_argument("--mail-audit",     action="store_true",
                   help="Analyse SPF, DKIM, DMARC + deliverability score")
    p.add_argument("--dkim-selector",  help="Extra DKIM selector to check")
    p.add_argument("--axfr",           action="store_true",
                   help="Attempt zone transfer on all NS")
    p.add_argument("--verify-subdomains", action="store_true",
                   help="AXFR the zone, then check each subdomain responds and belongs to the owner")
    p.add_argument("--zone-file",      metavar="FILE",
                   help="Saved AXFR output (dig axfr) to verify instead of a live "
                        "transfer; implies --verify-subdomains, one domain only")
    p.add_argument("--http",           action="store_true",
                   help="Check HTTP/HTTPS reachability and follow redirects")
    p.add_argument("--ssl",            action="store_true",
                   help="Check SSL/TLS certificate (expiry, issuer, SANs, match)")
    p.add_argument("--rbl",            action="store_true",
                   help=f"Check IPs against {len(RBL_LISTS)} spam blacklists")
    p.add_argument("--cdn",            action="store_true",
                   help="Detect CDN or hosting provider from NS/A/CNAME records")
    p.add_argument("--mx-ports",       action="store_true",
                   help="Check MX hosts for open ports 25/465/587")
    p.add_argument("--subdomains",     action="store_true",
                   help=f"Probe {len(COMMON_SUBDOMAINS)} common subdomains for A/AAAA/CNAME")
    p.add_argument("--dns-timing",     action="store_true",
                   help="Measure query response time across public resolvers + auth NS")
    p.add_argument("--propagation",    action="store_true",
                   help="Check propagation across public resolvers + authoritative NS")
    p.add_argument("--all-checks",     action="store_true",
                   help="Run all checks")
    alone = p.add_mutually_exclusive_group()  # each of these takes over the run
    alone.add_argument("--mail-headers", action="store_true",
                   help="Analyse raw email headers (paste from stdin)")
    p.add_argument("--summary",        action="store_true",
                   help="Print one-line-per-domain summary table at end (best with -f)")
    p.add_argument("--dnssec",         action="store_true",
                   help="Validate DNSSEC chain of trust")
    p.add_argument("--portscan",       action="store_true",
                   help=f"Scan {len(COMMON_PORTS)} common ports on domain A record IPs")
    p.add_argument("--cert-chain",     action="store_true",
                   help="Verify full SSL certificate chain")
    p.add_argument("--rdns",           action="store_true",
                   help="Check reverse DNS consistency (PTR forward-confirmed)")
    p.add_argument("--ipv6",           action="store_true",
                   help="Check IPv6 readiness (AAAA, MX IPv6, PTR)")
    p.add_argument("--caa",            action="store_true",
                   help="Show which CAs may issue certificates (CAA, parents included)")
    alone.add_argument("--watch",      type=positive(int), metavar="SECONDS",
                   help="Re-query every N seconds and highlight changes")
    alone.add_argument("--compare",     nargs=2, metavar=("DOMAIN_A", "DOMAIN_B"),
                   help="Compare DNS records of two domains side by side")
    p.add_argument("--init-config",     action="store_true",
                   help=f"Create default config file at {CONFIG_PATH}")
    return p


def to_ascii_domain(name):
    """Lowercase, drop the trailing dot, and turn í/ð/þ names into punycode
    (ísland.is → xn--sland-ysa.is), which HTTP, TLS and certificates expect.
    Returns None for a name that cannot be encoded (empty label, too long),
    for a URL, IP address, email address, name with a port or list of names, and for the
    letters Python's 2003 rules turn into another domain's name (straße.de →
    strasse.de): ß, final sigma and the two zero-width joiners.
    """
    name = name.strip().lower().rstrip(".")
    if re.search(r"[\s/:@,?ß\u03c2\u200c\u200d]|^[\d.]+$", name):
        return None
    try:
        return name.encode("idna").decode("ascii")
    except UnicodeError:
        return None


def load_domains_from_file(path):
    try:
        with open(path, encoding="utf-8-sig") as f:  # Notepad may add a BOM
            # Strip first: a comment line may be indented.
            lines = [l.strip() for l in f]
        return [l for l in lines if l and not l.startswith("#")]
    except FileNotFoundError:
        print(f"{C.RED}Error: file not found: {path}{C.RESET}")
        sys.exit(1)
    except UnicodeDecodeError:
        print(f"{C.RED}Error: {path} is not UTF-8 text — save it as UTF-8{C.RESET}")
        sys.exit(1)
    except OSError as e:
        print(f"{C.RED}Error: cannot read {path}: {e.strerror}{C.RESET}")
        sys.exit(1)


class Tee:
    """Write to both stdout and a file."""
    def __init__(self, filepath):
        self.terminal = sys.stdout
        # Line by line: --watch runs for days and may be killed.
        self.logfile  = open(filepath, "w", encoding="utf-8", buffering=1)

    def write(self, msg):
        self.terminal.write(msg)
        # Strip ANSI codes for file output
        clean = re.sub(r"\033\[[0-9;]*m", "", msg)
        self.logfile.write(clean)

    def flush(self):
        self.terminal.flush()
        self.logfile.flush()

    def close(self):
        self.logfile.close()


def main():
    # Windows writes redirected output as cp1252, which has no box characters.
    # StringIO (the tests) has no reconfigure.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    # Mail headers piped in: UTF-8 too, with or without a BOM, and an odd byte
    # must not stop the report.
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8-sig", errors="replace")
    parser = build_parser()
    args = parser.parse_args()

    # Load and apply config file (CLI flags override)
    # Apply to a copy, so a bad value leaves none of the config half-applied.
    try:
        trial = argparse.Namespace(**vars(args))
        apply_config(trial, load_config())
        args = trial
    except (configparser.Error, ValueError) as e:
        print(f"Config ignored ({CONFIG_PATH}): {e}", file=sys.stderr)
    if args.timeout is None:
        args.timeout = 5.0

    # Handle --init-config
    if args.init_config:
        create_default_config()
        sys.exit(0)

    if args.json and args.mail_headers:
        print("Error: --json does not work with --mail-headers", file=sys.stderr)
        sys.exit(1)

    # Before Tee replaces stdout: --output still colours the screen copy.
    if args.no_color or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        no_color()

    if args.output and os.path.exists(args.output):
        inputs = [p for p in (args.file, args.zone_file) if p and os.path.exists(p)]
        if args.mail_headers:
            inputs.append(sys.stdin.fileno())  # "< mail.txt"; samefile takes a number too
        if any(os.path.samefile(args.output, p) for p in inputs):
            print(f"{C.RED}Error: --output would overwrite the input file {args.output}{C.RESET}")
            sys.exit(1)

    domains = list(args.domains)
    if args.file:
        domains += load_domains_from_file(args.file)
    bad = [d for d in domains if not to_ascii_domain(d)]
    if bad:
        # Quoted: an empty or whitespace-only entry printed as nothing at all,
        # so the warning named no name and read like a bug in the tool.
        shown = ', '.join(repr(d) for d in bad)
        print(f"{C.YELLOW}Warning: invalid domain names skipped: {shown}{C.RESET}\n"
              "Give a plain name like example.com, not a URL, IP or email address; write names with ß in their xn-- form.",
              file=sys.stderr)
    # dict.fromkeys drops repeats (after lowercasing) and keeps the order.
    domains = list(dict.fromkeys(a for a in map(to_ascii_domain, domains) if a))

    if not domains and not args.compare and not args.mail_headers:
        parser.print_help()
        if len(sys.argv) == 1:
            sys.exit(0)  # bare run: help is the answer, not an error
        print(f"\n{C.RED}Error: provide at least one domain or use -f <file>{C.RESET}")
        sys.exit(1)

    types = [t.upper() for t in args.records]
    invalid = [t for t in types if t not in ALL_TYPES]
    if invalid:
        print(f"{C.YELLOW}Warning: unknown record types ignored: {', '.join(invalid)}{C.RESET}", file=sys.stderr)
        types = [t for t in types if t in ALL_TYPES]
        # Querying nothing would print an empty report and still say "Done",
        # which reads exactly like a domain with no records at all.
        if not types:
            print(f"{C.RED}Error: no valid record types left in -r{C.RESET}")
            sys.exit(1)

    resolver = build_resolver(args.resolver, args.timeout)
    # --resolver may be a hostname; build_resolver has already turned it into
    # an IP, and dns.query.udp needs an IP.
    ad_server = (str(resolver.nameservers[0])
                 if args.resolver and resolver.nameservers else None)

    checks = {f: getattr(args, f, False) or args.all_checks for f in ALL_CHECK_FLAGS}
    # Standalone flags — not included in --all-checks
    checks["mail_headers"] = args.mail_headers
    file_zone = None
    if args.zone_file:
        if len(domains) != 1:
            print(f"{C.RED}Error: --zone-file needs exactly one domain, the zone's own{C.RESET}")
            sys.exit(1)
        try:
            file_zone = load_zone_file(args.zone_file, domains[0])
        except ValueError as e:
            print(f"{C.RED}Error: {e}{C.RESET}")
            sys.exit(1)
        checks["verify_subdomains"] = True
    checks["summary"]      = args.summary
    run_watch   = args.watch
    run_compare = args.compare
    if run_compare:
        pair = [to_ascii_domain(d) for d in run_compare]
        if not all(pair):
            print(f"{C.RED}Error: invalid domain name in --compare{C.RESET}")
            sys.exit(1)

    mode = "--watch" if run_watch else "--compare" if run_compare else "--json" if args.json else None
    if mode:
        skipped = [f for f, on in checks.items() if on and f != "mail_headers"]
        if args.json and mode != "--json":
            skipped.append("json")
        if run_compare and domains:
            skipped.append(f"{len(domains)} other domain(s)")
        if skipped:
            print(f"Note: {mode} prints DNS records only; skipped: {', '.join(skipped)}",
                  file=sys.stderr)

    # Opening empties the file, so only once every input is read and checked.
    tee = None
    if args.output:
        try:
            tee = Tee(args.output)
        except OSError as e:
            print(f"{C.RED}Error: cannot write {args.output}: {e.strerror}{C.RESET}")
            sys.exit(1)
        sys.stdout = tee

    if not args.json and not run_compare and domains:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ns = args.resolver or "system"
        print(f"\n{C.BOLD}{C.WHITE}DNS Lookup  {C.DIM}{ts}  resolver={ns}{C.RESET}")
        print(f"{C.DIM}Querying {len(domains)} domain(s) for: {', '.join(types)}{C.RESET}")
        if args.output:
            print(f"{C.DIM}Saving output to: {args.output}{C.RESET}")

    # ── Watch mode ──
    if run_watch:
        do_watch(domains, types, resolver, run_watch, args)  # ends with Ctrl+C

    # ── Compare mode ──
    if run_compare:
        do_compare(pair[0], pair[1], types, resolver)
        if tee:
            sys.stdout = tee.terminal
            tee.close()
        sys.exit(0)

    all_results = {}
    total = len(domains)

    for i, domain in enumerate(domains, 1):

        if not args.json:
            print_domain_header(domain, i, total)

        results = query_domain(domain, types, resolver)
        all_results[domain] = results

        if not args.json:
            display_results(domain, results, hide_empty=args.hide_empty)

            if checks["whois"]:       do_whois(domain)
            if checks["mail_audit"]:  do_mail_audit(domain, resolver, dkim_selector=args.dkim_selector)
            # A zone file stands in for the transfer; --axfr still tests the live one.
            zone = file_zone
            if checks["axfr"] or (checks["verify_subdomains"] and zone is None):
                live = do_axfr(domain, resolver)
                if zone is None:
                    zone = live
            if checks["verify_subdomains"]:
                do_verify_subdomains(domain, zone, resolver, timeout=args.timeout)
            if checks["http"]:        do_http_check(domain, timeout=args.timeout)
            if checks["ssl"]:         do_ssl_check(domain, timeout=args.timeout)
            if checks["rbl"]:         do_rbl_check(domain, resolver)
            if checks["cdn"]:         do_cdn_detect(domain, resolver)
            if checks["mx_ports"]:    do_mx_ports(domain, resolver)
            if checks["subdomains"]:  do_subdomain_check(domain, resolver)
            if checks["dns_timing"]:  do_dns_timing(domain, resolver, timeout=args.timeout)
            if checks["propagation"]: do_propagation(domain, types, resolver, timeout=args.timeout)
            if checks["dnssec"]:      do_dnssec(domain, resolver, ad_server=ad_server)
            if checks["portscan"]:    do_port_scan(domain, resolver, timeout=2)
            if checks["cert_chain"]:  do_cert_chain(domain, timeout=args.timeout)
            if checks["rdns"]:        do_rdns(domain, resolver)
            if checks["ipv6"]:        do_ipv6(domain, resolver)
            if checks["caa"]:         do_caa_check(domain, resolver)

    # Mail headers — run once interactively, not per-domain
    if checks["mail_headers"]:
        do_mail_headers(resolver=resolver)

    # Bulk summary table
    if checks["summary"] and not args.json:
        # Each row waits on TLS, HTTP and dozens of DNS lookups, so the
        # domains go in parallel; ex.map keeps them in the original order.
        with Pool(max_workers=8) as ex:
            summary_rows = list(ex.map(
                lambda item: collect_summary_row(item[0], item[1],
                                                 resolver, args.timeout, args.dkim_selector),
                all_results.items()))
        print_summary_table(summary_rows)

    if args.json:
        print(to_json(all_results))
    elif domains:
        print(f"\n{C.DIM}Done. {total} domain(s) queried.{C.RESET}\n")

    if tee:
        sys.stdout = tee.terminal
        tee.close()
        print(f"{C.DIM}Output saved to: {args.output}{C.RESET}", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr, flush=True)
        try:
            sys.stdout.flush()
        except OSError:
            pass  # in "| tee log" the same Ctrl+C stops tee
        os._exit(130)  # the shell's code for Ctrl+C; sys.exit waits for running lookups
