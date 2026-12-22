# dns_lookup.py

A comprehensive DNS lookup tool for single domains or bulk lists. Covers standard record queries plus WHOIS, mail security auditing, SSL/TLS inspection, blacklist checking, CDN detection, port scanning, propagation checking, DNSSEC validation, and more.

---

## Requirements

Python 3.11+. Install dependencies with:

```bash
pip3 install -r requirements.txt
```

---

## Usage

```
python3 dns_lookup.py [domains ...] [options]
```

```bash
# Single domain
python3 dns_lookup.py example.com

# Multiple domains
python3 dns_lookup.py example.com another.com third.com

# From a file — one domain per line, lines starting with # are ignored
python3 dns_lookup.py -f domains.txt
```

Example `domains.txt`:
```
# Production sites
example.com
another.com

# Client domains
client1.com
client2.is
```

---

## Options

### General

| Flag | Description |
|------|-------------|
| `-f`, `--file FILE` | Text file with one domain per line |
| `-r`, `--records TYPE [...]` | Record types to query (default: all) |
| `--resolver IP/HOST` | DNS resolver to use (IP or hostname, default: system) |
| `--timeout SECONDS` | Query timeout in seconds (default: 5) |
| `--hide-empty` | Skip record types that return no data |
| `--no-color` | Disable color output |
| `--json` | Output DNS records as JSON |
| `--output FILE` | Save full output to file (ANSI codes stripped); refused when it is also an input: the `-f` or `--zone-file` file, or the mail headers piped in with `<` |
| `--init-config` | Create default config file at `~/.dns_lookup.conf` |

### Checks

| Flag | Description |
|------|-------------|
| `--whois` | Show WHOIS info (registrar, expiry, nameservers) |
| `--mail-audit` | Analyse SPF, DKIM, DMARC + deliverability score |
| `--dkim-selector SEL` | Extra DKIM selector to check alongside common ones |
| `--mail-headers` | Analyse raw email headers pasted from stdin |
| `--axfr` | Attempt zone transfer on all nameservers |
| `--verify-subdomains` | AXFR the zone, then check each subdomain responds and belongs to the owner |
| `--zone-file FILE` | Verify subdomains from saved AXFR output (`dig axfr`) instead of a live transfer |
| `--http` | Check HTTP/HTTPS and follow redirect chain |
| `--ssl` | Check SSL/TLS certificate (protocol, expiry, issuer, SANs, match, trust) |
| `--cert-chain` | Verify full SSL certificate chain |
| `--rbl` | Check IPs against 4 spam blacklists |
| `--cdn` | Detect CDN or hosting provider |
| `--mx-ports` | Check MX hosts for open ports 25/465/587 |
| `--portscan` | Scan 20 common ports on domain A record IPs |
| `--subdomains` | Probe 50+ common subdomains for A/AAAA/CNAME |
| `--dns-timing` | Measure query response time across resolvers |
| `--propagation` | Check propagation across public + authoritative resolvers |
| `--dnssec` | Validate DNSSEC chain of trust |
| `--rdns` | Check reverse DNS consistency (PTR + forward confirmation) |
| `--ipv6` | Check IPv6 readiness (AAAA, MX IPv6, PTR) |
| `--caa` | Show which CAs may issue certificates, with the parent-domain rule |
| `--summary` | Print a one-line-per-domain summary table at end |
| `--all-checks` | Run all checks |

### Utilities

| Flag | Description |
|------|-------------|
| `--watch N` | Re-query every N seconds and highlight changes |
| `--compare A B` | Compare DNS records of two domains side by side |

---

## Record types

All queried by default:

| Type | Description |
|------|-------------|
| `A` | IPv4 address |
| `AAAA` | IPv6 address |
| `MX` | Mail exchange |
| `NS` | Name servers |
| `TXT` | Text records — SPF, DKIM, DMARC, verification tokens |
| `CNAME` | Canonical name alias |
| `SOA` | Start of authority |
| `PTR` | Reverse DNS pointer |
| `SRV` | Service locator |
| `CAA` | Certification Authority Authorization |
| `DNSKEY` | DNSSEC public key |
| `DS` | DNSSEC delegation signer |
| `TLSA` | TLS certificate association (DANE) |
| `NAPTR` | Naming authority pointer (VoIP/SIP) |
| `SSHFP` | SSH fingerprint |

Use `-r` to query specific types only:

```bash
python3 dns_lookup.py example.com -r A MX TXT
```

---

## Feature details

### WHOIS (`--whois`)
Registrar, created/updated/expiry dates, domain status, nameservers. Expiry colour-coded: green (>90 days), yellow (<90), red (<30). When WHOIS gives no data, the script asks the registry over RDAP, the successor of WHOIS, and says so: some registries have no WHOIS server (`.dev`) or are closing it (`.uk`, in May 2027), and some networks block WHOIS. IANA's list says which RDAP server to ask. Requires `python-whois`.

### Mail audit (`--mail-audit`)
**SPF** — detects `+all` / `~all` / `-all`, lists includes, warns if the lookup count, included records counted too, exceeds the RFC limit of 10, and flags an include whose target has no SPF record (receivers may then reject the whole record). A record with no `all` but a `redirect=` is complete, not broken (RFC 7208 §6.1) — `sap.com`, `web.de` and `gmx.net` all publish one — and is judged by the `all` of the record it points to.  
**DMARC** — reports policy (`none`/`quarantine`/`reject`), `pct=` coverage, missing `rua=`.  
**DKIM** — detects the mail provider from MX/SPF and probes its known selectors first, then 52 common ones plus year-named selectors (`2026`, `dkim2026` and the two years before). Flags revoked keys (empty `p=`), collapses a `*._domainkey` wildcard (spotted by probing a made-up selector) into one line instead of one hit per selector, and selectors whose CNAME is published but resolves to nothing — in Microsoft 365 that normally means the `selector1`/`selector2` CNAMEs were created but DKIM signing was never enabled for the domain. Selectors cannot be enumerated via DNS, so when none matches it asks whether `_domainkey.<domain>` exists at all (RFC 8020). NOERROR means keys are published under a selector it could not guess, shown as `unguessed` in the summary table. NXDOMAIN is reported as "probably nothing published" but stays inconclusive, because some DNS hosts (AWS Route 53, for one) answer NXDOMAIN there even when selectors exist. A random sibling name is queried as a control, so wildcards and servers that answer NOERROR for everything do not produce a false "present".  
`--mail-audit` probes all 58 selectors. The `--summary` table stops after the 25 most likely ones, because guessing the whole list costs about 60 DNS queries per domain and a few hundred domains then hammer the resolver hard enough to be rate-limited — which shows up as `?` and reads as the domain's fault. `?` already means "unknown", so pass `--mail-audit` or `--dkim-selector` when you need certainty for one domain.  
**Deliverability score** — combined 0–3 rating (Poor / Weak / Fair / Good). When a lookup failed it says "incomplete" instead of giving a score.

### Email header analyser (`--mail-headers`)
Paste raw email headers from stdin. Parses `Authentication-Results` for SPF/DKIM/DMARC pass/fail, lists every received hop, extracts key headers (From, Return-Path, X-Originating-IP, etc.), and checks the originating IP against the same blacklists as `--rbl` (IPv4 only; it says so when there is none). Useful when a client reports mail going to spam. Results are numbered and show which server they claim to come from: trust only those your own mail server added, normally the first, since a sender can forge the rest. Reading stops at the first empty line, where the mail body starts.

### Zone transfer (`--axfr`)
Attempts AXFR against every IPv4 and IPv6 address of every NS — an open second address of a multi-homed nameserver is just as open. A successful transfer is shown with a question (is this host meant to be allowed?), since it is expected from a host on the nameserver's allow list, and the returned records are dumped once. Refused = pass; a nameserver with one address that never answered is reported as untested, not as safe. That includes IPv6 addresses when this machine has no IPv6, and an address whose transfer is not finished after 30 seconds. A subdomain or an alias (CNAME) is not a zone of its own, so the check names the zone to test instead.

### Subdomain verification (`--verify-subdomains`)
Needs a working zone transfer, so run it from a host your nameservers allow AXFR from. Or transfer the zone where that is allowed, save it, and verify from the file anywhere:

```bash
dig axfr example.com @ns1.example.com > example.com.txt
python3 dns_lookup.py example.com --zone-file example.com.txt
```

`--zone-file` implies `--verify-subdomains` and takes exactly one domain, the zone's own. It reads `dig axfr` output or a BIND zone file; a file with no names under the domain is refused. Add `--axfr` to also test the live transfer. **Only run it against domains you own or are authorised to test.** Every A/AAAA/CNAME name in the zone (except the apex, wildcards and `_underscore` names) is checked in parallel and given one verdict, worst first:

| Verdict | Meaning |
|---|---|
| `DANGLING` | The CNAME, or the last one in a chain of them, leads to a name outside the zone that does not exist, or shows a provider's "unclaimed" page (S3, GitHub Pages, Heroku, Shopify, Fastly). **Subdomain takeover risk.** |
| `UNVERIFIED` | Answers on HTTP/HTTPS but nothing ties it to the domain owner, or its address lookup failed (the detail says so; run it again) |
| `INTERNAL` | Points to a non-public IP (private, loopback, CGNAT…) — leaks internal addressing. Not probed directly, though the web check uses the system resolver and follows redirects, so split-horizon DNS can still reach internal hosts. |
| `DEAD` | No address, a CNAME to a missing name in the zone itself (nobody else can create it), or nothing accepts a connection on 80/443 or the name's own service ports |
| `LIKELY` | Same IP, /24 (/48 for IPv6), or reverse DNS under the domain as the apex |
| `OWNED` | A trusted certificate covers the exact name, or it redirects to the domain |

Names that say what they run get their own protocol checked too, not only the web: `ftp` → 21, `ssh`/`sftp`/`git` → 22, `mail`/`email` → 25/587/465/993, `smtp` → 25/587/465, `mx` → 25, `imap` → 143/993, `pop`/`pop3` → 110/995, `ns`/`dns` → 53, `ldap` → 389/636, `rdp`/`remote` → 3389, `vpn` → 1194/1723, `db`/`mysql`/`postgres`/`sql` → their database port. A digit or dash suffix is ignored (`mail2`, `smtp-out`). An open port makes the name answer; a greeting banner that names the domain counts as `LIKELY`, and a trusted certificate on a TLS port (465/636/993/995) counts as `OWNED`.

Microsoft 365 has customers point these names at its services:

| Name | Points to | Used for |
|---|---|---|
| `autodiscover` | `autodiscover.outlook.com` (US government: `autodiscover-s.office365.us`, China: `autodiscover.partner.outlook.cn`) | Outlook mail settings |
| `enterpriseenrollment` | `enterpriseenrollment-s.manage.microsoft.com` | Intune device enrollment |
| `enterpriseregistration` | `enterpriseregistration.windows.net` | Entra device registration |
| `msoid` | `clientconfig.microsoftonline-p.net` (China: `clientconfig.partner.microsoftonline.cn`) | Sign-in routing |
| `lyncdiscover`, `sip` | `*.online.lync.com` | Skype for Business / Teams |

When one of them is a CNAME to Microsoft, the script asks Microsoft (`login.microsoftonline.com/getuserrealm.srf`) whether the domain it serves (`eu.example.com` for `autodiscover.eu.example.com`) is verified in a Microsoft 365 tenant: yes is `OWNED`, no is `UNVERIFIED` (a stale record left after leaving Microsoft 365). This sends the domain name to Microsoft. A target Microsoft no longer serves (the `online.lync.com` names, since Skype for Business Online was retired) is `DEAD` with a note to remove the record, not `DANGLING`: it sits in Microsoft's own zone, so nobody else can claim it. The US government clouds (GCC High, DoD: `.us` targets) are checked too: their tenants are unknown to the global lookup, so the script also asks `login.microsoftonline.us` before calling a record stale. A Microsoft 365 China (21Vianet: `.cn` targets) name is `LIKELY` without asking Microsoft, whose lookups do not cover those tenants.

`autoconfig` is where Thunderbird and other mail clients look up mail settings (`/mail/config-v1.1.xml`). When it serves one, the report lists the mail servers it names, and says so when the file does not list the domain.

Mail clients may send passwords to `autodiscover` and `autoconfig`, so either one that ends `UNVERIFIED` carries a password warning. When either is a CNAME to a different provider than the domain's MX (say `autoconfig.1984.is` while mail is at `outlook.com`), the report flags it as a likely leftover from an old mail provider. It stays quiet when the MX is a mail filter (Mimecast, Proofpoint and Proofpoint Essentials, Barracuda, Hornetsecurity, Sophos, Trend Micro, Forcepoint, Symantec, Cisco, SpamTitan, SpamExperts, N-able Mail Assure, AppRiver/Zix, Cloudflare Email Security, MailChannels, Mailprotector, GoSecure, MX Guarddog, Securence, FortiMail Cloud), since the filter hides where mail is really read. Microsoft 365's newer `*.mx.microsoft` MX counts as the same provider as `outlook.com`. A `DEAD` name shows the address and CNAME it points to, so a silent host is not mistaken for a missing one.

A trusted certificate proves that whoever controls the name *today* got one issued. After a completed takeover that is the attacker, so read `OWNED` as "no problem found", not as proof. Like the other checks, it is skipped with `--json`.

### HTTP / HTTPS (`--http`)
HEAD request to both `https://` and `http://` (retried with GET if the server answers HEAD with 405/501), manually follows the full redirect chain, prints each hop with its status code. A redirect to anything but `http://` or `https://` is shown, not followed.

### SSL / TLS (`--ssl`)
Connects to port 443 and inspects the certificate: negotiated TLS protocol version, expiry (colour-coded), issuer, SANs, domain-match check, and self-signed detection. Also reports whether the certificate is trusted by validating the chain (flagging expired, self-signed, or hostname-mismatch certs).

### Certificate chain (`--cert-chain`)
Verifies the full certificate chain (leaf + intermediates + root). Catches misconfigured servers that work in browsers but break on some mail clients or APIs. Uses `openssl` CLI if available, falls back to the Python `ssl` module.

### Blacklist / RBL (`--rbl`)
Checks the domain's A record IPs in parallel against 4 lists: Spamhaus ZEN (which covers SBL, XBL/CBL and PBL), SpamCop, Barracuda and UCEPROTECT. Only genuine listing responses (`127.0.0.x`) count as a hit; blocked or rate-limited replies are reported as "could not be checked" rather than false positives. Some lists tell public resolvers "not listed" for every address (Spamhaus does it to 8.8.8.8), so before a list counts as clean it must answer for the test address `127.0.0.2`, which every list carries (RFC 5782); add only lists that do to `extra_lists`. Note that Spamhaus and some other lists refuse queries from large public resolvers — for accurate results, point `--resolver` at a private/local resolver.

### CDN / hosting detection (`--cdn`)
Identifies provider from NS, A and CNAME records and the reverse DNS name of the first address. Covers Cloudflare, AWS CloudFront, Azure, Fastly, Akamai, Google Cloud, Vercel, Netlify, GitHub Pages, Bunny CDN, and Sucuri.

### MX port check (`--mx-ports`)
Resolves each MX host and tests ports 25 (SMTP), 465 (SMTPS), and 587 (Submission) for connectivity. With no MX record at all, mail goes to the domain's own address (RFC 5321 §5.1). A null MX (a single target of `.`, RFC 7505) is reported as a deliberate "this domain accepts no mail", not as a host that failed to resolve.

### Port scan (`--portscan`)
Tests 20 common ports on each A record IP: 21/FTP, 22/SSH, 25/SMTP, 53/DNS, 80/HTTP, 443/HTTPS, 3306/MySQL, 3389/RDP, 5432/PostgreSQL, 6379/Redis, and more. Flags sensitive ports that are open.

### Subdomain probe (`--subdomains`)
Probes 50+ common subdomains (`www`, `mail`, `api`, `vpn`, `admin`, `staging`, `git`, `grafana`, etc.) in parallel for A/AAAA/CNAME records. Three made-up names are tried first: if they resolve, a wildcard record answers for every name, and the report says which names gave the same answer, or that the wildcard's answer changes from name to name and the list cannot be trusted.

### DNS timing (`--dns-timing`)
Measures A record query response time across 6 public resolvers plus authoritative nameservers. Displays an ASCII bar chart — green <100ms, yellow <250ms, red >250ms.

### Propagation check (`--propagation`)
Queries 6 public resolvers + authoritative NS in parallel and compares answers to consensus. Mismatches highlighted in red, and so is a server with no record while others have one. When no answer is shared by more than half the servers, the domain almost certainly hands out IPs by location (geo-DNS/CDN), so differences are shown in yellow with a note instead. Defaults to A/AAAA/MX/NS; use `-r` to specify types.

### DNSSEC validation (`--dnssec`)
Asks a validating resolver — the `--resolver` you gave, else Cloudflare's 1.1.1.1 — about the domain, and reads the DS record at the parent and the DNSKEY records in the zone with checking disabled, so broken signatures cannot hide them. For a subdomain, DS and DNSKEY are checked at the zone it belongs to. The verdict is one of: validated (AD flag set; the RRSIG signatures and their expiry dates are listed), not signed (a warning: DNSSEC is optional), signed but no DS at the parent, **broken** (a DS with no DNSKEY, or a SERVFAIL that goes away with checking disabled: validating resolvers cannot reach the domain), or a domain that does not exist. A name in a signed zone that is an alias (CNAME) into an unsigned one is reported as such: the answer as a whole cannot be validated. It also warns about outdated crypto that RFC 8624 retires: signing algorithms 1, 3, 5, 6, 7 and 12 (RSAMD5, DSA, RSASHA1, GOST) and SHA-1 or GOST DS digests. If 1.1.1.1 does not answer (some networks block it) and no `--resolver` was given, the check falls back to the system resolver and says so, since that resolver may not validate.

### Reverse DNS consistency (`--rdns`)
For each A record IP: looks up the PTR record, forward-confirms the PTR hostname resolves back to the same IP, and checks whether the PTR matches the queried domain. Mismatches are a common cause of mail rejection.

### IPv6 readiness (`--ipv6`)
Checks for AAAA records on the domain, AAAA records on each MX host, and PTR records for all IPv6 addresses.

### CAA (`--caa`)
Finds the CAA set a certificate authority would use: the name's own records, or else the nearest parent's, as RFC 8659 says. A plain `-r CAA` lookup shows only the exact name, so `www.example.com` looks empty even when `example.com` restricts issuance. The check lists the CAs allowed for normal and wildcard certificates (`issue`, `issuewild`), where violation reports go (`iodef`), and warns when no CAA exists anywhere (any CA may issue) or a critical tag no CA knows blocks all issuance. A failed lookup is reported as such: CAs refuse to issue until it works. When a name is a CNAME, the records come from the end of the alias chain, and the check names that host, since whoever runs it controls the policy.

### Bulk summary table (`--summary`)
After processing all domains, prints a compact one-line-per-domain table showing A record, SSL days remaining (negative when expired, `untrusted` for self-signed or wrong-name certificates), HTTP status, DMARC policy (`*` = inherited from the parent domain), DKIM selector found, RBL status, and CDN/hosting provider. Colour-coded for quick scanning. Most useful with `-f domains.txt`.

### Watch mode (`--watch N`)
Re-queries every N seconds and prints only what changed — added values in green, removed in red. First run shows full results; subsequent runs show diffs only. A failed lookup is not a change; a record type that failed from the start is shown once it answers. Ctrl+C to stop.

### Compare mode (`--compare A B`)
Queries two domains and prints a side-by-side table for all record types. Identical values are green; values unique to one side are highlighted in red. A summary line lists which types differ, and which could not be compared because a lookup failed. The table auto-sizes to the terminal width.

### Config file (`--init-config`)
Creates `~/.dns_lookup.conf` with commented defaults. Edit it to set a preferred resolver, default timeout, always-on checks, and extra RBL/subdomain lists. CLI flags always override config values. A `timeout` that is not a number above 0 is ignored with a warning.

```ini
[defaults]
resolver = 1.1.1.1
timeout = 5.0
hide_empty = false

[checks]
# Always run these checks without needing to pass the flag every time
always_run = whois,ssl,mail-audit

[rbl]
extra_lists =

[subdomains]
extra_subs = intranet,erp,crm
```

---

## Examples

```bash
# Standard DNS records
python3 dns_lookup.py example.com

# Specific record types only
python3 dns_lookup.py example.com -r A MX TXT NS

# Bulk lookup with summary table
python3 dns_lookup.py -f domains.txt --summary --hide-empty

# Full audit, save to file
python3 dns_lookup.py example.com --all-checks --output report.txt

# Mail audit with a known DKIM selector
python3 dns_lookup.py example.com --mail-audit --dkim-selector selector1

# Analyse raw email headers (paste when prompted; Ctrl+D to finish, or Ctrl+Z and Enter on Windows)
python3 dns_lookup.py --mail-headers

# The same from the clipboard on a Mac. Pipe very long lines: a Mac terminal hangs on them, a Linux one cuts them off
pbpaste | python3 dns_lookup.py --mail-headers

# Check SSL cert and full chain
python3 dns_lookup.py example.com --ssl --cert-chain

# Check if IPs are blacklisted
python3 dns_lookup.py example.com --rbl

# Port scan
python3 dns_lookup.py example.com --portscan

# DNSSEC validation
python3 dns_lookup.py example.com --dnssec

# Reverse DNS check
python3 dns_lookup.py example.com --rdns

# IPv6 readiness
python3 dns_lookup.py example.com --ipv6

# Propagation check for A and MX only
python3 dns_lookup.py example.com --propagation -r A MX

# Watch for DNS changes every 30 seconds
python3 dns_lookup.py example.com --watch 30

# Compare two domains
python3 dns_lookup.py --compare example.com staging.example.com

# Use a specific resolver
python3 dns_lookup.py example.com --resolver ns1-37.azure-dns.com

# JSON output
python3 dns_lookup.py -f domains.txt --json | jq '.[].MX'

# Save output to file without color
python3 dns_lookup.py -f domains.txt --no-color --output results.txt

# Create config file
python3 dns_lookup.py --init-config
```

---

## Tests

```bash
python3 -m unittest discover
```

The tests run on every push and pull request by `.github/workflows/tests.yml`
against Python 3.11, 3.13 and 3.14 on Linux, 3.14 on Windows, and 3.12 on Linux with dnspython 2.1.0, the oldest supported version. Covers the parsing and verdict logic — TXT joining, SPF/DMARC/DKIM
parsing and the DMARC parent fallback, RBL responses, CDN ranges, AXFR and
SSL verdicts, redirects, email headers, wildcard handling, watch diffs, the
summary columns, config handling and IDN names. DNS and network calls are
faked, so the suite needs no network and runs in about a second.

```bash
python3 live_checks.py
```

This runs the checks against real public domains instead and looks for the right
answer. It needs the network. `.github/workflows/live.yml` runs it on Windows on
every push to `main`, apart from the tests, since an outage elsewhere can fail it.

---

## Notes

- All record types for a domain are queried at once, so an unreachable resolver costs one timeout per domain, not one per type.
- Domains with non-ASCII letters (`ísland.is`) are converted to punycode (`xn--sland-ysa.is`) for every check; headers show both forms.
- Propagation, RBL, subdomain, port scan, and timing checks run in parallel for speed.
- `--resolver` accepts both IPs and hostnames (e.g. `ns1-37.azure-dns.com`).
- A lookup that fails (timeout, SERVFAIL) is reported as failed, never as a missing record.
- An alias (CNAME) whose target is gone is shown as such, not as a domain that does not exist.
- URLs, IP addresses, email addresses, names with a port and names with `ß` are skipped with a warning: give `example.com`, and the `xn--` form for `ß`. The `-f` file must be UTF-8.
- Warnings about skipped names and types go to stderr, so `--json` output stays valid JSON.
- Control characters in records, certificates, WHOIS and mail headers are shown as `�`, so they cannot alter the terminal.
- `--mail-headers` reads from stdin — pipe a UTF-8 file or paste interactively.
- `--cert-chain` uses the `openssl` CLI if installed, otherwise falls back to the Python `ssl` module.
- `--compare` and `--mail-headers` do not require a domain argument.
- `--watch` and `--compare` show DNS records only; a note on stderr names what they skip: checks, `--json` and, for `--compare`, any other domains. `--watch`, `--compare` and `--mail-headers` cannot be combined, and `--mail-headers` does not take `--json`.
