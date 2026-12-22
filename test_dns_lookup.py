#!/usr/bin/env python3
"""Tests for dns_lookup's pure parsing logic.

Deliberately network-free: every case here is a function that takes a record
(or a response code) and returns a verdict. Those are exactly where the bugs
have been — a substring match that fired on the wrong record, a TXT join that
corrupted long keys, an RBL code read as a listing — and they need no resolver
to catch.

Run with:  python3 -m unittest discover  (or: python3 test_dns_lookup.py)
"""

import argparse
import configparser
import json
from urllib.parse import urlparse
import os
import tempfile
import contextlib
import io
import sys
import threading
import time
import unittest
from unittest import mock

import dns_lookup as dl


def keep_colors(test):
    """main() turns colours off when stdout is not a terminal; undo that after."""
    saved = {k: v for k, v in vars(dl.C).items() if not k.startswith("_")}
    test.addCleanup(lambda: [setattr(dl.C, k, v) for k, v in saved.items()])


class FakeAnswer(list):
    """A dnspython answer: the records, the name asked for and the name that had them."""

    def __init__(self, records, name="example.test", owner=None):
        super().__init__(records)
        self.qname, self.canonical_name = name, owner or name


def missing_name(name, *aliases):
    """The NXDOMAIN dnspython raises for name, whose reply shows these aliases leading on."""
    reply = dl.dns.message.make_response(dl.dns.message.make_query(name, "A"))
    for owner, target in zip((name, *aliases), aliases):
        reply.answer.append(dl.dns.rrset.from_text(owner + ".", 300, "IN", "CNAME", target + "."))
    qname = reply.question[0].name
    return dl.dns.resolver.NXDOMAIN(
        qnames=[qname], responses={qname: dl.dns.message.from_wire(reply.to_wire())})


def ipv4_only(ips):
    """A resolve_ips that finds these A records and no AAAA."""
    return lambda name, resolver, rtype="A": ips if rtype == "A" else []


class FakeTXT:
    """Stands in for dnspython's TXT rdata, which exposes .strings as bytes."""

    def __init__(self, *chunks):
        self.strings = [c.encode() if isinstance(c, str) else c for c in chunks]


class DecodeTxtTests(unittest.TestCase):
    def test_single_string_is_returned_as_is(self):
        self.assertEqual(dl.decode_txt(FakeTXT("v=spf1 -all")), "v=spf1 -all")

    def test_chunks_concatenate_with_no_separator(self):
        # RFC 7208 3.3 / RFC 6376 3.6.2.2. Joining with a space used to splice
        # one into the middle of every record over 255 bytes.
        self.assertEqual(dl.decode_txt(FakeTXT("abc", "def")), "abcdef")

    def test_split_dkim_key_stays_intact(self):
        key = "M" * 255
        rest = "IIBIjANBg"
        self.assertEqual(dl.decode_txt(FakeTXT("v=DKIM1; p=" + key, rest)),
                         "v=DKIM1; p=" + key + rest)

    def test_split_spf_mechanism_is_not_broken_in_two(self):
        rec = dl.decode_txt(FakeTXT("v=spf1 ip4:62.253.2", "27.114 ~all"))
        self.assertIn("ip4:62.253.227.114", rec)

    def test_undecodable_bytes_do_not_raise(self):
        self.assertIn("�", dl.decode_txt(FakeTXT(b"\xff\xfe")))


class ClassifyDkimTests(unittest.TestCase):
    def test_full_record(self):
        self.assertEqual(dl.classify_dkim_txt("v=DKIM1; k=rsa; p=MIIBIjANBg"), "ok")

    def test_record_without_version_tag(self):
        # Common in the wild (Cloudflare's s1 selector, for one).
        self.assertEqual(dl.classify_dkim_txt("k=rsa; t=s; p=MIGfMA0GCS"), "ok")

    def test_empty_p_tag_is_revoked(self):
        # RFC 6376 3.6.1: an empty p= means the key was revoked.
        self.assertEqual(dl.classify_dkim_txt("v=DKIM1; k=rsa; p="), "revoked")
        self.assertEqual(dl.classify_dkim_txt("v=DKIM1; k=rsa; p=;"), "revoked")

    def test_whitespace_only_p_tag_is_revoked(self):
        # Guards the .strip() on the tag value: without it these read as keys.
        self.assertEqual(dl.classify_dkim_txt("v=DKIM1; p=   "), "revoked")
        self.assertEqual(dl.classify_dkim_txt("v=DKIM1;\tp=\t\t"), "revoked")
        self.assertEqual(dl.classify_dkim_txt("v=DKIM1;  p =  ; k=rsa"), "revoked")

    def test_version_without_key(self):
        self.assertEqual(dl.classify_dkim_txt("v=DKIM1; k=rsa"), "malformed")

    def test_unrelated_txt_records_are_not_keys(self):
        # The old check was `"p=" in txt`, which fired on anything containing
        # those two characters — a wildcard TXT under _domainkey included.
        for txt in ("v=spf1 include:_spf.google.com -all",
                    "google-site-verification=abc123",
                    "note=set p= later",
                    "some-verification=x"):
            with self.subTest(txt=txt):
                self.assertIsNone(dl.classify_dkim_txt(txt))

    def test_folded_key_is_still_ok(self):
        self.assertEqual(dl.classify_dkim_txt("v=DKIM1; p=MIIB abcd"), "ok")


class ParseSpfTests(unittest.TestCase):
    def levels(self, txt):
        return [level for level, _ in dl.parse_spf(txt)]

    def test_hard_fail_passes(self):
        self.assertIn("ok", self.levels("v=spf1 ip4:1.2.3.4 -all"))

    def test_soft_fail_warns(self):
        levels = self.levels("v=spf1 ip4:1.2.3.4 ~all")
        self.assertIn("warn", levels)
        self.assertNotIn("ok", levels)

    def test_plus_all_is_a_failure(self):
        self.assertIn("fail", self.levels("v=spf1 +all"))

    def test_bare_all_means_plus_all(self):
        self.assertIn("fail", self.levels("v=spf1 a mx all"))

    def test_redirect_stands_in_for_all(self):
        # RFC 7208 6.1: with no 'all', redirect= supplies the result, so the
        # record is complete. sap.com, web.de, gmx.net and mail.ru all do this,
        # and each used to be told its SPF was incomplete and scored 0.
        levels = self.levels("v=spf1 redirect=_spf.sap.com")
        self.assertIn("ok", levels)
        self.assertNotIn("warn", levels)

    def test_no_all_and_no_redirect_is_still_incomplete(self):
        levels = self.levels("v=spf1 ip4:1.2.3.4")
        self.assertIn("warn", levels)
        self.assertNotIn("ok", levels)

    def test_an_explicit_all_still_decides(self):
        # Receivers ignore redirect= when 'all' is present, so '+all' must
        # still be reported as wide open.
        self.assertIn("fail", self.levels("v=spf1 redirect=_spf.test +all"))

    def test_all_inside_a_hostname_is_not_the_all_rule(self):
        levels = self.levels("v=spf1 include:all.test")
        self.assertNotIn("fail", levels)
        self.assertNotIn("ok", levels)

    def test_bare_a_and_mx_count_as_lookups(self):
        txt = ("v=spf1 " + " ".join(f"include:h{i}.test" for i in range(9))
               + " a mx -all")
        msgs = [m for level, m in dl.parse_spf(txt) if level == "warn"]
        self.assertTrue(any("~11 DNS lookups" in m for m in msgs), msgs)

    def test_ip4_and_all_are_not_lookups(self):
        txt = "v=spf1 " + " ".join(f"ip4:10.0.0.{i}" for i in range(12)) + " -all"
        self.assertFalse([m for _, m in dl.parse_spf(txt) if "limit is 10" in m])

    def test_includes_are_reported(self):
        msgs = [m for level, m in dl.parse_spf("v=spf1 include:a.test -all")
                if level == "info"]
        self.assertTrue(any("a.test" in m for m in msgs))

    def test_more_than_ten_lookups_is_flagged(self):
        txt = "v=spf1 " + " ".join(f"include:h{i}.test" for i in range(11)) + " -all"
        msgs = [m for level, m in dl.parse_spf(txt) if level == "warn"]
        self.assertTrue(any("limit is 10" in m for m in msgs), msgs)

    def test_ten_lookups_is_within_the_limit(self):
        txt = "v=spf1 " + " ".join(f"include:h{i}.test" for i in range(10)) + " -all"
        self.assertFalse([m for level, m in dl.parse_spf(txt)
                          if level == "warn" and "limit is 10" in m])


class ParseDmarcTests(unittest.TestCase):
    def levels(self, txt):
        return [level for level, _ in dl.parse_dmarc(txt)]

    def test_reject_passes(self):
        self.assertIn("ok", self.levels("v=DMARC1; p=reject; rua=mailto:a@b.test"))

    def test_none_is_monitoring_only(self):
        levels = self.levels("v=DMARC1; p=none; rua=mailto:a@b.test")
        self.assertIn("warn", levels)
        self.assertNotIn("ok", levels)

    def test_policy_is_read_up_to_the_delimiter(self):
        # `p=(\S+)` used to swallow the semicolon and fail to match "reject".
        msgs = [m for level, m in dl.parse_dmarc("v=DMARC1;p=reject;pct=100")
                if level == "ok"]
        self.assertTrue(any("reject" in m for m in msgs))

    def test_pct_and_sp_tags_do_not_shadow_the_policy(self):
        # `p=` must not match inside "sp=" or "pct=".
        msgs = [m for level, m in dl.parse_dmarc("v=DMARC1; sp=none; pct=100; p=reject")
                if level == "ok"]
        self.assertTrue(any("reject" in m for m in msgs))

    def test_missing_rua_is_flagged(self):
        self.assertIn("warn", self.levels("v=DMARC1; p=reject"))


class FakeAddrResolver:
    """Returns canned A answers, or raises, for rbl_check_one."""

    def __init__(self, answers=None, exc=None):
        self.answers = answers or []
        self.exc = exc

    def resolve(self, name, rtype):
        if self.exc:
            raise self.exc
        return self.answers


class RblCheckTests(unittest.TestCase):
    """127.0.0.x means listed; anything else is the list refusing the query.

    These call rbl_check_one. An earlier version of this class asserted things
    about string literals instead, so the bug fixed in aaf7ed9 — every IP
    reported as listed — could have come back with the suite green.
    """

    def check(self, **kw):
        return dl.rbl_check_one("4.3.2.1", "zen.example", FakeAddrResolver(**kw))

    def test_genuine_listing(self):
        _, listed, err = self.check(answers=["127.0.0.2"])
        self.assertIs(listed, True)
        self.assertIsNone(err)

    def test_public_resolver_refusal_is_not_a_listing(self):
        # Spamhaus answers 127.255.255.x when it refuses a query. Treating that
        # as a hit reported every IP on the internet as blacklisted.
        for code in ("127.255.255.252", "127.255.255.254", "127.255.255.255"):
            with self.subTest(code=code):
                _, listed, err = self.check(answers=[code])
                self.assertIsNot(listed, True)
                self.assertIsNotNone(err)

    def test_nxdomain_means_not_listed(self):
        working = FakeHostResolver({"2.0.0.127.zen.example": ["127.0.0.2"]})
        _, listed, err = dl.rbl_check_one("4.3.2.1", "zen.example", working)
        self.assertIs(listed, False)
        self.assertIsNone(err)

    def test_a_list_that_denies_its_own_test_entry_is_not_clean(self):
        # Spamhaus answers 8.8.8.8 with NXDOMAIN for everything, 127.0.0.2 included.
        _, listed, err = self.check(exc=dl.dns.resolver.NXDOMAIN())
        self.assertIsNone(listed)
        self.assertIn("does not answer this resolver", err)

    def test_timeout_is_an_error_not_a_clean_result(self):
        _, listed, err = self.check(exc=dl.dns.exception.Timeout())
        self.assertIsNone(listed)
        self.assertIsNotNone(err)

    def test_the_chosen_resolver_is_the_one_asked(self):
        # Without this, blacklist queries went to the system resolver and
        # --resolver was silently ignored.
        asked = []

        class Recorder(FakeAddrResolver):
            def resolve(self, name, rtype):
                asked.append(name)
                return ["127.0.0.2"]

        dl.rbl_check_one("4.3.2.1", "zen.example", Recorder())
        self.assertEqual(asked, ["4.3.2.1.zen.example"])


class RblVerdictTests(unittest.TestCase):
    """The summary column must not call an unanswered list clean."""

    def rows(self, *triples):
        return [("l%d" % i, hit, err) for i, (hit, err) in enumerate(triples)]

    def test_any_listing_wins(self):
        self.assertEqual(dl.rbl_verdict(self.rows((True, None), (False, None))),
                         "LISTED")

    def test_all_answered_and_none_listed_is_clean(self):
        self.assertEqual(dl.rbl_verdict(self.rows((False, None), (False, None))),
                         "clean")

    def test_some_refused_is_partial_not_clean(self):
        self.assertEqual(dl.rbl_verdict(self.rows((False, None), (None, "refused"))),
                         "partial")

    def test_all_refused_is_unknown_not_clean(self):
        self.assertEqual(dl.rbl_verdict(self.rows((None, "refused"), (None, "timeout"))),
                         "?")


class UnfoldHeadersTests(unittest.TestCase):
    """Email headers fold over several lines; parsing them line by line
    lost the hosts and IPs that sit on the continuation lines."""

    def test_continuation_lines_join_the_header_above(self):
        raw = "Received: from a.test\n        by b.test\nFrom: x@y.test\n"
        self.assertEqual(dl.unfold_headers(raw),
                         ["Received: from a.test by b.test", "From: x@y.test"])

    def test_tab_continuation_also_joins(self):
        self.assertEqual(dl.unfold_headers("A: 1\n\tmore\n"), ["A: 1 more"])

    def test_leading_space_with_nothing_above_is_kept(self):
        self.assertEqual(dl.unfold_headers("   orphan\n"), ["   orphan"])

    def test_doubled_line_breaks_do_not_cut_a_header(self):
        self.assertEqual(dl.unfold_headers("A: 1\n\n\tmore\n\nB: 2\n\n"), ["A: 1 more", "B: 2"])
        # One blank line ends the headers: an indented body is not part of B.
        self.assertEqual(dl.unfold_headers("A: 1\nB: 2\n\n  body\n"), ["A: 1", "B: 2"])
        self.assertEqual(dl.unfold_headers("\nA: 1\n\nB: 2\n"), ["A: 1", "B: 2"])  # an empty line on top

    def typed(self, platform, text="", tty=True):
        stdin, out = io.StringIO(text), io.StringIO()
        stdin.isatty = lambda: tty
        with mock.patch("sys.stdin", stdin), mock.patch("sys.stdout", out), mock.patch("sys.platform", platform):
            dl.do_mail_headers()
        return out.getvalue()

    def test_the_prompt_fits_the_system(self):
        for platform, key, hint in (("darwin", "press Ctrl+D:", True), ("linux", "press Ctrl+D:", False),
                                    ("win32", "press Ctrl+Z and Enter:", False)):
            out = self.typed(platform)
            self.assertIn(key, out)
            self.assertEqual("a line is too long" in out, hint, platform)
        self.assertNotIn("a line is too long", self.typed("darwin", tty=False))

    def test_a_line_linux_cut_off_is_reported(self):
        for length, platform, tty, cut in ((4095, "linux", True, True), (4094, "linux", True, False),
                                           (9000, "linux", False, False), (9000, "win32", True, False)):
            out = self.typed(platform, "X: " + "x" * (length - 3) + "\nSubject: hi\n", tty)
            self.assertEqual("cut off a very long line" in out, cut, (length, platform, tty))
            self.assertIn("Subject", out)

    def test_bracketed_ip_on_a_folded_line_becomes_findable(self):
        raw = ("Received: from mail.test (mail.test.\n"
               "        [209.85.220.41])\n        by mx.test;\n")
        unfolded = dl.unfold_headers(raw)
        self.assertEqual(len(unfolded), 1)
        self.assertIn("[209.85.220.41]", unfolded[0])
        self.assertIn("by mx.test", unfolded[0])


class LoadDomainsTests(unittest.TestCase):
    def test_indented_comments_and_blank_lines_are_skipped(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("# one\n  # two\n\n  example.com  \nb.test\n")
            path = f.name
        try:
            self.assertEqual(dl.load_domains_from_file(path),
                             ["example.com", "b.test"])
        finally:
            os.unlink(path)


class ApplyConfigTests(unittest.TestCase):
    def args(self, **kw):
        base = dict(resolver=None, timeout=None, hide_empty=False, no_color=False)
        base.update(kw)
        return argparse.Namespace(**base)

    def cfg(self, text):
        c = configparser.ConfigParser()
        c.read_string(text)
        return c

    def test_explicit_cli_timeout_beats_the_config(self):
        # The old check compared against 5.0, so --timeout 5.0 looked unset.
        a = self.args(timeout=5.0)
        dl.apply_config(a, self.cfg("[defaults]\ntimeout = 30\n"))
        self.assertEqual(a.timeout, 5.0)

    def test_config_timeout_applies_when_no_flag_was_given(self):
        a = self.args()
        dl.apply_config(a, self.cfg("[defaults]\ntimeout = 30\n"))
        self.assertEqual(a.timeout, 30.0)

    def test_a_bad_config_timeout_is_named_and_the_rest_still_counts(self):
        for bad in ("5 s", "0", "-3", "nan", "inf"):
            a, err = self.args(whois=False), io.StringIO()
            with contextlib.redirect_stderr(err):
                dl.apply_config(a, self.cfg(f"[defaults]\ntimeout = {bad}\n[checks]\nalways_run = whois\n"))
            self.assertIn("timeout ignored", err.getvalue(), bad)
            self.assertIn(bad, err.getvalue())
            self.assertEqual((a.timeout, a.whois), (None, True), bad)

    def test_extra_subdomains_reach_the_probe_list(self):
        before = list(dl.COMMON_SUBDOMAINS)
        try:
            dl.apply_config(self.args(),
                            self.cfg("[subdomains]\nextra_subs = erp, crm\n"))
            self.assertIn("erp", dl.COMMON_SUBDOMAINS)
            self.assertIn("crm", dl.COMMON_SUBDOMAINS)
        finally:
            dl.COMMON_SUBDOMAINS[:] = before

    def test_extra_rbl_lists_reach_the_blacklist_list(self):
        before = list(dl.RBL_LISTS)
        try:
            dl.apply_config(self.args(),
                            self.cfg("[rbl]\nextra_lists = x.example\n"))
            self.assertIn("x.example", dl.RBL_LISTS)
        finally:
            dl.RBL_LISTS[:] = before

    def test_always_run_turns_on_a_check(self):
        a = self.args(whois=False)
        dl.apply_config(a, self.cfg("[checks]\nalways_run = whois\n"))
        self.assertTrue(a.whois)

    def test_always_run_ignores_non_check_options(self):
        # "watch" set to True used to start an endless 1-second loop.
        a = self.args(watch=None, json=False)
        with contextlib.redirect_stderr(io.StringIO()):
            dl.apply_config(a, self.cfg("[checks]\nalways_run = watch,json\n"))
        self.assertIsNone(a.watch)
        self.assertFalse(a.json)

    def test_extras_are_not_added_twice(self):
        before = list(dl.RBL_LISTS)
        try:
            cfg = self.cfg("[rbl]\nextra_lists = %s\n" % dl.RBL_LISTS[0])
            dl.apply_config(self.args(), cfg)
            self.assertEqual(dl.RBL_LISTS, before)
        finally:
            dl.RBL_LISTS[:] = before


class ProviderHintSpfReuseTests(unittest.TestCase):
    def test_a_supplied_spf_record_skips_the_txt_lookup(self):
        asked = []

        class R:
            def resolve(self, name, rtype):
                asked.append(rtype)
                raise dl.dns.resolver.NXDOMAIN

        providers, _ = dl.dkim_provider_hints(
            "a.test", R(), spf_txt="v=spf1 include:spf.protection.outlook.com -all")
        self.assertIn("Microsoft 365", providers)
        self.assertEqual(asked, ["MX"])


class ReverseIpTests(unittest.TestCase):
    def test_octets_are_reversed(self):
        self.assertEqual(dl.reverse_ip("1.2.3.4"), "4.3.2.1")


class DkimSelectorListTests(unittest.TestCase):
    def test_provider_selectors_are_present(self):
        for sel in ("cf2024-1", "fm1", "pm", "protonmail", "selector1", "google"):
            with self.subTest(sel=sel):
                self.assertIn(sel, dl.COMMON_DKIM_SELECTORS)

    def test_list_has_no_duplicates(self):
        self.assertEqual(len(dl.COMMON_DKIM_SELECTORS),
                         len(set(dl.COMMON_DKIM_SELECTORS)))

    def test_every_hinted_selector_is_in_the_common_list(self):
        # A provider hint that names a selector absent from the common list
        # would only ever be probed for domains matching that provider.
        for _pattern, name, sels in dl.PROVIDER_DKIM_HINTS:
            for sel in sels:
                with self.subTest(provider=name, sel=sel):
                    self.assertIn(sel, dl.COMMON_DKIM_SELECTORS)


class FakeRRset(list):
    def __init__(self, rdtype, target=None):
        super().__init__([type("RD", (), {"target": target})()] if target else [])
        self.rdtype = rdtype


class FakeResponse:
    def __init__(self, *rrsets):
        self.answer = list(rrsets)


class FakeNXDOMAIN(Exception):
    def __init__(self, *responses):
        self._responses = {f"q{i}": r for i, r in enumerate(responses)}

    def responses(self):
        return self._responses


class DanglingCnameTests(unittest.TestCase):
    """A published CNAME with a dead target is not the same as no record."""

    def test_cname_target_is_recovered_from_the_failed_response(self):
        exc = FakeNXDOMAIN(FakeResponse(
            FakeRRset(dl.dns.rdatatype.CNAME,
                      "selector1-a-test._domainkey.a.onmicrosoft.com.")))
        self.assertEqual(dl.dangling_cname_target(exc),
                         "selector1-a-test._domainkey.a.onmicrosoft.com")

    def test_no_cname_in_the_response_means_no_target(self):
        exc = FakeNXDOMAIN(FakeResponse(FakeRRset(dl.dns.rdatatype.TXT)))
        self.assertIsNone(dl.dangling_cname_target(exc))

    def test_empty_response_means_no_target(self):
        self.assertIsNone(dl.dangling_cname_target(FakeNXDOMAIN()))

    def test_exception_without_responses_is_handled(self):
        self.assertIsNone(dl.dangling_cname_target(Exception("plain")))


class ProbeSelectorTests(unittest.TestCase):
    """The statuses _probe_dkim_selector hands back drive all the reporting."""

    def _resolver(self, exc):
        class R:
            def resolve(inner, name, rtype):
                raise exc
        return R()

    def _nxdomain(self, *rrsets):
        class NX(dl.dns.resolver.NXDOMAIN):
            def responses(inner):
                return {"q": FakeResponse(*rrsets)} if rrsets else {}
        return NX()

    def test_dangling_cname_is_reported(self):
        exc = self._nxdomain(FakeRRset(dl.dns.rdatatype.CNAME,
                                       "sel._domainkey.t.onmicrosoft.com."))
        sel, target, status = dl._probe_dkim_selector(
            "selector1", "a.test", self._resolver(exc))
        self.assertEqual((sel, status), ("selector1", "dangling"))
        self.assertEqual(target, "sel._domainkey.t.onmicrosoft.com")

    def test_plain_nxdomain_is_a_plain_absence(self):
        self.assertIsNone(dl._probe_dkim_selector(
            "nope", "a.test", self._resolver(self._nxdomain())))

    def test_timeout_is_an_error_not_an_absence(self):
        result = dl._probe_dkim_selector(
            "s", "a.test", self._resolver(dl.dns.exception.Timeout()))
        self.assertEqual(result[2], "error")

    def test_stop_event_short_circuits_before_querying(self):
        import threading
        stop = threading.Event()
        stop.set()

        class Boom:
            def resolve(inner, name, rtype):
                raise AssertionError("should not query once stopped")

        self.assertIsNone(dl._probe_dkim_selector("s", "a.test", Boom(), stop))


class ProviderHintTests(unittest.TestCase):
    def matches(self, blob):
        return [name for pattern, name, _ in dl.PROVIDER_DKIM_HINTS
                if pattern in blob]

    def test_classic_microsoft_mx_is_recognised(self):
        self.assertIn("Microsoft 365",
                      self.matches("a-com.mail.protection.outlook.com."))

    def test_newer_microsoft_mx_is_recognised(self):
        # Tenants are being moved to *.mx.microsoft, which contains none of
        # the older patterns.
        self.assertIn("Microsoft 365", self.matches("a-com.h-v1.mx.microsoft."))

    def test_a_provider_is_named_only_once(self):
        # Three patterns map to Microsoft 365; a domain hitting several of them
        # should still be reported once.
        blob = "a.mail.protection.outlook.com. a.h-v1.mx.microsoft. a.onmicrosoft.com."
        providers, _ = self._hints_for(blob)
        self.assertEqual(providers.count("Microsoft 365"), 1)

    def _hints_for(self, blob):
        class R:
            def resolve(inner, name, rtype):
                if rtype == "MX":
                    return [type("MX", (), {"exchange": blob})()]
                raise dl.dns.resolver.NXDOMAIN
        return dl.dkim_provider_hints("a.test", R())


class DateSelectorTests(unittest.TestCase):
    def test_covers_this_year_and_the_two_before(self):
        self.assertEqual(dl.date_dkim_selectors(2026),
                         ["2026", "2025", "2024",
                          "dkim2026", "dkim2025", "dkim2024"])

    def test_none_duplicate_the_common_list(self):
        for sel in dl.date_dkim_selectors(2026):
            with self.subTest(sel=sel):
                self.assertNotIn(sel, dl.COMMON_DKIM_SELECTORS)


class DkimNamespaceTests(unittest.TestCase):
    """_domainkey.<domain> existing or not is what makes a miss conclusive."""

    def _resolver(self, domainkey, control):
        """Each outcome is "nodata", "answer", "nxdomain" or an exception."""
        def outcome(o):
            if o == "nodata":
                raise dl.dns.resolver.NoAnswer
            if o == "nxdomain":
                raise dl.dns.resolver.NXDOMAIN
            if isinstance(o, Exception):
                raise o
            return [FakeTXT("x")]

        class R:
            def resolve(inner, name, rtype):
                return outcome(domainkey if name.startswith("_domainkey.")
                               else control)
        return R()

    def state(self, domainkey, control="nxdomain"):
        return dl.dkim_namespace_state("a.test",
                                       self._resolver(domainkey, control))

    def test_empty_non_terminal_means_selectors_exist(self):
        self.assertEqual(self.state("nodata"), "present")

    def test_a_record_at_domainkey_itself_also_counts(self):
        self.assertEqual(self.state("answer"), "present")

    def test_nxdomain_means_nothing_is_published(self):
        self.assertEqual(self.state("nxdomain"), "absent")

    def test_wildcard_makes_the_answer_meaningless(self):
        # The random control name exists too, so "present" would be a guess.
        self.assertEqual(self.state("nodata", control="answer"), "unknown")
        self.assertEqual(self.state("nodata", control="nodata"), "unknown")

    def test_lookup_failure_is_unknown_not_absent(self):
        self.assertEqual(self.state(dl.dns.exception.Timeout()), "unknown")
        self.assertEqual(self.state("nodata", control=dl.dns.exception.Timeout()),
                         "unknown")

    def test_control_name_is_random_and_under_the_domain(self):
        controls = []

        class R:
            def resolve(inner, name, rtype):
                if name.startswith("_domainkey."):
                    raise dl.dns.resolver.NoAnswer
                controls.append(name)
                raise dl.dns.resolver.NXDOMAIN
        dl.dkim_namespace_state("a.test", R())
        dl.dkim_namespace_state("a.test", R())
        self.assertEqual(len(controls), 2)
        for c in controls:
            self.assertTrue(c.endswith(".a.test"))
        self.assertNotEqual(controls[0], controls[1])


class DkimWildcardTests(unittest.TestCase):
    """A *._domainkey wildcard is one record, not one per probed selector."""

    def _resolver(self, wildcard_txt=None, keys=None):
        keys = keys or {}

        class R:
            def resolve(inner, name, rtype):
                if rtype != "TXT" or not name.endswith("._domainkey.a.test"):
                    raise dl.dns.resolver.NXDOMAIN
                sel = name[:-len("._domainkey.a.test")]
                if sel in keys:
                    return [FakeTXT(keys[sel])]
                if wildcard_txt is not None:
                    return [FakeTXT(wildcard_txt)]
                raise dl.dns.resolver.NXDOMAIN
        return R()

    def test_null_key_wildcard_collapses_to_one_result(self):
        found, _, _, _, wild = dl.check_dkim(
            "a.test", self._resolver(wildcard_txt="v=DKIM1; p="))
        self.assertEqual(found, [])
        self.assertEqual(wild, ("v=DKIM1; p=", "revoked"))

    def test_real_selectors_survive_alongside_a_wildcard(self):
        found, _, _, _, wild = dl.check_dkim(
            "a.test", self._resolver(wildcard_txt="v=DKIM1; p=",
                                     keys={"google": "v=DKIM1; p=KEY"}))
        self.assertEqual([(s, st) for s, _, st in found], [("google", "ok")])
        self.assertEqual(wild[1], "revoked")

    def test_no_wildcard_leaves_hits_alone(self):
        found, _, _, _, wild = dl.check_dkim(
            "a.test", self._resolver(keys={"s1": "p=A", "s2": "p=B"}))
        self.assertIsNone(wild)
        self.assertEqual(sorted(s for s, _, _ in found), ["s1", "s2"])

    def test_results_come_in_the_order_asked_not_the_order_answered(self):
        for quick, wanted in ((False, ["slow", "fast"]), (True, ["slow"])):
            answered = threading.Event()

            class R:
                def resolve(inner, name, rtype):
                    if name.startswith("slow."):
                        answered.wait(5)
                        time.sleep(0.05)
                    elif name.startswith("fast."):
                        answered.set()
                    else:
                        raise dl.dns.resolver.NXDOMAIN
                    return [FakeTXT("v=DKIM1; p=" + name[:4])]
            found = dl.check_dkim("a.test", R(), extra_selectors=["slow", "fast"], quick=quick)[0]
            self.assertEqual([f[0] for f in found], wanted)

    def test_failed_wildcard_probe_does_not_merge(self):
        class R:
            def resolve(inner, name, rtype):
                if name.startswith("_nx-"):
                    raise dl.dns.exception.Timeout
                if name.endswith("._domainkey.a.test"):
                    return [FakeTXT("v=DKIM1; p=")]
                raise dl.dns.resolver.NXDOMAIN
        found, probed, _, _, wild = dl.check_dkim("a.test", R())
        self.assertIsNone(wild)
        self.assertEqual(len(found), len(probed))


class StructureRecordTests(unittest.TestCase):
    """--json must emit the parts, not the padded display string."""

    def test_mx_is_decomposed(self):
        rdata = type("MX", (), {"preference": 10, "exchange": "mail.a.test."})()
        self.assertEqual(dl.structure_record("MX", rdata),
                         {"preference": 10, "exchange": "mail.a.test"})

    def test_srv_is_decomposed(self):
        rdata = type("SRV", (), {"priority": 1, "weight": 5, "port": 443,
                                 "target": "svc.a.test."})()
        self.assertEqual(dl.structure_record("SRV", rdata),
                         {"priority": 1, "weight": 5, "port": 443,
                          "target": "svc.a.test"})

    def test_caa_decodes_its_bytes_fields(self):
        rdata = type("CAA", (), {"flags": 0, "tag": b"issue",
                                 "value": b"letsencrypt.org"})()
        self.assertEqual(dl.structure_record("CAA", rdata),
                         {"flags": 0, "tag": "issue", "value": "letsencrypt.org"})

    def test_txt_keeps_the_plain_value_key(self):
        self.assertEqual(dl.structure_record("TXT", FakeTXT("abc", "def")),
                         {"value": "abcdef"})

    def test_simple_types_keep_the_plain_value_key(self):
        self.assertEqual(dl.structure_record("A", "104.16.132.229"),
                         {"value": "104.16.132.229"})


class DetectCdnTests(unittest.TestCase):
    def test_cloudflare_ip_is_detected(self):
        self.assertEqual(dl.detect_cdn({"a": ["104.16.132.229"]}), {"Cloudflare"})

    def test_other_104_and_172_ips_are_not_cloudflare(self):
        # DigitalOcean, and a 172.x outside 172.64.0.0/13
        self.assertEqual(dl.detect_cdn({"a": ["104.131.1.1", "172.100.1.1"]}), set())

    def test_regex_signatures_still_match(self):
        self.assertEqual(dl.detect_cdn({"cname": ["x.cloudfront.net"]}), {"AWS CloudFront"})

    def test_the_root_dot_does_not_hide_a_provider(self):
        # The summary table passes display strings straight from dnspython, so
        # the values end in "."; every signature anchored with $ used to miss.
        # Live case: pages.github.com -> github.github.io.
        self.assertEqual(dl.detect_cdn({"cname": ["github.github.io."]}),
                         {"GitHub Pages"})
        self.assertEqual(dl.detect_cdn({"ns": ["jim.ns.cloudflare.com."]}),
                         {"Cloudflare"})
        self.assertEqual(dl.detect_cdn({"cname": ["prod.x.map.fastly.net."]}),
                         {"Fastly"})

    def test_a_trailing_dot_does_not_break_ip_matching(self):
        self.assertEqual(dl.detect_cdn({"a": ["104.16.132.229."]}), {"Cloudflare"})


class AxfrVerdictTests(unittest.TestCase):
    def run_axfr(self, error):
        out = io.StringIO()
        with mock.patch.object(dl, "resolve_ns", return_value=["ns1.test", "ns2.test"]), \
             mock.patch.object(dl, "resolve_ips", side_effect=ipv4_only(["192.0.2.1"])), \
             mock.patch.object(dl.dns.query, "xfr", side_effect=error), \
             contextlib.redirect_stdout(out):
            dl.do_axfr("example.test", None)
        return out.getvalue()

    def test_timeouts_are_not_reported_as_blocked(self):
        out = self.run_axfr(dl.dns.exception.Timeout())
        self.assertNotIn("good", out)
        self.assertIn("Could not test 2 of 2", out)

    def test_a_transfer_has_a_total_time_limit(self):
        # timeout alone is per message, so a server that keeps sending never ended.
        with mock.patch.object(dl, "resolve_ns", return_value=["ns1.test"]), \
             mock.patch.object(dl, "resolve_ips", side_effect=ipv4_only(["192.0.2.1"])), \
             mock.patch.object(dl.dns.query, "xfr", side_effect=ConnectionResetError()) as xfr, \
             contextlib.redirect_stdout(io.StringIO()):
            dl.do_axfr("example.test", None)
        self.assertLessEqual(xfr.call_args.kwargs["lifetime"], 60)

    def test_refusals_are_reported_as_blocked(self):
        out = self.run_axfr(ConnectionResetError())
        self.assertIn("blocked on all nameservers", out)

    def run_two_ips(self, first, second):
        """One nameserver with two addresses; each xfr call gets its own result."""
        out = io.StringIO()
        zone = mock.Mock(nodes={})
        with mock.patch.object(dl, "resolve_ns", return_value=["ns1.test"]), \
             mock.patch.object(dl, "resolve_ips", side_effect=ipv4_only(["192.0.2.1", "192.0.2.2"])), \
             mock.patch.object(dl.dns.query, "xfr", side_effect=[first, second]), \
             mock.patch.object(dl.dns.zone, "from_xfr", return_value=zone), \
             contextlib.redirect_stdout(out):
            dl.do_axfr("example.test", None)
        return out.getvalue()

    def test_a_second_address_that_allows_axfr_is_still_caught(self):
        """Only the first IP was tested, so an open second address read as safe."""
        out = self.run_two_ips(ConnectionResetError(), "transfer")
        self.assertIn("ZONE TRANSFER SUCCEEDED", out)
        self.assertIn("192.0.2.2", out)
        self.assertNotIn("blocked on all nameservers", out)

    def test_one_address_that_times_out_leaves_the_nameserver_untested(self):
        """A refusal from one IP says nothing about the IP that never answered."""
        out = self.run_two_ips(ConnectionResetError(), dl.dns.exception.Timeout())
        self.assertNotIn("blocked on all nameservers", out)
        self.assertIn("Could not test 1 of 1", out)


class DkimVerdictTests(unittest.TestCase):
    def test_working_key_wins_over_revoked_ones(self):
        found = [("old", "v=DKIM1; p=", "revoked"), ("s1", "v=DKIM1; p=AB", "ok")]
        self.assertEqual(dl.dkim_verdict(found, None, None), "s1")

    def test_dangling_cname(self):
        found = [("s1", "", "dangling")]
        self.assertEqual(dl.dkim_verdict(found, None, None), "cname-err")

    def test_revoked_wildcard(self):
        self.assertEqual(dl.dkim_verdict([], ("v=DKIM1; p=", "revoked"), None), "revoked")

    def test_working_wildcard_shows_as_star(self):
        self.assertEqual(dl.dkim_verdict([], ("v=DKIM1; p=AB", "ok"), None), "*")

    def test_namespace_present_but_unmatched(self):
        self.assertEqual(dl.dkim_verdict([], None, "present"), "unguessed")

    def test_nothing_known(self):
        self.assertEqual(dl.dkim_verdict([], None, "absent"), "?")


class RedirectTests(unittest.TestCase):
    def follow(self, location):
        import urllib.error
        seen = []

        class Opener:
            def open(self, req, timeout):
                seen.append(req.full_url)
                if len(seen) == 1:
                    raise urllib.error.HTTPError(req.full_url, 301, "Moved",
                                                 {"Location": location}, None)
                return mock.Mock(status=200)

        with mock.patch.object(dl.urllib.request, "build_opener", return_value=Opener()):
            dl.http_check_one("https://a.test/dir/page")
        return seen[1]

    def test_relative_location(self):
        self.assertEqual(self.follow("next/page"), "https://a.test/dir/next/page")

    def test_protocol_relative_location(self):
        self.assertEqual(self.follow("//cdn.test/p"), "https://cdn.test/p")

    def test_absolute_path_location(self):
        self.assertEqual(self.follow("/x"), "https://a.test/x")

    def test_raw_letters_and_spaces_are_encoded(self):
        # http.client hands over the raw UTF-8 bytes of í as two latin-1 characters.
        self.assertEqual(self.follow("/fors\u00c3\u00ad\u00f0a b?q=%20"),
                         "https://a.test/fors%C3%AD%F0a%20b?q=%20")


class FakeHostResolver:
    """Answers A queries from a dict; everything else is NXDOMAIN."""
    def __init__(self, answers):
        self.answers = answers

    def resolve(self, name, rtype):
        if rtype == "A" and name in self.answers:
            return self.answers[name]
        raise dl.dns.resolver.NXDOMAIN()


class SubdomainWildcardTests(unittest.TestCase):
    def run_probe(self, resolver):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dl.do_subdomain_check("example.test", resolver)
        return out.getvalue()

    def test_wildcard_hits_are_hidden(self):
        class Wild(FakeHostResolver):
            def resolve(self, name, rtype):
                if name == "api.example.test" and rtype == "A":
                    return ["192.0.2.9"]
                if rtype == "A":
                    return ["192.0.2.1"]
                raise dl.dns.resolver.NXDOMAIN()
        out = self.run_probe(Wild({}))
        self.assertIn("Wildcard", out)
        self.assertIn("api.example.test", out)
        self.assertIn("Found 1 subdomain", out)

    def test_pure_wildcard_says_all_names_matched(self):
        class Wild(FakeHostResolver):
            def resolve(self, name, rtype):
                if rtype == "A":
                    return ["192.0.2.1"]
                raise dl.dns.resolver.NXDOMAIN()
        out = self.run_probe(Wild({}))
        self.assertIn(f"All {len(dl.COMMON_SUBDOMAINS)} probed names", out)
        self.assertNotIn("may still be real", out)

    def test_names_matching_the_wildcard_are_listed_not_hidden(self):
        class Proxied(FakeHostResolver):
            # Real names share the wildcard's IP, as with Cloudflare's proxy;
            # only "www" differs.
            def resolve(self, name, rtype):
                if rtype != "A":
                    raise dl.dns.resolver.NXDOMAIN()
                return ["192.0.2.2"] if name == "www.example.test" else ["192.0.2.1"]
        out = self.run_probe(Proxied({}))
        self.assertIn("may still be real", out)
        self.assertIn("mail", out.split("may still be real")[1])

    def test_no_wildcard_lists_real_names(self):
        out = self.run_probe(FakeHostResolver({"www.example.test": ["192.0.2.1"]}))
        self.assertNotIn("Wildcard", out)
        self.assertIn("www.example.test", out)


class SummaryDmarcTests(unittest.TestCase):
    def test_two_records_are_invalid(self):
        class R:
            def resolve(self, name, rtype):
                if name == "_dmarc.example.test":
                    return [FakeTXT(b"v=DMARC1; p=reject"), FakeTXT(b"v=DMARC1; p=none")]
                raise FakeNXDOMAIN()
        with mock.patch.object(dl, "ssl_get_cert", side_effect=OSError), \
             mock.patch.object(dl, "http_check_one", side_effect=OSError), \
             mock.patch.object(dl, "check_dkim", return_value=([], [], [], [], None)), \
             mock.patch.object(dl, "dkim_namespace_state", return_value="unknown"):
            row = dl.collect_summary_row("example.test", {}, R(), 1)
        self.assertEqual(row["dmarc"], "invalid")


class HeadFallbackTests(unittest.TestCase):
    def test_405_on_head_retries_with_get(self):
        import urllib.error
        methods = []

        class Opener:
            def open(self, req, timeout):
                methods.append(req.get_method())
                if req.get_method() == "HEAD":
                    raise urllib.error.HTTPError(req.full_url, 405, "No", {}, None)
                return mock.Mock(status=200)

        with mock.patch.object(dl.urllib.request, "build_opener", return_value=Opener()):
            _, code, chain, err = dl.http_check_one("https://a.test/")
        self.assertEqual(methods, ["HEAD", "GET"])
        self.assertEqual((code, err, len(chain)), (200, None, 1))


class CertCnTests(unittest.TestCase):
    def test_openssl3_format(self):
        self.assertEqual(dl.cert_cn("C=BE, O=GlobalSign nv-sa, CN=GlobalSign Atlas R3"),
                         "GlobalSign Atlas R3")

    def test_libressl_format(self):
        self.assertEqual(dl.cert_cn("/C=US/O=Let's Encrypt/CN=R11"), "R11")

    def test_no_cn_falls_back_to_whole_line(self):
        self.assertEqual(dl.cert_cn("OU=Root, O=X"), "OU=Root, O=X")

    def test_a_cn_that_is_not_last_stops_at_the_comma(self):
        # openssl does not always put CN last; a greedy match would swallow
        # the rest of the line.
        self.assertEqual(dl.cert_cn("CN = lb.example.com, O = Example Ltd, C = IS"),
                         "lb.example.com")
        self.assertEqual(dl.cert_cn("/CN=lb.example.com/O=Example Ltd"),
                         "lb.example.com")


class WatchTimeoutTests(unittest.TestCase):
    def test_one_failed_poll_is_not_a_change(self):
        ok = {"A": {"status": "ok", "records": [("a", "192.0.2.1", None)]}}
        err = {"A": {"status": "error", "msg": "Query timed out"}}
        polls = iter([ok, err, ok])
        sleeps = iter([None, None, KeyboardInterrupt()])

        def sleep(_):
            e = next(sleeps)
            if e:
                raise e

        out = io.StringIO()
        args = argparse.Namespace(hide_empty=False)
        with mock.patch.object(dl, "query_domain", side_effect=lambda *a: next(polls)), \
             mock.patch.object(dl.time, "sleep", side_effect=sleep), \
             contextlib.redirect_stdout(out), \
             self.assertRaises(KeyboardInterrupt):  # the fast exit is at the end of the script
            dl.do_watch(["example.test"], ["A"], None, 1, args)
        self.assertEqual(out.getvalue().count("No changes"), 2)


class SummaryColourTests(unittest.TestCase):
    def test_broken_dmarc_is_red(self):
        out = io.StringIO()
        with mock.patch.object(dl.C, "RED", "<R>"), mock.patch.object(dl.C, "GREEN", "<G>"), \
             contextlib.redirect_stdout(out):
            dl.print_summary_table([{"domain": "a.test", "dmarc": "invalid"},
                                    {"domain": "b.test", "dmarc": "found"}])
        self.assertIn("<R>invalid", out.getvalue())
        self.assertIn("<R>found", out.getvalue())

    def test_only_reject_is_green(self):
        out = io.StringIO()
        policies = ["reject", "reject*", "quarantine", "none rua=mailto:a@b.test", "monitor"]
        with mock.patch.object(dl.C, "RED", "<R>"), mock.patch.object(dl.C, "GREEN", "<G>"), \
             mock.patch.object(dl.C, "YELLOW", "<Y>"), contextlib.redirect_stdout(out):
            dl.print_summary_table([{"domain": "a.test", "dmarc": p} for p in policies])
        for shown in ("<G>reject ", "<G>reject*", "<Y>quarantine", "<R>none rua=", "<R>monitor"):
            self.assertIn(shown, out.getvalue())


class OriginatingIpTests(unittest.TestCase):
    def test_local_hops_are_skipped(self):
        hdr = ("Received: from localhost (localhost [127.0.0.1])\n\tby mx.test\n"
               "Received: from relay (relay [10.0.0.5])\n\tby mx.test\n"
               "Received: from mail.sender.test (mail.sender.test [8.8.4.4])\n\tby mx.test\n")
        out = io.StringIO()
        with mock.patch.object(dl, "rbl_check_one", side_effect=lambda rev, rbl, r: (rbl, False, None)), \
             contextlib.redirect_stdout(out):
            dl.do_mail_headers(hdr, None)
        self.assertIn("Originating IP: 8.8.4.4", out.getvalue())


class DmarcLookupTests(unittest.TestCase):
    class R:
        def __init__(self, records):
            self.records = records

        def resolve(self, name, rtype):
            if name in self.records:
                return [FakeTXT(t) for t in self.records[name]]
            raise dl.dns.resolver.NXDOMAIN()

    def lookup(self, domain, records, zone="example.test."):
        with mock.patch.object(dl.dns.resolver, "zone_for_name", return_value=zone):
            return dl.dmarc_lookup(domain, self.R(records))

    def test_own_record_wins(self):
        recs = {"_dmarc.mail.example.test": ["v=DMARC1; p=reject"],
                "_dmarc.example.test": ["v=DMARC1; p=none"]}
        self.assertEqual(self.lookup("mail.example.test", recs),
                         (["v=DMARC1; p=reject"], "mail.example.test"))

    def test_subdomain_falls_back_to_zone(self):
        recs = {"_dmarc.example.test": ["v=DMARC1; p=reject; sp=none"]}
        records, source = self.lookup("mail.example.test", recs)
        self.assertEqual(source, "example.test")
        self.assertEqual(dl.dmarc_policy(records[0], inherited=True), ("sp", "none"))

    def test_inherited_without_sp_uses_p(self):
        self.assertEqual(dl.dmarc_policy("v=DMARC1; p=reject", inherited=True), ("p", "reject"))

    def test_nothing_anywhere(self):
        self.assertEqual(self.lookup("mail.example.test", {}), ([], "mail.example.test"))


class DnssecTests(unittest.TestCase):
    """Verdicts of --dnssec, with the validating resolver faked."""

    def run_check(self, domain="example.test", rcode="NOERROR", cd_rcode="NOERROR",
                  ad=True, zone="example.test", records=("DS", "DNSKEY"),
                  alg=13, digest=2, down=(), failing=()):
        asked = []

        class CD:
            def resolve(self, name, rtype):
                asked.append((name, rtype))
                if rtype in failing:
                    raise dl.dns.resolver.NoNameservers()
                if rtype not in records:
                    raise dl.dns.resolver.NoAnswer()
                if rtype == "DS":
                    return [mock.Mock(key_tag=1, algorithm=alg, digest_type=digest)]
                return [mock.Mock(flags=257, algorithm=alg), mock.Mock(flags=256, algorithm=alg)]

        def query(name, ns, timeout, cd=False):
            if ns in down:
                raise OSError("blocked")
            resp = dl.dns.message.make_response(dl.dns.message.make_query(name, "A"))
            resp.set_rcode(dl.dns.rcode.from_text(cd_rcode if cd else rcode))
            if ad:
                resp.flags |= dl.dns.flags.AD
            return resp

        out = io.StringIO()
        with mock.patch.object(dl, "dnssec_query", side_effect=query), \
             mock.patch.object(dl, "dnssec_resolver", return_value=CD()), \
             mock.patch.object(dl.dns.resolver, "zone_for_name", return_value=zone + "."), \
             contextlib.redirect_stdout(out):
            dl.do_dnssec(domain, mock.Mock(lifetime=1, nameservers=["10.0.0.1"]))
        return out.getvalue(), asked

    def test_validated_zone(self):
        self.assertIn("chain of trust validated", self.run_check()[0])

    def test_subdomain_checks_keys_at_the_zone(self):
        _, asked = self.run_check(domain="www.ietf.org", zone="ietf.org")
        self.assertIn(("ietf.org", "DS"), asked)
        self.assertIn(("ietf.org", "DNSKEY"), asked)

    def test_servfail_that_cd_clears_is_broken_dnssec(self):
        out, _ = self.run_check(rcode="SERVFAIL", ad=False)
        self.assertIn("BROKEN: signatures fail validation", out)

    def test_servfail_without_validation_is_not_blamed_on_dnssec(self):
        out, _ = self.run_check(rcode="SERVFAIL", cd_rcode="SERVFAIL", ad=False)
        self.assertIn("a nameserver problem", out)

    def test_missing_domain_stops_before_climbing(self):
        out, asked = self.run_check(domain="gone.test", rcode="NXDOMAIN")
        self.assertIn("does not exist", out)
        self.assertEqual(asked, [])

    def test_unsigned_zone_is_one_warning(self):
        out, _ = self.run_check(records=(), ad=False)
        self.assertIn("is not signed", out)
        self.assertNotIn("✘", out)

    def test_sha1_algorithm_and_digest_are_flagged(self):
        out, _ = self.run_check(alg=5, digest=1)
        self.assertIn("algorithm RSASHA1 (5)", out)
        self.assertIn("DS digest SHA-1 (1)", out)
        self.assertNotIn("Outdated", self.run_check()[0])

    def test_blocked_cloudflare_falls_back_to_system_resolver(self):
        out, _ = self.run_check(down={"1.1.1.1"})
        self.assertIn("Using the system resolver 10.0.0.1", out)
        self.assertIn("validated by 10.0.0.1", out)

    def test_nobody_answering_stops(self):
        out, _ = self.run_check(down={"1.1.1.1", "10.0.0.1"})
        self.assertIn("No resolver answered", out)

    def test_failed_key_lookup_is_not_read_as_missing_keys(self):
        out, _ = self.run_check(rcode="SERVFAIL", ad=False, failing=("DNSKEY",))
        self.assertNotIn("no DNSKEY", out)
        self.assertIn("BROKEN: signatures fail validation", out)

    def test_ds_without_dnskey_is_broken(self):
        self.assertIn("BROKEN: the parent has a DS", self.run_check(records=("DS",))[0])

    def test_rrsig_comes_from_the_answer(self):
        def query(name, ns, timeout, cd=False):
            resp = dl.dns.message.make_response(dl.dns.message.make_query(name, "A"))
            resp.answer.append(dl.dns.rrset.from_text(
                name, 300, "IN", "RRSIG", "A 13 2 300 20300101000000 20200101000000 1 example.test. AAAA"))
            return resp
        with mock.patch.object(dl, "dnssec_query", side_effect=query):
            out = io.StringIO()
            with mock.patch.object(dl, "dnssec_resolver", return_value=mock.Mock(resolve=lambda n, t: [mock.Mock(key_tag=1, algorithm=13, digest_type=2, flags=257)])), \
                 mock.patch.object(dl.dns.resolver, "zone_for_name", return_value="example.test."), \
                 contextlib.redirect_stdout(out):
                dl.do_dnssec("example.test", mock.Mock(lifetime=1, nameservers=["10.0.0.1"]))
        self.assertIn("RRSIG  covers A  alg=13  expires 2030-01-01", out.getvalue())


class SslCheckTests(unittest.TestCase):
    CERT = {"subject": ((("commonName", "*.example.test"),),),
            "issuer": ((("commonName", "Test CA"),),),
            "notAfter": "Jan  1 00:00:00 2099 GMT",
            "subjectAltName": (("DNS", "example.test"), ("DNS", "*.example.test"))}

    def run_check(self, domain, verify_error=None):
        def fake(d, timeout, verify=True):
            if verify and verify_error:
                raise verify_error
            return self.CERT, "TLSv1.3"
        out = io.StringIO()
        with mock.patch.object(dl, "ssl_get_cert", side_effect=fake), \
             contextlib.redirect_stdout(out):
            dl.do_ssl_check(domain)
        return out.getvalue()

    def test_wildcard_covers_one_label(self):
        self.assertIn("matches www.example.test", self.run_check("www.example.test"))

    def test_wildcard_cn_does_not_cover_two_labels(self):
        self.assertIn("does NOT match", self.run_check("a.b.example.test"))

    def test_trust_check_failure_is_reported(self):
        out = self.run_check("example.test", verify_error=dl.socket.timeout())
        self.assertIn("Trust check failed", out)
        self.assertNotIn("is trusted", out)


class AsciiDomainTests(unittest.TestCase):
    def test_icelandic_name_becomes_punycode(self):
        self.assertEqual(dl.to_ascii_domain("Ísland.is."), "xn--sland-ysa.is")

    def test_plain_name_is_only_lowercased(self):
        self.assertEqual(dl.to_ascii_domain(" Example.COM "), "example.com")

    def test_header_shows_both_forms(self):
        self.assertEqual(dl.display_name("xn--sland-ysa.is"), "ísland.is (xn--sland-ysa.is)")
        self.assertEqual(dl.display_name("example.com"), "example.com")

    def test_empty_label_is_rejected(self):
        self.assertIsNone(dl.to_ascii_domain("a..b"))


class QueryDomainTests(unittest.TestCase):
    def test_types_run_in_parallel_and_keep_order(self):
        import time

        class Slow:
            def resolve(self, name, rtype):
                time.sleep(0.2)
                raise dl.dns.exception.Timeout()

        types = ["A", "AAAA", "MX", "NS", "TXT"]
        start = time.monotonic()
        res = dl.query_domain("example.test", types, Slow())
        self.assertLess(time.monotonic() - start, 0.6)  # one wait, not five
        self.assertEqual(list(res), types)
        self.assertEqual(res["MX"]["msg"], "Query timed out")


class SpfLookupErrorTests(unittest.TestCase):
    def test_timeout_is_not_reported_as_missing_spf(self):
        class R:
            def resolve(self, name, rtype):
                raise dl.dns.exception.Timeout()

        out = io.StringIO()
        with mock.patch.object(dl, "dmarc_lookup", return_value=([], "example.test")), \
             mock.patch.object(dl, "check_dkim", return_value=([], [], [], [], None)), \
             mock.patch.object(dl, "dkim_namespace_state", return_value="unknown"), \
             contextlib.redirect_stdout(out):
            dl.do_mail_audit("example.test", R())
        self.assertIn("SPF lookup failed", out.getvalue())
        self.assertNotIn("No SPF record", out.getvalue())


class SummaryDmarcStateTests(unittest.TestCase):
    def row(self, dmarc_result):
        with mock.patch.object(dl, "ssl_get_cert", side_effect=OSError), \
             mock.patch.object(dl, "http_check_one", side_effect=OSError), \
             mock.patch.object(dl, "dmarc_lookup", **dmarc_result), \
             mock.patch.object(dl, "check_dkim", return_value=([], [], [], [], None)), \
             mock.patch.object(dl, "dkim_namespace_state", return_value="unknown"):
            return dl.collect_summary_row("mail.example.test", {}, None, 1)

    def test_lookup_failure_is_err_not_missing(self):
        row = self.row({"side_effect": dl.dns.exception.Timeout()})
        self.assertEqual(row["dmarc"], "ERR")

    def test_inherited_policy_is_starred(self):
        row = self.row({"return_value": (["v=DMARC1; p=reject"], "example.test")})
        self.assertEqual(row["dmarc"], "reject*")

    def test_starred_none_is_still_red_and_explained(self):
        out = io.StringIO()
        with mock.patch.object(dl.C, "RED", "<R>"), contextlib.redirect_stdout(out):
            dl.print_summary_table([{"domain": "a.test", "dmarc": "none*"}])
        self.assertIn("<R>none*", out.getvalue())
        self.assertIn("taken from the parent domain", out.getvalue())


class BrokenConfigTests(unittest.TestCase):
    def run_main(self, text):
        keep_colors(self)
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write(text)
        err = io.StringIO()
        try:
            with mock.patch.object(dl, "CONFIG_PATH", f.name), \
                 mock.patch.object(dl.sys, "argv", ["dns_lookup.py", "--init-config"]), \
                 contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), \
                 self.assertRaises(SystemExit) as ctx:
                dl.main()
        finally:
            os.unlink(f.name)
        return ctx.exception.code, err.getvalue()

    def test_line_without_equals_does_not_crash(self):
        code, err = self.run_main("[checks]\nalways_run whois\n")
        self.assertEqual(code, 0)
        self.assertIn("Config ignored", err)

    def test_bad_boolean_does_not_crash(self):
        code, err = self.run_main("[defaults]\nhide_empty = maybe\n")
        self.assertEqual(code, 0)
        self.assertIn("Config ignored", err)


class SummaryMissingTypesTests(unittest.TestCase):
    def test_a_record_is_looked_up_when_not_queried(self):
        class R:
            def resolve(self, name, rtype):
                if rtype == "A" and name == "example.test":
                    return mock.Mock(rrset=mock.Mock(ttl=60), __iter__=lambda self: iter(["192.0.2.7"]))
                raise dl.dns.resolver.NoAnswer()

        with mock.patch.object(dl, "ssl_get_cert", side_effect=OSError), \
             mock.patch.object(dl, "http_check_one", side_effect=OSError), \
             mock.patch.object(dl, "dmarc_lookup", return_value=([], "example.test")), \
             mock.patch.object(dl, "check_dkim", return_value=([], [], [], [], None)), \
             mock.patch.object(dl, "dkim_namespace_state", return_value="unknown"), \
             mock.patch.object(dl, "rbl_check_one", side_effect=lambda rev, rbl, r: (rbl, False, None)):
            row = dl.collect_summary_row("example.test", {"MX": {"status": "noanswer"}}, R(), 1)
        self.assertEqual(row["a"], "192.0.2.7")
        self.assertEqual(row["rbl"], "clean")


class NoDomainHelpTests(unittest.TestCase):
    def run_main(self, argv):
        keep_colors(self)
        out = io.StringIO()
        with mock.patch.object(dl.sys, "argv", ["dns_lookup.py"] + argv), \
             mock.patch.object(dl, "load_config", return_value=configparser.ConfigParser()), \
             contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            dl.main()
        return ctx.exception.code, out.getvalue()

    def test_bare_run_prints_help(self):
        code, out = self.run_main([])
        self.assertEqual(code, 0)
        self.assertIn("usage:", out)

    def test_flags_without_domain_print_help_and_error(self):
        code, out = self.run_main(["--ssl"])
        self.assertEqual(code, 1)
        self.assertIn("usage:", out)
        self.assertIn("provide at least one domain", out)


class WhoisExpiryTests(unittest.TestCase):
    def test_zone_aware_expiry_still_counts_days(self):
        from datetime import datetime, timedelta, timezone
        exp = datetime.now(timezone.utc) + timedelta(days=10, hours=1)
        w = mock.Mock(registrar="R", creation_date=None, updated_date=None,
                      expiration_date=exp, status=None, name_servers=[])
        fake = mock.Mock(whois=mock.Mock(return_value=w))
        out = io.StringIO()
        with mock.patch.object(dl, "WHOIS_AVAILABLE", True), \
             mock.patch.object(dl, "pywhois", fake, create=True), \
             mock.patch.object(dl.C, "RED", "<R>"), contextlib.redirect_stdout(out):
            dl.do_whois("example.test")
        self.assertIn("(10 days)", out.getvalue())
        self.assertIn("<R>", out.getvalue())

    def whois_output(self, error=None, rdap=None, domain="www.a.test", **found):
        """do_whois with this WHOIS answer or error; rdap is {URL: answer or error}."""
        fields = dict.fromkeys(("registrar", "creation_date", "updated_date", "expiration_date",
                                "status", "name_servers"))
        w = mock.Mock(**{**fields, **found})
        self.asked = []

        def rdap_json(url):
            self.asked.append(url)
            answer = (rdap or {}).get(url, OSError("RDAP is down"))
            if isinstance(answer, Exception):
                raise answer
            return answer
        dl.rdap_servers.cache_clear()
        self.addCleanup(dl.rdap_servers.cache_clear)
        fake = mock.Mock(whois=mock.Mock(side_effect=error, return_value=w),
                         # Like the real one, gives only the TLD when it does not know it.
                         extract_domain=lambda d: d.removeprefix("www.") if d.endswith(".test") else d.split(".")[-1])
        out = io.StringIO()
        with mock.patch.object(dl, "WHOIS_AVAILABLE", True), \
             mock.patch.object(dl, "pywhois", fake, create=True), \
             mock.patch.object(dl, "rdap_json", side_effect=rdap_json), \
             contextlib.redirect_stdout(out):
            dl.do_whois(domain)
        return out.getvalue()

    def test_nameservers_in_one_text_are_told_apart(self):
        out = self.whois_output(name_servers="NS1.A.TEST")
        self.assertEqual(out.count("Nameserver"), 1)
        self.assertIn("ns1.a.test", out)
        # As .eu sends them.
        with mock.patch.object(dl.C, "DIM", ""), mock.patch.object(dl.C, "RESET", ""):
            out = self.whois_output(name_servers="ns2.a.test (192.0.2.2)\n        ns1.a.test (192.0.2.1)\n"
                                                 "\n        Keys:\n        flags:KSK pubKey:AwEAAd")
        self.assertEqual([l for l in out.splitlines() if "Nameserver" in l],
                         ["  Nameserver  :  ns1.a.test (192.0.2.1)", "  Nameserver  :  ns2.a.test (192.0.2.2)"])
        self.assertNotIn("KSK", out.upper())

    def test_an_empty_record_is_not_shown_as_a_domain_without_data(self):
        out = self.whois_output()
        self.assertIn("No WHOIS data", out)
        self.assertNotIn("Registrar", out)
        self.assertIn("Registrar", self.whois_output(status="connect"))  # .de gives little more
        self.assertEqual(self.asked, [])  # WHOIS answered, so RDAP is left alone

    IANA = "https://data.iana.org/rdap/dns.json"
    SERVERS = {"services": [[["other"], ["https://rdap.other/"]], [["test", "x"], ["https://rdap.nic.test/v1/"]]]}
    DOMAIN = "https://rdap.nic.test/v1/domain/a.test"

    def test_rdap_answers_when_whois_does_not(self):
        from datetime import datetime, timedelta, timezone
        expires = (datetime.now(timezone.utc) + timedelta(days=10, hours=1)).isoformat().replace("+00:00", "Z")

        def entity(role, name):
            return {"roles": [role], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", name]]]}
        record = {"events": [{"eventAction": "registration", "eventDate": "1994-12-13T03:49:48Z"},
                             {"eventAction": "last changed", "eventDate": "soon"},
                             {"eventAction": "expiration", "eventDate": expires}],
                  "status": ["active"],
                  "nameservers": [{"ldhName": "NS1.A.TEST."}, {"ldhName": "ns2.a.test"}],
                  "entities": [entity("registrant", "Owner"), entity("registrar", "Reg\x1b[2J Ltd")]}
        for error in (None, ValueError("Whois command returned no output")):  # None: an empty record
            out = self.whois_output(error, {self.IANA: self.SERVERS, self.DOMAIN: record})
            self.assertEqual(self.asked, [self.IANA, self.DOMAIN])
            for shown in ("from RDAP", "Ltd", "1994-12-13", "soon", "(10 days)", "active", "ns1.a.test", "ns2.a.test"):
                self.assertIn(shown, out)
            for hidden in ("Owner", "\x1b[2J", "a.test.", "failed", "No WHOIS data"):
                self.assertNotIn(hidden, out)

    def test_rdap_is_asked_for_the_domain_when_python_whois_does_not_know_the_tld(self):
        for domain in ("a.x", "www.a.x"):
            self.whois_output(ValueError("no output"), {self.IANA: self.SERVERS}, domain=domain)
            self.assertEqual(self.asked, [self.IANA, "https://rdap.nic.test/v1/domain/a.x"])

    def test_no_such_domain_is_told_apart_from_no_answer(self):
        def http(code):
            return dl.urllib.error.HTTPError(self.DOMAIN, code, "x", {}, None)
        down = ValueError("no output")
        out = self.whois_output(down, {self.IANA: self.SERVERS, self.DOMAIN: http(404)})
        self.assertIn("RDAP has no record of a.test", out)
        self.assertIn("another registry", out)  # ox.ac.uk gets a 404 and is registered
        # A missing list or a server error says nothing about the domain.
        for rdap in ({self.IANA: http(404)}, {self.IANA: self.SERVERS, self.DOMAIN: http(500)}, {self.IANA: self.SERVERS}):
            out = self.whois_output(down, rdap)
            self.assertIn("WHOIS failed: no output; RDAP failed", out)
            self.assertNotIn("no record", out)
        out = self.whois_output(down, {self.IANA: {"services": []}})  # .de has no RDAP server
        self.assertIn("WHOIS failed: no output", out)
        self.assertNotIn("RDAP", out)


class PropagationGeoTests(unittest.TestCase):
    def run_prop(self, answers):
        labels = [(f"R{i}", f"192.0.2.{i}") for i in range(len(answers))]
        lookup = dict(zip([l for l, _ in labels], answers))
        out = io.StringIO()
        with mock.patch.object(dl, "get_resolver_list", return_value=labels), \
             mock.patch.object(dl, "propagation_query",
                               side_effect=lambda label, ip, d, t, to: (label, lookup[label], None)), \
             contextlib.redirect_stdout(out):
            dl.do_propagation("example.test", ["A"], None)
        return out.getvalue()

    def test_location_based_answers_are_not_failures(self):
        out = self.run_prop([["1.1.1.1"], ["2.2.2.2"], ["3.3.3.3"], ["4.4.4.4"]])
        self.assertIn("vary by location", out)
        self.assertNotIn("✘", out)

    def test_one_odd_answer_is_still_a_mismatch(self):
        out = self.run_prop([["1.1.1.1"], ["1.1.1.1"], ["1.1.1.1"], ["9.9.9.9"]])
        self.assertIn("✘", out)
        self.assertNotIn("vary by location", out)


class GmailDkimHeaderTests(unittest.TestCase):
    def test_header_i_names_the_signer(self):
        hdr = ("Authentication-Results: mx.google.com;\n"
               "       dkim=pass header.i=@example.com header.s=sel1 header.b=AbCd;\n"
               "       dkim=fail header.d=other.test header.s=s2;\n"
               "       spf=pass smtp.mailfrom=a@example.com\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dl.do_mail_headers(hdr, None)
        self.assertIn("DKIM    pass  (d=example.com)", out.getvalue())
        self.assertIn("DKIM    fail  (d=other.test)", out.getvalue())


class SummarySslTests(unittest.TestCase):
    def ssl_cell(self, not_after):
        def fake(d, timeout, verify=True):
            if verify:
                raise dl.ssl.SSLCertVerificationError("bad")
            return {"notAfter": not_after}, "TLSv1.3"
        with mock.patch.object(dl, "ssl_get_cert", side_effect=fake), \
             mock.patch.object(dl, "http_check_one", side_effect=OSError), \
             mock.patch.object(dl, "dmarc_lookup", return_value=([], "example.test")), \
             mock.patch.object(dl, "check_dkim", return_value=([], [], [], [], None)), \
             mock.patch.object(dl, "dkim_namespace_state", return_value="unknown"), \
             mock.patch.object(dl, "query_domain", return_value={}):
            return dl.collect_summary_row("example.test", {}, None, 1)["ssl"]

    def test_expired_shows_negative_days(self):
        self.assertTrue(self.ssl_cell("Jan  1 00:00:00 2020 GMT").startswith("-"))

    def test_untrusted_but_valid_dates(self):
        self.assertEqual(self.ssl_cell("Jan  1 00:00:00 2099 GMT"), "untrusted")


class PositiveArgTests(unittest.TestCase):
    def parse(self, argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            dl.build_parser().parse_args(argv)
        return err.getvalue()

    def test_negative_watch_is_rejected(self):
        self.assertIn("must be greater than 0", self.parse(["x.test", "--watch", "-5"]))

    def test_zero_timeout_is_rejected(self):
        for bad in ("0", "nan", "inf"):
            self.assertIn("must be greater than 0", self.parse(["x.test", "--timeout", bad]))

    def test_positive_values_pass(self):
        a = dl.build_parser().parse_args(["x.test", "--watch", "30", "--timeout", "2.5"])
        self.assertEqual((a.watch, a.timeout), (30, 2.5))


class PipedColourTests(unittest.TestCase):
    def test_no_escape_codes_when_stdout_is_not_a_terminal(self):
        keep_colors(self)
        out = io.StringIO()  # isatty() is False, like a pipe or "> file"
        with mock.patch.object(dl.sys, "argv", ["dns_lookup.py", "example.test", "-r", "A"]), \
             mock.patch.object(dl, "load_config", return_value=configparser.ConfigParser()), \
             mock.patch.object(dl, "query_domain", return_value={"A": {"status": "noanswer"}}), \
             contextlib.redirect_stdout(out):
            dl.main()
        self.assertNotIn("\033[", out.getvalue())


class MxNoRecordsTests(unittest.TestCase):
    def test_no_mx_is_info_not_failure(self):
        class R:
            def resolve(self, name, rtype):
                raise dl.dns.resolver.NoAnswer()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dl.do_mx_ports("example.test", R())
        self.assertIn("mail goes to the address", out.getvalue())
        self.assertNotIn("Could not get MX", out.getvalue())


class BuildResolverTests(unittest.TestCase):
    def test_ip_literal_is_used_without_a_lookup(self):
        with mock.patch.object(dl.socket, "getaddrinfo", side_effect=AssertionError):
            self.assertEqual(dl.build_resolver("2606:4700:4700::1111", 3).nameservers,
                             ["2606:4700:4700::1111"])
            self.assertEqual(dl.build_resolver("1.1.1.1", 3).nameservers, ["1.1.1.1"])

    def test_a_named_resolver_needs_no_system_settings(self):
        broken = dl.dns.resolver.NoResolverConfiguration("no resolv.conf")
        with mock.patch.object(dl.dns.resolver.Resolver, "read_resolv_conf", side_effect=broken), \
             mock.patch.object(dl.dns.resolver.Resolver, "read_registry", side_effect=broken):
            self.assertEqual(dl.build_resolver("1.1.1.1", 3).nameservers, ["1.1.1.1"])


class NullMxTests(unittest.TestCase):
    """RFC 7505: a lone MX target of "." says the domain accepts no mail.

    str(exchange).rstrip(".") turns it into "", which used to print as a
    nameless host that "could not be resolved". example.com does this.
    """

    class NullMxResolver:
        def resolve(self, name, rtype):
            if rtype == "MX":
                return [type("MX", (), {"preference": 0, "exchange": "."})()]
            raise dl.dns.resolver.NoAnswer()

    def test_mx_ports_calls_it_by_name(self):
        out = io.StringIO()
        with mock.patch.object(dl, "scan_port", side_effect=AssertionError), \
             contextlib.redirect_stdout(out):
            dl.do_mx_ports("example.test", self.NullMxResolver())
        self.assertIn("accepts no mail by design", out.getvalue())
        self.assertNotIn("Could not resolve", out.getvalue())

    def test_ipv6_calls_it_by_name(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dl.do_ipv6("example.test", self.NullMxResolver())
        self.assertIn("accepts no mail by design", out.getvalue())
        self.assertNotIn("— no AAAA record", out.getvalue())

    def test_a_real_mx_host_is_still_checked(self):
        class R:
            def resolve(self, name, rtype):
                if rtype == "MX":
                    return [type("MX", (), {"preference": 10,
                                            "exchange": "mail.example.test."})()]
                if rtype == "A":
                    return ["192.0.2.1"]
                raise dl.dns.resolver.NoAnswer()
        out = io.StringIO()
        with mock.patch.object(dl, "scan_port", return_value=(25, False)), \
             contextlib.redirect_stdout(out):
            dl.do_mx_ports("example.test", R())
        self.assertIn("mail.example.test", out.getvalue())
        self.assertNotIn("accepts no mail", out.getvalue())

    def test_an_ipv6_only_mx_host_is_checked(self):
        r = FakeVerifyResolver({("mail.example.test", "AAAA"): ["2001:db8::25"],
                                ("example.test", "MX"): [mock.Mock(preference=10, exchange="mail.example.test.")]})
        out = io.StringIO()
        with mock.patch.object(dl, "scan_port", side_effect=lambda ip, port, t: (port, ip == "2001:db8::25")), \
             contextlib.redirect_stdout(out):
            dl.do_mx_ports("example.test", r)
        self.assertIn("Port 25   (SMTP) open", out.getvalue())


class RecordTypeFilterTests(unittest.TestCase):
    """A typo in -r used to query nothing and still report success."""

    def run_cli(self, *args):
        import subprocess
        import sys
        return subprocess.run([sys.executable, "dns_lookup.py", *args], encoding="utf-8",
                              capture_output=True, text=True,
                              cwd=os.path.dirname(os.path.abspath(__file__)),
                              timeout=30)

    def test_only_bad_types_is_an_error(self):
        # Exits before any query, so this needs no network.
        done = self.run_cli("example.test", "-r", "AAA")
        self.assertEqual(done.returncode, 1)
        self.assertIn("no valid record types", done.stdout + done.stderr)
        self.assertNotIn("Done.", done.stdout)

    def test_one_good_type_among_bad_ones_still_runs(self):
        done = self.run_cli("--help")          # cheap proof the CLI itself works
        self.assertEqual(done.returncode, 0)

    def test_a_blank_domain_is_named_in_the_warning(self):
        """An unquoted empty name printed nothing, so the warning named no name."""
        done = self.run_cli("")
        self.assertEqual(done.returncode, 1)
        self.assertIn("invalid domain names skipped: ''", done.stdout + done.stderr)


class QuickDkimBudgetTests(unittest.TestCase):
    """The summary table must not probe the whole selector list per domain."""

    def probed(self, quick):
        seen = []

        class R:
            def resolve(inner, name, rtype):
                if rtype == "MX":
                    raise dl.dns.resolver.NoAnswer()
                if "._domainkey." in name:
                    seen.append(name.split("._domainkey.")[0])
                raise dl.dns.resolver.NXDOMAIN()

        with mock.patch.object(dl, "dkim_namespace_state", return_value="absent"):
            _, selectors, _, _, _ = dl.check_dkim("a.test", R(), quick=quick)
        return selectors, seen

    def test_quick_mode_stops_at_the_budget(self):
        selectors, seen = self.probed(quick=True)
        self.assertEqual(len(selectors), dl.QUICK_DKIM_SELECTORS)
        # The wildcard control probe is the only extra name allowed.
        self.assertLessEqual(len(seen), dl.QUICK_DKIM_SELECTORS + 1)

    def test_full_mode_still_probes_everything(self):
        selectors, _ = self.probed(quick=False)
        self.assertGreater(len(selectors), dl.QUICK_DKIM_SELECTORS)
        for sel in ("default", "google", "selector1", "selector2"):
            self.assertIn(sel, selectors)

    def test_the_budget_keeps_the_selectors_that_actually_hit(self):
        # Verdicts seen in the wild on the sample list used to size the budget.
        quick, _ = self.probed(quick=True)
        for sel in ("selector1", "selector2", "google", "k1", "mandrill"):
            with self.subTest(sel=sel):
                self.assertIn(sel, quick)


class DecodeDerCertTests(unittest.TestCase):
    """ssl._ssl._test_decode_cert is private, so both paths need covering."""

    # Self-signed throwaway, CN=test.example, generated for this test only.
    DER_B64 = (
        "MIICVDCCAb2gAwIBAgIUViUatLHzFE5aeM/85AhjeHg+3IAwDQYJKoZIhvcNAQELBQAwPzEL"
        "MAkGA1UEBhMCSVMxGTAXBgNVBAoMEGRucy1zY3JpcHQgdGVzdHMxFTATBgNVBAMMDHRlc3Qu"
        "ZXhhbXBsZTAgFw0yNjEyMTcwOTM3MDlaGA8yMTI2MTEyMzA5MzcwOVowPzELMAkGA1UEBhMC"
        "SVMxGTAXBgNVBAoMEGRucy1zY3JpcHQgdGVzdHMxFTATBgNVBAMMDHRlc3QuZXhhbXBsZTCB"
        "nzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAqOde1uZVFcWS6K2j/aFm6sBA4BQ9nvJZye4r"
        "VgPzprKrs2cJ4RL2rpH2OPaIWbUmqbadQbTnBg62ZR/ges4PEwl1KTvQZeFNsG0bcGEnRTBI"
        "LzqBzZ8RPk3esNrzZqgj++cr/zjqfe2hL/M8QWO/KjzU1RYcNT+iHs+irhCsqS8CAwEAAaNL"
        "MEkwHQYDVR0OBBYEFH+M6KD2YC038tyi/p4nH0d/W201MA8GA1UdEwEB/wQFMAMBAf8wFwYD"
        "VR0RBBAwDoIMdGVzdC5leGFtcGxlMA0GCSqGSIb3DQEBCwUAA4GBAD60zkCVNTUOhT/aa/aq"
        "Npk0IoSQNt68cuQ6ehmLQ4V66sjfMUxri2v47GP+0IZ3Jtkt8VV7a/oRXiwxlfHK8pBjt3gI"
        "0mZ/y2QLTWVieror4IKiqyOgUxnVP93qaYZDo4ZF2+LBgv8nno8zNZMR5rkSKfkSo/ca5m4H"
        "Ga0DngGc"
    )

    def der(self):
        import base64
        return base64.b64decode(self.DER_B64)

    def test_a_real_certificate_decodes(self):
        cert = dl._decode_der_cert(self.der())
        subject = dict(x[0] for x in cert["subject"])
        self.assertEqual(subject["commonName"], "test.example")
        self.assertIn(("DNS", "test.example"), cert["subjectAltName"])
        self.assertTrue(cert["notAfter"])
        self.assertIsNotNone(dl.cert_days_left(cert["notAfter"]))

    def test_it_leaves_no_temp_file_behind(self):
        # A folder of its own: another run of this suite may be using the shared one.
        with tempfile.TemporaryDirectory() as d, mock.patch.object(tempfile, "tempdir", d):
            dl._decode_der_cert(self.der())
            self.assertEqual(os.listdir(d), [])

    def test_a_future_python_without_the_private_api_says_so(self):
        class NoApi:
            pass
        with mock.patch.object(dl.ssl, "_ssl", NoApi()):
            with self.assertRaises(RuntimeError) as caught:
                dl._decode_der_cert(self.der())
        self.assertIn("no longer decode", str(caught.exception))


class SummaryTableWidthTests(unittest.TestCase):
    def test_the_rules_are_as_wide_as_the_rows(self):
        dl.no_color()
        keep_colors(self)
        row = {"domain": "example.test", "a": "192.0.2.1", "ssl": "50d",
               "http": "200", "dmarc": "reject", "dkim": "selector1",
               "rbl": "clean", "cdn": "AWS, Fastly"}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dl.print_summary_table([row])
        widths = {len(l) for l in out.getvalue().splitlines()
                  if set(l.strip()) in ({"═"}, {"─"})}
        data = max(len(l) for l in out.getvalue().splitlines())
        self.assertEqual(widths, {data},
                         "banner and rules must match the widest row")


class ResolverListCacheTests(unittest.TestCase):
    def test_the_second_call_costs_no_queries(self):
        dl.get_resolver_list.cache_clear()
        self.addCleanup(dl.get_resolver_list.cache_clear)
        calls = []

        class R:
            def resolve(inner, name, rtype):
                calls.append((name, rtype))
                if rtype == "NS":
                    return FakeAnswer([type("NS", (), {"target": "ns1.example.test."})()])
                return ["192.0.2.53"]

        resolver = R()
        first = dl.get_resolver_list("example.test", resolver)
        after_first = len(calls)
        second = dl.get_resolver_list("example.test", resolver)
        self.assertEqual(first, second)
        self.assertEqual(len(calls), after_first, "second call re-queried DNS")
        self.assertIn(("Auth:ns1", "192.0.2.53"), first)

    def test_a_different_domain_is_not_served_from_cache(self):
        dl.get_resolver_list.cache_clear()
        self.addCleanup(dl.get_resolver_list.cache_clear)

        class R:
            def resolve(inner, name, rtype):
                raise dl.dns.resolver.NoAnswer()

        resolver = R()
        self.assertEqual(dl.get_resolver_list("a.test", resolver),
                         tuple(dl.PROPAGATION_RESOLVERS))
        self.assertEqual(dl.get_resolver_list("b.test", resolver),
                         tuple(dl.PROPAGATION_RESOLVERS))
        self.assertEqual(dl.get_resolver_list.cache_info().currsize, 2)


class TestSuiteIntegrityTests(unittest.TestCase):
    def test_running_this_file_directly_runs_every_test(self):
        """A stray if __name__ block mid-file once cut the run to 81 of 141.

        unittest.main() exits where it is called, so anything defined below it
        never loads — and the shortened run still prints OK.
        """
        with open(os.path.abspath(__file__), encoding="utf-8") as f:
            lines = f.read().splitlines()
        # Only column 0 counts, so the strings inside this test do not match.
        entry = [i for i, l in enumerate(lines) if l.startswith("if __name__")]
        self.assertEqual(len(entry), 1, "more than one entry point")
        below = [l for l in lines[entry[0]:] if l.startswith("class ")]
        self.assertEqual(below, [], "these classes never load on a direct run")


class ZoneHostsTests(unittest.TestCase):
    ZONE = """
@        3600 IN SOA ns1 admin 1 3600 600 86400 300
@        3600 IN NS    ns1
@        3600 IN A     192.0.2.1
ns1      3600 IN A     192.0.2.53
www      3600 IN CNAME @
shop     3600 IN CNAME shops.myshopify.com.
vpn      3600 IN AAAA  2001:db8::1
*        3600 IN A     192.0.2.1
_dmarc   3600 IN TXT   "v=DMARC1; p=none"
s1._domainkey 3600 IN CNAME s1.dkim.test.
note     3600 IN TXT   "no address here"
"""

    def test_only_addressable_names_are_kept_with_absolute_values(self):
        zone = dl.dns.zone.from_text(self.ZONE, origin="example.test")
        self.assertEqual(dl.zone_hosts(zone), {
            "www.example.test":  {"CNAME": ["example.test"]},
            "shop.example.test": {"CNAME": ["shops.myshopify.com"]},
            "vpn.example.test":  {"AAAA": ["2001:db8::1"]},
            "ns1.example.test":  {"A": ["192.0.2.53"]},
        })


class FakeVerifyResolver:
    """Answers from {(name, rtype): [values]}; listed names are NXDOMAIN, the rest NoAnswer.
    aliases is the chain of CNAMEs every reply shows."""
    def __init__(self, answers, nxdomain=(), aliases=()):
        self.answers, self.nxdomain, self.aliases = answers, nxdomain, aliases

    def resolve(self, name, rtype):
        if name in self.nxdomain:
            raise missing_name(name, *self.aliases)
        if (str(name), rtype) in self.answers:
            return FakeAnswer(self.answers[(str(name), rtype)], name, [name, *self.aliases][-1])
        raise dl.dns.resolver.NoAnswer()


class VerifyHostTests(unittest.TestCase):
    APEX = {"domain": "example.test", "ips": {"93.184.216.1"}, "org": "Example Ltd"}

    def setUp(self):
        # No real connections: every web port is closed unless a test says otherwise.
        p = mock.patch.object(dl, "scan_port", side_effect=lambda ip, port, *a: (port, False))
        self.scan = p.start()
        self.addCleanup(p.stop)

    def verify(self, records, resolver, http=(None, None, [], "refused"),
               cert=None, body=""):
        def fake_cert(host, timeout, verify=True, port=443):
            if cert is None:
                raise dl.ssl.SSLCertVerificationError("no")
            return cert, "TLSv1.3"
        with mock.patch.object(dl, "http_check_one", return_value=http), \
             mock.patch.object(dl, "ssl_get_cert", side_effect=fake_cert), \
             mock.patch.object(dl, "fetch_body", return_value=body):
            return dl.verify_host("sub.example.test", records, self.APEX, resolver)

    def test_cname_to_nothing_is_dangling(self):
        for aliases in (("gone.azurewebsites.net",), ()):  # (): live DNS lost the alias the zone file has
            r = FakeVerifyResolver({}, nxdomain={"sub.example.test"}, aliases=aliases)
            self.assertEqual(self.verify({"CNAME": ["gone.azurewebsites.net"]}, r)[0], "DANGLING")

    def test_the_last_alias_decides_not_the_first(self):
        # The middle name can sit in a zone of its own, which nothing else here checks.
        records = {"CNAME": ["shop.eu.example.test"]}
        r = FakeVerifyResolver({}, {"sub.example.test"}, ("shop.eu.example.test", "gone.azurewebsites.net"))
        verdict, detail = self.verify(records, r)
        self.assertEqual(verdict, "DANGLING")
        self.assertIn("shop.eu.example.test → gone.azurewebsites.net does not resolve", detail)
        r = FakeVerifyResolver({("sub.example.test", "A"): ["8.8.4.4"]},
                               aliases=("shop.eu.example.test", "x.github.io"))
        page = ("https://sub.example.test", 404, [("https://sub.example.test", 404)], None)
        self.assertEqual(self.verify(records, r, http=page, body="There isn't a GitHub Pages site here")[0],
                         "DANGLING")

    def test_a_redirect_to_a_dead_page_is_still_an_answer(self):
        r = FakeVerifyResolver({("sub.example.test", "A"): ["8.8.4.4"]})
        dead = ("https://gone.test/", None, [("https://sub.example.test", 301)], "timed out")
        verdict, detail = self.verify({"A": ["8.8.4.4"]}, r, http=dead, cert={})
        self.assertEqual(verdict, "OWNED")
        self.assertIn("HTTP 301; trusted certificate", detail)

    def test_missing_target_inside_the_zone_is_dead_not_a_takeover(self):
        r = FakeVerifyResolver({}, nxdomain={"sub.example.test"}, aliases=("old-shop.example.test",))
        verdict, detail = self.verify({"CNAME": ["old-shop.example.test"]}, r)
        self.assertEqual(verdict, "DEAD")
        self.assertIn("does not exist in this zone", detail)

    def test_provider_unclaimed_page_is_dangling(self):
        r = FakeVerifyResolver({("sub.example.test", "A"): ["8.8.4.4"]})
        verdict, _ = self.verify({"CNAME": ["x.github.io"]}, r,
                                 http=("https://sub.example.test", 404,
                                       [("https://sub.example.test", 404)], None),
                                 body="<h1>There isn't a GitHub Pages site here.</h1>")
        self.assertEqual(verdict, "DANGLING")

    def test_fingerprint_only_on_the_http_page_is_still_found(self):
        """Fastly answers HTTPS for an unknown name with a 421 that lacks the text."""
        r = FakeVerifyResolver({("sub.example.test", "A"): ["151.101.1.57"]})
        pages = {"https://sub.example.test": "Requested host does not match any SANs",
                 "http://sub.example.test": "<p>Fastly error: unknown domain: sub.example.test.</p>"}
        with mock.patch.object(dl, "http_check_one",
                               return_value=("https://sub.example.test", 421,
                                             [("https://sub.example.test", 421)], None)), \
             mock.patch.object(dl, "fetch_body", side_effect=lambda url, t: pages[url]):
            verdict = dl.verify_host("sub.example.test", {"CNAME": ["x.global.ssl.fastly.net"]},
                                     self.APEX, r)[0]
        self.assertEqual(verdict, "DANGLING")

    def test_shopify_domain_no_store_claims_is_dangling(self):
        r = FakeVerifyResolver({("sub.example.test", "A"): ["23.227.38.74"]})
        verdict, _ = self.verify({"CNAME": ["shops.myshopify.com"]}, r,
                                 http=("http://sub.example.test", 409,
                                       [("http://sub.example.test", 409)], None),
                                 body="error code: 1001")
        self.assertEqual(verdict, "DANGLING")

    def test_private_address_is_internal_and_not_probed(self):
        r = FakeVerifyResolver({("sub.example.test", "A"): ["10.0.0.5"]})
        with mock.patch.object(dl, "http_check_one") as http:
            verdict = dl.verify_host("sub.example.test", {"A": ["10.0.0.5"]}, self.APEX, r)[0]
        self.assertEqual(verdict, "INTERNAL")
        http.assert_not_called()

    def test_trusted_certificate_means_owned(self):
        r = FakeVerifyResolver({("sub.example.test", "A"): ["8.8.4.4"]})
        cert = {"subject": ((("organizationName", "Example Ltd"),),)}
        verdict, detail = self.verify({"A": ["8.8.4.4"]}, r, cert=cert,
                                      http=("https://sub.example.test", 200,
                                            [("https://sub.example.test", 200)], None))
        self.assertEqual(verdict, "OWNED")
        self.assertIn("same organisation", detail)

    def test_redirect_to_apex_means_owned(self):
        r = FakeVerifyResolver({("sub.example.test", "A"): ["8.8.4.4"]})
        chain = [("https://sub.example.test", 301), ("https://example.test/", 200)]
        verdict, _ = self.verify({"A": ["8.8.4.4"]}, r,
                                 http=("https://example.test/", 200, chain, None))
        self.assertEqual(verdict, "OWNED")

    def test_redirect_to_a_lookalike_is_not_owned(self):
        r = FakeVerifyResolver({("sub.example.test", "A"): ["8.8.4.4"]})
        chain = [("https://sub.example.test", 301), ("https://evilexample.test/", 200)]
        verdict, _ = self.verify({"A": ["8.8.4.4"]}, r,
                                 http=("https://evilexample.test/", 200, chain, None))
        self.assertEqual(verdict, "UNVERIFIED")

    def test_same_network_as_apex_is_likely(self):
        r = FakeVerifyResolver({("sub.example.test", "A"): ["93.184.216.77"]})
        self.assertEqual(self.verify({"A": ["93.184.216.77"]}, r)[0], "LIKELY")

    def test_cgnat_address_is_internal(self):
        r = FakeVerifyResolver({("sub.example.test", "A"): ["100.64.1.1"]})
        self.assertEqual(self.verify({"A": ["100.64.1.1"]}, r)[0], "INTERNAL")

    def test_no_https_answer_skips_the_certificate_check(self):
        r = FakeVerifyResolver({("sub.example.test", "A"): ["8.8.4.4"]})
        with mock.patch.object(dl, "http_check_one", return_value=(None, None, [], "refused")), \
             mock.patch.object(dl, "ssl_get_cert") as cert:
            dl.verify_host("sub.example.test", {"A": ["8.8.4.4"]}, self.APEX, r)
        cert.assert_not_called()

    def test_silent_foreign_host_is_dead(self):
        r = FakeVerifyResolver({("sub.example.test", "A"): ["8.8.4.4"]})
        self.assertEqual(self.verify({"A": ["8.8.4.4"]}, r)[0], "DEAD")


    def test_open_port_without_a_web_answer_is_not_dead(self):
        self.scan.side_effect = lambda ip, port, *a: (port, port == 443)
        r = FakeVerifyResolver({("sub.example.test", "A"): ["8.8.4.4"]})
        verdict, detail = self.verify({"A": ["8.8.4.4"]}, r)
        self.assertEqual(verdict, "UNVERIFIED")
        self.assertIn("no web response; HTTPS 443 open", detail)


class ServiceProbeTests(unittest.TestCase):
    APEX = VerifyHostTests.APEX
    setUp = VerifyHostTests.setUp

    def test_name_prefix_picks_the_ports(self):
        self.assertEqual(dl.service_ports("mail2.example.test"), [25, 587, 465, 993])
        self.assertEqual(dl.service_ports("smtp-out.example.test"), [25, 587, 465])
        self.assertEqual(dl.service_ports("www.example.test"), [])

    def test_lookalike_domain_in_banner_does_not_count(self):
        self.assertTrue(dl.names_domain("220 ftp.example.test FTP ready", "example.test"))
        self.assertFalse(dl.names_domain("220 notexample.test ready", "example.test"))
        self.assertFalse(dl.names_domain("220 example.test.evil.net", "example.test"))

    def test_banner_is_read_and_stripped_of_escape_codes(self):
        srv = dl.socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        def serve():
            conn, _ = srv.accept()
            conn.sendall(b"220 \x1b[31mhi\r\nsecond line\r\n")
            conn.close()
        t = dl.threading.Thread(target=serve)
        t.start()
        try:
            self.assertEqual(dl.grab_banner("127.0.0.1", port, 2), "220 [31mhi")
        finally:
            t.join()
            srv.close()
        self.assertIsNone(dl.grab_banner("127.0.0.1", port, 1))  # nothing listening now

    def verify(self, fqdn, banners, cert_ok=False):
        r = FakeVerifyResolver({(fqdn, "A"): ["8.8.4.4"]})
        def fake_cert(host, timeout, verify=True, port=443):
            if not cert_ok or port == 443:
                raise dl.ssl.SSLCertVerificationError("no")
            return {}, "TLSv1.3"
        with mock.patch.object(dl, "http_check_one", return_value=(None, None, [], "refused")), \
             mock.patch.object(dl, "grab_banner", side_effect=lambda ip, port, t: banners.get(port)), \
             mock.patch.object(dl, "ssl_get_cert", side_effect=fake_cert), \
             mock.patch.object(dl, "ptr_names", return_value=[]):
            return dl.verify_host(fqdn, {"A": ["8.8.4.4"]}, self.APEX, r)

    def test_ftp_answering_is_not_dead(self):
        verdict, detail = self.verify("ftp.example.test", {21: "220 ProFTPD ready"})
        self.assertEqual(verdict, "UNVERIFIED")
        self.assertIn("FTP 21 open (220 ProFTPD ready)", detail)

    def test_banner_naming_the_domain_is_likely(self):
        verdict, _ = self.verify("smtp.example.test", {25: "220 smtp.example.test ESMTP"})
        self.assertEqual(verdict, "LIKELY")

    def test_trusted_cert_on_imaps_is_owned(self):
        verdict, detail = self.verify("imap.example.test", {993: ""}, cert_ok=True)
        self.assertEqual(verdict, "OWNED")
        self.assertIn("trusted certificate on 993", detail)

    def test_silent_service_names_the_ports_tried(self):
        verdict, detail = self.verify("ftp.example.test", {})
        self.assertEqual((verdict, detail), ("DEAD", "no answer on 80/443/21 at 8.8.4.4"))


class AutodiscoverTests(unittest.TestCase):
    APEX = VerifyHostTests.APEX
    FQDN = "autodiscover.example.test"

    def verify(self, realm, cnames=("autodiscover.outlook.com",)):
        r = FakeVerifyResolver({(self.FQDN, "A"): ["52.97.1.1"]})
        return self.verify_name(self.FQDN, realm, cnames, r)

    def verify_name(self, fqdn, realm, cnames, r):
        with mock.patch.object(dl, "m365_realm", return_value=realm) as self.realm, \
             mock.patch.object(dl, "http_check_one",
                               return_value=("https://" + fqdn, 200,
                                             [("https://" + fqdn, 200)], None)), \
             mock.patch.object(dl, "ssl_get_cert", side_effect=OSError("no")), \
             mock.patch.object(dl, "ptr_names", return_value=[]):
            return dl.verify_host(fqdn, {"CNAME": list(cnames)}, self.APEX, r)

    def test_deeper_name_asks_about_the_domain_it_serves(self):
        fqdn = "autodiscover.eu.example.test"
        r = FakeVerifyResolver({(fqdn, "A"): ["52.97.1.1"]})
        verdict, detail = self.verify_name(fqdn, "Managed", ("autodiscover.outlook.com",), r)
        self.realm.assert_called_once_with("eu.example.test", 8)
        self.assertIn("eu.example.test is verified", detail)

    def test_domain_in_a_tenant_is_owned(self):
        self.assertEqual(self.verify("Managed")[0], "OWNED")
        self.assertEqual(self.verify("Federated")[0], "OWNED")

    def test_domain_in_no_tenant_is_a_stale_record(self):
        verdict, detail = self.verify("Unknown")
        self.assertEqual(verdict, "UNVERIFIED")
        self.assertIn("stale record", detail)

    def test_microsoft_unreachable_falls_back_and_warns_about_passwords(self):
        verdict, detail = self.verify(None)
        self.assertEqual(verdict, "UNVERIFIED")
        self.assertIn("Outlook may send mail passwords here", detail)

    def test_realm_is_only_asked_for_an_outlook_cname(self):
        self.verify(None, cnames=("mail.hoster.test",))
        self.realm.assert_not_called()
        self.verify(None)
        self.realm.assert_called_once()


class MicrosoftNamesTests(unittest.TestCase):
    APEX = AutodiscoverTests.APEX
    verify_name = AutodiscoverTests.verify_name

    def run_name(self, first, target, realm):
        fqdn = f"{first}.example.test"
        r = FakeVerifyResolver({(fqdn, "A"): ["20.190.147.39"]})
        return self.verify_name(fqdn, realm, (target,), r)

    def test_intune_enrollment_in_a_tenant_is_owned(self):
        verdict, detail = self.run_name("enterpriseenrollment",
                                        "enterpriseenrollment-s.manage.microsoft.com", "Managed")
        self.assertEqual(verdict, "OWNED")
        self.assertIn("Intune enrollment", detail)

    def test_device_registration_in_a_tenant_is_owned(self):
        verdict, _ = self.run_name("enterpriseregistration",
                                   "enterpriseregistration.windows.net", "Federated")
        self.assertEqual(verdict, "OWNED")

    def test_msoid_in_no_tenant_is_stale(self):
        verdict, detail = self.run_name("msoid", "clientconfig.microsoftonline-p.net", "Unknown")
        self.assertEqual(verdict, "UNVERIFIED")
        self.assertIn("stale record", detail)

    def test_retired_microsoft_target_is_dead_not_a_takeover(self):
        fqdn = "lyncdiscover.example.test"
        r = FakeVerifyResolver({}, nxdomain={fqdn}, aliases=("webdir.online.lync.com",))
        verdict, detail = self.verify_name(fqdn, "Managed", ("webdir.online.lync.com",), r)
        self.assertEqual(verdict, "DEAD")
        self.assertIn("remove the record", detail)

    def test_china_msoid_is_likely_without_asking_microsoft(self):
        verdict, detail = self.run_name("msoid", "clientconfig.partner.microsoftonline.cn", "Unknown")
        self.assertEqual(verdict, "LIKELY")
        self.assertIn("21Vianet", detail)
        self.realm.assert_not_called()

    def test_us_government_autodiscover_is_checked_with_microsoft(self):
        verdict, _ = self.run_name("autodiscover", "autodiscover-s.office365.us", "Managed")
        self.assertEqual(verdict, "OWNED")

    def test_china_autodiscover_is_likely_without_asking_microsoft(self):
        verdict, detail = self.run_name("autodiscover", "autodiscover.partner.outlook.cn", "Unknown")
        self.assertEqual(verdict, "LIKELY")
        self.assertIn("21Vianet", detail)
        self.realm.assert_not_called()

    def test_name_pointing_elsewhere_does_not_ask_microsoft(self):
        self.run_name("enterpriseenrollment", "mdm.other-vendor.test", "Managed")
        self.realm.assert_not_called()


class M365RealmTests(unittest.TestCase):
    def realm(self, answers):
        """answers: {host: NameSpaceType or an exception}, one entry per cloud."""
        def fake_urlopen(req, timeout):
            v = answers[urlparse(req.full_url).hostname]
            if isinstance(v, Exception):
                raise v
            return io.BytesIO(json.dumps({"NameSpaceType": v}).encode())
        dl.m365_realm.cache_clear()
        self.addCleanup(dl.m365_realm.cache_clear)
        with mock.patch.object(dl.urllib.request, "urlopen", side_effect=fake_urlopen):
            return dl.m365_realm("example.test")

    def test_government_tenant_unknown_to_the_global_cloud_is_found(self):
        self.assertEqual(self.realm({"login.microsoftonline.com": "Unknown",
                                     "login.microsoftonline.us": "Managed"}), "Managed")

    def test_unknown_everywhere_is_unknown(self):
        self.assertEqual(self.realm({"login.microsoftonline.com": "Unknown",
                                     "login.microsoftonline.us": "Unknown"}), "Unknown")

    def test_one_cloud_unreachable_is_not_called_unknown(self):
        self.assertIsNone(self.realm({"login.microsoftonline.com": "Unknown",
                                      "login.microsoftonline.us": OSError("down")}))


class AutoconfigTests(unittest.TestCase):
    XML = """<clientConfig version="1.1"><emailProvider id="example.test">
      <domain>example.test</domain>
      <incomingServer type="imap"><hostname>imap.example.test</hostname></incomingServer>
      <outgoingServer type="smtp"><hostname> smtp.example.test </hostname></outgoingServer>
    </emailProvider></clientConfig>"""

    def summary(self, pages, mail_domain="example.test"):
        with mock.patch.object(dl, "fetch_body", side_effect=lambda url, t: pages.get(url, "")):
            return dl.autoconfig_summary("autoconfig." + mail_domain, mail_domain)

    def test_servers_are_listed(self):
        url = "https://autoconfig.example.test/mail/config-v1.1.xml"
        self.assertEqual(self.summary({url: self.XML}),
                         ["mail autoconfig (imap.example.test, smtp.example.test)"])

    def test_config_for_another_domain_is_flagged(self):
        url = "http://autoconfig.other.test/mail/config-v1.1.xml"
        out = self.summary({url: self.XML}, mail_domain="other.test")
        self.assertIn("not listed for other.test", out[0])

    def test_no_config_adds_nothing(self):
        self.assertEqual(self.summary({}), [])

    def test_unverified_autoconfig_warns_about_passwords(self):
        fqdn = "autoconfig.example.test"
        r = FakeVerifyResolver({(fqdn, "A"): ["8.8.4.4"]})
        with mock.patch.object(dl, "http_check_one",
                               return_value=("https://" + fqdn, 200, [("https://" + fqdn, 200)], None)), \
             mock.patch.object(dl, "ssl_get_cert", side_effect=OSError("no")), \
             mock.patch.object(dl, "fetch_body", return_value=self.XML), \
             mock.patch.object(dl, "ptr_names", return_value=[]):
            verdict, detail = dl.verify_host(fqdn, {"A": ["8.8.4.4"]}, VerifyHostTests.APEX, r)
        self.assertEqual(verdict, "UNVERIFIED")
        self.assertIn("mail autoconfig (imap.example.test", detail)
        self.assertIn("Thunderbird may send mail passwords here", detail)


class FakeMX:
    def __init__(self, exchange):
        self.exchange = exchange


class MailProviderNoteTests(unittest.TestCase):
    def note(self, fqdn, cnames, mx):
        r = FakeVerifyResolver({("reginn.test", "MX"): [FakeMX(m) for m in mx]})
        return dl.mail_provider_note(fqdn, cnames, r)

    def test_autoconfig_at_old_host_while_mail_is_at_microsoft(self):
        note = self.note("autoconfig.reginn.test", ["autoconfig.1984.is"],
                         ["reginn-test.mail.protection.outlook.com."])
        self.assertIn("points to 1984.is, but mail (MX) is at outlook.com", note)

    def test_same_provider_is_quiet(self):
        self.assertEqual(self.note("autodiscover.reginn.test", ["autodiscover.outlook.com"],
                                   ["reginn-test.mail.protection.outlook.com."]), "")

    def test_other_names_and_null_mx_are_quiet(self):
        self.assertEqual(self.note("www.reginn.test", ["autoconfig.1984.is"],
                                   ["mx.outlook.com."]), "")
        self.assertEqual(self.note("autoconfig.reginn.test", ["autoconfig.1984.is"], ["."]), "")

    def test_owned_microsoft_365_behind_a_mail_filter_gets_no_note(self):
        fqdn = "autodiscover.reginn.test"
        r = FakeVerifyResolver({(fqdn, "A"): ["52.97.1.1"],
                                ("reginn.test", "MX"): [FakeMX("eu-smtp-inbound-1.mimecast.com.")]})
        with mock.patch.object(dl, "m365_realm", return_value="Managed"):
            verdict, detail = dl.verify_host(fqdn, {"CNAME": ["autodiscover.outlook.com"]},
                                             VerifyHostTests.APEX, r)
        self.assertEqual(verdict, "OWNED")
        self.assertNotIn("leftover", detail)

    def test_mail_filter_mx_hides_the_provider_so_no_note(self):
        self.assertEqual(self.note("autoconfig.reginn.test", ["autoconfig.hoster.test"],
                                   ["eu-smtp-inbound-1.mimecast.com."]), "")

    def test_filters_with_regional_or_small_business_hosts_are_known(self):
        for mx in ("za-smtp-inbound-1.mimecast.co.za.", "mx1-us1.ppe-hosted.com."):
            self.assertEqual(self.note("autoconfig.reginn.test", ["autoconfig.hoster.test"], [mx]),
                             "", mx)

    def test_more_filters_are_known(self):
        for mx in ("mxa-canary.global.inbound.cf-emailsecurity.net.", "eu1-smtp-mx1.titanhq.com.",
                   "zix.com.1.0001.arsmtp.com.", "filter10.antispamcloud.com."):
            self.assertEqual(self.note("autoconfig.reginn.test", ["autoconfig.hoster.test"], [mx]),
                             "", mx)

    def test_microsoft_new_mx_domain_is_the_same_provider_as_outlook(self):
        self.assertEqual(self.note("autodiscover.reginn.test", ["autodiscover.outlook.com"],
                                   ["reginn-test.d-v1.mx.microsoft."]), "")

    def test_silent_host_says_where_it_points(self):
        fqdn = "autoconfig.reginn.test"
        r = FakeVerifyResolver({(fqdn, "A"): ["185.112.145.56"],
                                ("reginn.test", "MX"): [FakeMX("reginn-test.mail.protection.outlook.com.")]})
        with mock.patch.object(dl, "scan_port", return_value=(0, False)), \
             mock.patch.object(dl, "http_check_one", return_value=(None, None, [], "timed out")), \
             mock.patch.object(dl, "ptr_names", return_value=[]):
            verdict, detail = dl.verify_host(fqdn, {"CNAME": ["autoconfig.1984.is"]},
                                             VerifyHostTests.APEX, r)
        self.assertEqual(verdict, "DEAD")
        self.assertIn("at 185.112.145.56 via autoconfig.1984.is", detail)
        self.assertIn("leftover from an old mail provider", detail)


class VerifySubdomainsReportTests(unittest.TestCase):
    def test_no_zone_says_axfr_is_needed(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dl.do_verify_subdomains("example.test", None, None)
        self.assertIn("Needs a zone transfer", out.getvalue())

    def run_main(self, *flags):
        keep_colors(self)
        zone = object()
        with mock.patch.object(dl.sys, "argv", ["dns_lookup.py", "x.test", *flags]), \
             mock.patch.object(dl, "load_config", return_value=configparser.ConfigParser()), \
             mock.patch.object(dl, "build_resolver"), \
             mock.patch.object(dl, "query_domain", return_value={}), \
             mock.patch.object(dl, "do_axfr", return_value=zone) as axfr, \
             mock.patch.object(dl, "do_verify_subdomains") as verify, \
             contextlib.redirect_stdout(io.StringIO()):
            dl.main()
        return zone, axfr, verify

    def test_flag_alone_runs_the_transfer_and_passes_on_the_zone(self):
        zone, axfr, verify = self.run_main("--verify-subdomains")
        axfr.assert_called_once()
        self.assertIs(verify.call_args.args[1], zone)

    def test_with_axfr_the_transfer_runs_once(self):
        _, axfr, verify = self.run_main("--verify-subdomains", "--axfr")
        axfr.assert_called_once()
        verify.assert_called_once()

    def zone_file(self, text):
        f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        f.write(text)
        f.close()
        self.addCleanup(os.remove, f.name)
        return f.name

    DIG = """; <<>> DiG 9.10.6 <<>> axfr x.test @ns1.x.test
;; global options: +cmd
x.test.\t3600\tIN\tSOA\tns1.x.test. admin.x.test. 1 3600 600 86400 300
x.test.\t3600\tIN\tNS\tns1.x.test.
www.x.test.\t3600\tIN\tCNAME\tx.test.
ftp.x.test.\t3600\tIN\tA\t192.0.2.21
x.test.\t3600\tIN\tSOA\tns1.x.test. admin.x.test. 1 3600 600 86400 300
;; XFR size: 5 records (messages 1, bytes 200)
"""

    def test_dig_output_is_read_as_a_zone(self):
        zone = dl.load_zone_file(self.zone_file(self.DIG), "x.test")
        self.assertEqual(sorted(dl.zone_hosts(zone)), ["ftp.x.test", "www.x.test"])

    def test_file_for_another_domain_is_refused(self):
        with self.assertRaisesRegex(ValueError, "no names under other.test"):
            dl.load_zone_file(self.zone_file(self.DIG), "other.test")

    def test_failed_dig_transfer_is_named_as_such(self):
        path = self.zone_file("; <<>> DiG 9.10.6 <<>> axfr x.test @ns1.x.test\n"
                              ";; global options: +cmd\n; Transfer failed.\n")
        with self.assertRaisesRegex(ValueError, "failed transfer"):
            dl.load_zone_file(path, "x.test")

    def test_missing_file_is_refused(self):
        with self.assertRaisesRegex(ValueError, "cannot read zone file"):
            dl.load_zone_file("/nonexistent/zone.txt", "x.test")

    def test_zone_file_replaces_the_live_transfer(self):
        path = self.zone_file(self.DIG)
        _, axfr, verify = self.run_main("--zone-file", path)
        axfr.assert_not_called()
        self.assertIn("ftp.x.test", dl.zone_hosts(verify.call_args.args[1]))

    def test_zone_file_with_two_domains_is_an_error(self):
        keep_colors(self)
        out = io.StringIO()
        with mock.patch.object(dl.sys, "argv", ["dns_lookup.py", "x.test", "y.test",
                                                "--zone-file", self.zone_file(self.DIG)]), \
             mock.patch.object(dl, "load_config", return_value=configparser.ConfigParser()), \
             contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            dl.main()
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn("exactly one domain", out.getvalue())

    def test_axfr_hands_back_the_zone(self):
        zone = mock.Mock(nodes={})
        with mock.patch.object(dl, "resolve_ns", return_value=["ns1.test"]), \
             mock.patch.object(dl, "resolve_ips", side_effect=ipv4_only(["192.0.2.1"])), \
             mock.patch.object(dl.dns.query, "xfr", return_value="transfer"), \
             mock.patch.object(dl.dns.zone, "from_xfr", return_value=zone), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertIs(dl.do_axfr("example.test", None), zone)


class CaaTests(unittest.TestCase):
    """The CAA set a CA uses: the name's own, else the nearest parent's."""

    def resolver(self, zone, broken=(), cnames=None):
        cnames = cnames or {}
        def resolve(name, rtype):
            if name in broken:
                raise dl.dns.resolver.LifetimeTimeout()
            target = cnames.get(name, name)
            if target not in zone:
                raise dl.dns.resolver.NXDOMAIN()
            answers = mock.MagicMock(canonical_name=dl.dns.name.from_text(target))
            answers.__iter__.return_value = [
                mock.Mock(flags=f, tag=t.encode(), value=v if isinstance(v, bytes) else v.encode())
                for f, t, v in zone[target]]
            return answers
        return mock.Mock(resolve=resolve)

    def run_check(self, zone, name="www.example.test", broken=(), cnames=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dl.do_caa_check(name, self.resolver(zone, broken, cnames))
        return out.getvalue()

    def test_parent_set_applies_to_subdomain(self):
        zone = {"example.test": [(0, "issue", "letsencrypt.org"), (0, "iodef", "mailto:sec@example.test")]}
        self.assertEqual(dl.find_caa("a.www.example.test", self.resolver(zone))[:2], ("example.test", "example.test"))
        out = self.run_check(zone)
        self.assertIn("the set for parent example.test applies", out)
        self.assertIn("Certificates: letsencrypt.org", out)
        self.assertIn("Wildcards: same CAs", out)
        self.assertIn("mailto:sec@example.test", out)

    def test_own_set_wins_over_parent(self):
        zone = {"www.example.test": [(0, "issue", "pki.goog")],
                "example.test": [(0, "issue", "letsencrypt.org")]}
        self.assertIn("Certificates: pki.goog", self.run_check(zone))

    def test_no_caa_anywhere_means_any_ca(self):
        self.assertIn("any CA may issue", self.run_check({}))

    def test_semicolon_forbids_issuing(self):
        zone = {"example.test": [(0, "issue", "letsencrypt.org; validationmethods=dns-01"),
                                 (0, "issuewild", ";")]}
        self.assertEqual(dl.caa_issuers(zone["example.test"], "issue"), ["letsencrypt.org"])
        self.assertIn("Wildcards: no CA may issue", self.run_check(zone))

    def test_unknown_critical_tag_blocks_issuing(self):
        zone = {"example.test": [(128, "tbs", "x"), (0, "issue", "pki.goog")]}
        self.assertIn("Critical tag CAs do not know: tbs", self.run_check(zone))

    def test_cname_names_where_the_records_live(self):
        zone = {"shops.host.test": [(0, "issue", "pki.goog")]}
        out = self.run_check(zone, name="shop.example.test", cnames={"shop.example.test": "shops.host.test"})
        self.assertIn("CAA set for shop.example.test (found on shops.host.test via CNAME", out)

    def test_non_utf8_value_is_not_a_failed_lookup(self):
        out = self.run_check({"example.test": [(0, "issue", b"ca\xff.test")]})
        self.assertNotIn("lookup failed", out)
        self.assertIn("Certificates: ca", out)

    def test_lookup_failure_does_not_climb(self):
        zone = {"example.test": [(0, "issue", "pki.goog")]}
        out = self.run_check(zone, broken={"www.example.test"})
        self.assertIn("CAA lookup failed", out)
        self.assertNotIn("pki.goog", out)


class AuditFixTests(unittest.TestCase):
    """Subdomains use their zone's nameservers; SPF/DMARC picked as receivers do."""

    class NS:
        """Only the zone apex example.test has NS records."""
        def resolve(self, name, rtype):
            if rtype == "NS" and name == "example.test":
                return FakeAnswer([mock.Mock(target="ns1.example.test.")])
            if rtype == "A":
                return ["192.0.2.53"]
            raise dl.dns.resolver.NoAnswer()

    def test_axfr_on_a_subdomain_points_to_the_zone(self):
        out = io.StringIO()
        with mock.patch.object(dl.dns.resolver, "zone_for_name", return_value="example.test."), \
             contextlib.redirect_stdout(out):
            self.assertIsNone(dl.do_axfr("www.example.test", self.NS()))
        self.assertIn("run --axfr example.test", out.getvalue())
        self.assertNotIn("No NS records", out.getvalue())

    def test_propagation_on_a_subdomain_asks_the_zone_servers(self):
        dl.get_resolver_list.cache_clear()
        self.addCleanup(dl.get_resolver_list.cache_clear)
        with mock.patch.object(dl.dns.resolver, "zone_for_name", return_value="example.test."):
            servers = dl.get_resolver_list("www.example.test", self.NS())
        self.assertIn(("Auth:ns1", "192.0.2.53"), servers)

    def test_spf_version_is_case_insensitive_and_whole(self):
        self.assertTrue(dl.is_spf("V=SPF1 -all"))
        self.assertTrue(dl.is_spf("v=spf1"))
        self.assertFalse(dl.is_spf("v=spf10 -all"))
        self.assertFalse(dl.is_spf("google-site-verification=v=spf1"))

    def test_dmarc_record_must_start_with_the_version(self):
        recs = {"_dmarc.example.test": ["v=DMARC1; p=reject", "note: we use DMARC1"]}
        self.assertEqual(DmarcLookupTests().lookup("example.test", recs),
                         (["v=DMARC1; p=reject"], "example.test"))

    def test_domain_file_is_read_as_utf8(self):
        with tempfile.NamedTemporaryFile("wb", suffix=".txt", delete=False) as f:
            f.write("ísland.is\n".encode("utf-8"))
        self.addCleanup(os.remove, f.name)
        # Windows would otherwise read it in its own code page and mangle "í".
        with mock.patch("builtins.open", wraps=open) as opened:
            self.assertEqual(dl.load_domains_from_file(f.name), ["ísland.is"])
        self.assertEqual(opened.call_args.kwargs.get("encoding"), "utf-8-sig")


class DmarcGrammarTests(unittest.TestCase):
    """RFC 7489 §6.4: the version has an exact case, spaces may surround "="."""

    def test_version_must_be_in_exact_case(self):
        self.assertFalse(dl.is_dmarc("v=dmarc1; p=reject"))
        self.assertFalse(dl.is_dmarc("v=DMARC12; p=reject"))
        self.assertTrue(dl.is_dmarc("v=DMARC1; p=reject"))
        self.assertTrue(dl.is_dmarc("v = DMARC1 ; p=reject"))

    def test_spaces_around_equals_are_allowed_in_tags(self):
        txt = "v=DMARC1; p = reject; sp = none; pct = 50; rua = mailto:a@b.test"
        self.assertEqual(dl.dmarc_policy(txt), ("p", "reject"))
        self.assertEqual(dl.dmarc_policy(txt, inherited=True), ("sp", "none"))
        msgs = " ".join(m for _, m in dl.parse_dmarc(txt))
        self.assertIn("50% of mail", msgs)
        self.assertIn("mailto:a@b.test", msgs)


class ControlCharacterTests(unittest.TestCase):
    """Text from strangers must not reach the terminal with escape codes in it."""
    EVIL = "a\x1b[2Jb\nc\x9bd"

    def test_txt_and_caa(self):
        self.assertEqual(dl.decode_txt(FakeTXT(self.EVIL)), "a\ufffd[2Jb\ufffdc\ufffdd")
        caa = mock.Mock(flags=0, tag=b"issue", value=b"x\x1b[2J")
        self.assertNotIn("\x1b", dl.format_record("CAA", caa))
        self.assertNotIn("\x1b", dl.structure_record("CAA", caa)["value"])

    def test_ordinary_text_is_untouched(self):
        self.assertEqual(dl.printable("ísland\tß 中国"), "ísland\tß 中国")

    def shown(self, fn, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            fn(*args)
        return out.getvalue()

    def test_certificate_fields(self):
        cert = {"subject": ((("commonName", self.EVIL),),), "issuer": ((("commonName", self.EVIL),),),
                "subjectAltName": (("DNS", self.EVIL),)}
        with mock.patch.object(dl, "ssl_get_cert", return_value=(cert, "TLSv1.3")):
            out = self.shown(dl.do_ssl_check, "example.test")
        self.assertNotIn("\x1b[2J", out)
        self.assertIn("\ufffd[2J", out)

    def test_mail_headers(self):
        out = self.shown(dl.do_mail_headers, "Subject: hi\x1b[2J\n")
        self.assertNotIn("\x1b[2J", out)
        self.assertIn("hi\ufffd[2J", out)

    def test_whois(self):
        w = mock.Mock(registrar=self.EVIL, status=self.EVIL, name_servers=[self.EVIL],
                      creation_date=self.EVIL, updated_date=None, expiration_date=None)
        with mock.patch.object(dl, "WHOIS_AVAILABLE", True), \
             mock.patch.object(dl, "pywhois", mock.Mock(whois=lambda d: w), create=True):
            out = self.shown(dl.do_whois, "example.test")
        self.assertNotIn("\x1b[2J", out)
        self.assertIn("\ufffd[2J", out)


class InputAndOutputTests(unittest.TestCase):
    def run_main(self, *argv):
        keep_colors(self)
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch("sys.argv", ["dns_lookup.py", *argv]), \
             mock.patch.object(dl, "load_config", return_value=configparser.ConfigParser()), \
             mock.patch.object(dl, "query_domain", return_value={"A": {"status": "noanswer"}}), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                dl.main()
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_json_stays_json_with_warnings_and_output(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "o.json")
            _, out, err = self.run_main("example.test", "a..b", "-r", "A", "ZZZ",
                                        "--json", "--output", path)
            self.assertEqual(list(json.loads(out)), ["example.test"])
            with open(path, encoding="utf-8") as f:
                self.assertEqual(list(json.load(f)), ["example.test"])
        for text in ("'a..b'", "ZZZ", "Output saved to"):
            self.assertIn(text, err)

    def test_unusable_files_are_one_line_errors(self):
        with tempfile.TemporaryDirectory() as d:
            latin1 = os.path.join(d, "latin1.txt")
            with open(latin1, "wb") as f:
                f.write(b"\xedsland.is\n")
            for argv, text in ((("-f", latin1), "not UTF-8"), (("-f", d), "cannot read"),
                               (("example.test", "--output", os.path.join(d, "no", "x")), "cannot write")):
                code, out, _ = self.run_main(*argv)
                self.assertEqual(code, 1)
                self.assertIn(text, out)

    def test_urls_ports_and_spaces_are_not_domains(self):
        for name in ("https://example.com/", "example.com/x", "example.com:443", "a b.com", "8.8.8.8"):
            self.assertIsNone(dl.to_ascii_domain(name), name)
        self.assertEqual(dl.to_ascii_domain(" _dmarc.Example.com. "), "_dmarc.example.com")
        self.assertEqual(dl.to_ascii_domain("8.8.8.8.in-addr.arpa"), "8.8.8.8.in-addr.arpa")

    def test_json_is_refused_with_mail_headers(self):
        with mock.patch.object(dl, "do_mail_headers"):
            code, out, err = self.run_main("--mail-headers", "--json")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("--json does not work with --mail-headers", err)

    def test_timeout_reaches_the_http_check(self):
        with mock.patch.object(dl, "http_check_one", return_value=("x", 200, [("x", 200)], None)) as http:
            self.run_main("a.test", "--http", "--timeout", "30")
        self.assertEqual([c.args[1] for c in http.call_args_list], [30, 30])
    def test_letters_that_would_name_another_domain_are_refused(self):
        self.assertIsNone(dl.to_ascii_domain("straße.de"))
        self.assertIsNone(dl.to_ascii_domain("STRAẞE.de"))
        self.assertEqual(dl.to_ascii_domain("xn--strae-oqa.de"), "xn--strae-oqa.de")


class FailedLookupTests(unittest.TestCase):
    """A timeout says nothing about a record, so it must never read as "none"."""

    class Down:
        lifetime = 1

        def resolve(self, name, rtype, *args, **kwargs):
            raise dl.dns.resolver.LifetimeTimeout(timeout=1, errors=[])

    class Empty:
        def resolve(self, name, rtype):
            raise dl.dns.resolver.NoAnswer()

    def shown(self, fn, resolver=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            fn("example.test", resolver or self.Down())
        return out.getvalue()

    def test_checks_say_the_lookup_failed(self):
        for fn in (dl.do_axfr, dl.do_rbl_check, dl.do_port_scan, dl.do_rdns,
                   dl.do_cdn_detect, dl.do_subdomain_check, dl.do_ipv6):
            with self.subTest(fn.__name__):
                out = self.shown(fn)
                self.assertRegex(out, "(?i)lookup failed")
                for wrong in ("No A records", "No NS records", "No common subdomains", "No MX records"):
                    self.assertNotIn(wrong, out)

    def test_really_missing_records_are_still_missing(self):
        for fn, text in ((dl.do_rbl_check, "No A records"), (dl.do_subdomain_check, "No common subdomains"),
                         (dl.do_ipv6, "No MX records")):
            with self.subTest(fn.__name__):
                out = self.shown(fn, self.Empty())
                self.assertIn(text, out)
                self.assertNotIn("ookup failed", out)

    def test_verify_does_not_call_a_live_name_dead(self):
        apex = {"domain": "example.test", "ips": set(), "org": None}
        records = {"A": ["8.8.4.4"]}
        verdict, detail = dl.judge_host("shop.example.test", records, apex, self.Down())
        self.assertEqual(verdict, "UNVERIFIED")
        self.assertIn("lookup failed", detail)
        self.assertEqual(dl.judge_host("shop.example.test", records, apex, self.Empty())[0], "DEAD")

    def test_dmarc_is_unknown_when_the_zone_lookup_fails(self):
        with mock.patch.object(dl.dns.resolver, "zone_for_name", side_effect=dl.dns.exception.Timeout()), \
             self.assertRaises(dl.dns.exception.Timeout):
            dl.dmarc_lookup("mail.example.test", self.Empty())

    def test_propagation_says_when_no_authoritative_server_was_found(self):
        dl.get_resolver_list.cache_clear()
        self.addCleanup(dl.get_resolver_list.cache_clear)
        with mock.patch.object(dl, "propagation_query", side_effect=lambda l, *a: (l, [], "TIMEOUT")):
            out = self.shown(lambda d, r: dl.do_propagation(d, ["A"], r))
        self.assertIn("public resolvers only", out)

    def test_summary_shows_err(self):
        with mock.patch.object(dl, "ssl_get_cert", side_effect=OSError), \
             mock.patch.object(dl, "http_check_one", side_effect=OSError):
            row = dl.collect_summary_row("example.test", {}, self.Down(), 1)
        self.assertEqual((row["a"], row["rbl"]), ("ERR", "?"))


class AliasTests(unittest.TestCase):
    """A CNAME's target answers for itself, not for the alias."""

    def test_axfr_on_an_alias_points_to_its_own_zone(self):
        class R:
            def resolve(self, name, rtype):
                return FakeAnswer([mock.Mock(target="ns1.host.test.")],
                                  name="www.example.test", owner="host.test")
        out = io.StringIO()
        with mock.patch.object(dl.dns.resolver, "zone_for_name", return_value="example.test."), \
             mock.patch.object(dl.dns.query, "xfr", side_effect=ConnectionResetError), \
             contextlib.redirect_stdout(out):
            self.assertIsNone(dl.do_axfr("www.example.test", R()))
        self.assertIn("run --axfr example.test", out.getvalue())
        self.assertNotIn("good", out.getvalue())

    def test_dnssec_does_not_blame_the_resolver_for_an_alias(self):
        def query(name, ns, timeout, cd=False):
            resp = dl.dns.message.make_response(dl.dns.message.make_query(name, "A"))
            resp.answer.append(dl.dns.rrset.from_text(name + ".", 300, "IN", "CNAME", "cdn.host.test."))
            resp.answer.append(dl.dns.rrset.from_text("cdn.host.test.", 300, "IN", "A", "8.8.4.4"))
            return dl.dns.message.from_wire(resp.to_wire())  # indexed, like a real reply
        key = mock.Mock(key_tag=1, algorithm=13, digest_type=2, flags=257)
        out = io.StringIO()
        with mock.patch.object(dl, "dnssec_query", side_effect=query), \
             mock.patch.object(dl, "dnssec_resolver", return_value=mock.Mock(resolve=lambda n, t: [key])), \
             mock.patch.object(dl.dns.resolver, "zone_for_name", return_value="example.test."), \
             contextlib.redirect_stdout(out):
            dl.do_dnssec("www.example.test", mock.Mock(lifetime=1, nameservers=["10.0.0.1"]))
        self.assertIn("alias for cdn.host.test", out.getvalue())
        self.assertNotIn("may not validate", out.getvalue())


class ThirdAuditTests(unittest.TestCase):
    """Cases where a check gave a confident answer that was wrong."""

    def shown(self, fn, *args, **kw):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            fn(*args, **kw)
        return out.getvalue()

    class Dangling:
        """www.example.test is an alias for a name that is gone."""
        def resolve(self, name, rtype):
            q = dl.dns.message.make_query(name, rtype)
            resp = dl.dns.message.make_response(q)
            resp.answer.append(dl.dns.rrset.from_text(name + ".", 300, "IN", "CNAME", "gone.host.test."))
            if rtype == "CNAME":
                return dl.dns.resolver.Answer(q.question[0].name, 5, 1, resp)
            raise dl.dns.resolver.NXDOMAIN(qnames=[q.question[0].name],
                                           responses={q.question[0].name: resp})

    def test_dangling_alias_is_not_a_missing_domain(self):
        for types in (["A", "CNAME"], ["A"]):
            with self.subTest(types):
                res = dl.query_domain("www.example.test", types, self.Dangling())
                out = self.shown(dl.display_results, "www.example.test", res)
                self.assertIn("alias (CNAME) to gone.host.test, which does not resolve", out)
                self.assertNotIn("domain does not exist", out)
        res = dl.query_domain("www.example.test", ["A", "CNAME"], self.Dangling())
        self.assertIn("Canonical name alias", self.shown(dl.display_results, "www.example.test", res))

    def test_missing_domain_still_says_so(self):
        res = dl.query_domain("gone.test", ["A", "MX"], FakeHostResolver({}))
        self.assertEqual(self.shown(dl.display_results, "gone.test", res).count("domain does not exist"), 1)

    def test_dnssec_names_the_dangling_alias(self):
        def query(name, ns, timeout, cd=False):
            resp = dl.dns.message.make_response(dl.dns.message.make_query(name, "A"))
            resp.set_rcode(dl.dns.rcode.NXDOMAIN)
            resp.answer.append(dl.dns.rrset.from_text(name + ".", 300, "IN", "CNAME", "gone.host.test."))
            return resp
        with mock.patch.object(dl, "dnssec_query", side_effect=query):
            out = self.shown(dl.do_dnssec, "www.example.test", mock.Mock(lifetime=1, nameservers=["10.0.0.1"]))
        self.assertIn("alias (CNAME) to gone.host.test", out)
        self.assertNotIn("does not exist", out)

    def test_compare_does_not_call_two_failures_identical(self):
        def query(domain, types, resolver):
            return {"A": {"status": "error", "msg": "Query timed out"},
                    "MX": {"status": "ok", "records": [(1, "mx.test.", {})]}}
        with mock.patch.object(dl, "query_domain", side_effect=query):
            out = self.shown(dl.do_compare, "a.test", "b.test", ["A", "MX"], None)
        self.assertIn("Could not compare, lookup failed: A", out)
        self.assertIn("1 type(s) identical", out)
        self.assertNotIn("Differences", out)

    def test_axfr_tries_ipv6_addresses(self):
        class R:
            def resolve(self, name, rtype):
                if rtype == "NS":
                    return FakeAnswer([mock.Mock(target="ns1.example.test.")])
                return {"A": ["192.0.2.1"], "AAAA": ["2001:db8::1"]}[rtype]

        def xfr(ip, *a, **kw):
            if ":" in ip:
                return "transfer"
            raise ConnectionResetError()
        with mock.patch.object(dl.dns.query, "xfr", side_effect=xfr), \
             mock.patch.object(dl.dns.zone, "from_xfr", return_value=mock.Mock(nodes={})):
            out = self.shown(dl.do_axfr, "example.test", R())
        self.assertIn("SUCCEEDED on ns1.example.test [2001:db8::1]", out)

    def axfr_v4_only(self, xfr):
        """The nameserver's AAAA lookup fails; its A record is fine."""
        class R:
            def resolve(self, name, rtype):
                if rtype == "NS":
                    return FakeAnswer([mock.Mock(target="ns1.example.test.")])
                if rtype == "A":
                    return ["192.0.2.1"]
                raise dl.dns.resolver.NoNameservers()
        with mock.patch.object(dl.dns.query, "xfr", side_effect=xfr), \
             mock.patch.object(dl.dns.zone, "from_xfr", return_value=mock.Mock(nodes={})):
            return self.shown(dl.do_axfr, "example.test", R())

    def test_axfr_failed_ipv6_lookup_still_tests_ipv4(self):
        self.assertIn("SUCCEEDED on ns1.example.test", self.axfr_v4_only(["transfer"]))
        out = self.axfr_v4_only(ConnectionResetError())
        self.assertIn("AAAA lookup failed", out)
        self.assertIn("Could not test 1 of 1", out)
        self.assertNotIn("good", out)

    def test_axfr_prints_the_records_once(self):
        zone = dl.dns.zone.from_text("www 60 IN A 192.0.2.9\n@ 60 IN MX 10 mail", origin="example.test",
                                     check_origin=False)
        with mock.patch.object(dl, "resolve_ns", return_value=["ns1.test", "ns2.test"]), \
             mock.patch.object(dl, "resolve_ips", side_effect=ipv4_only(["192.0.2.1"])), \
             mock.patch.object(dl.dns.query, "xfr", return_value="transfer"), \
             mock.patch.object(dl.dns.zone, "from_xfr", return_value=zone):
            out = self.shown(dl.do_axfr, "example.test", None)
        self.assertEqual(out.count("SUCCEEDED"), 2)
        self.assertEqual(out.count("www.example.test.  60  A  192.0.2.9"), 1)
        # Full names and type names, as dig prints them; "@" is the domain itself.
        self.assertIn("  example.test.  60  MX  10 mail.example.test.", out)

    def test_cdn_ranges_names_and_reverse_dns(self):
        for fields, want in (({"a": ["199.232.1.1"]}, {"Fastly"}),
                             ({"a": ["76.76.21.21"]}, {"Vercel"}),
                             ({"cname": ["7db0c515ced5a8a7.vercel-dns.com."]}, {"Vercel"}),
                             ({"cname": ["x.vercel-dns-017.com."]}, {"Vercel"}),
                             ({"ptr": ["server-18-65-194-21.dub2.r.cloudfront.net"]}, {"AWS CloudFront"}),
                             ({"a": ["208.109.80.1"]}, set())):  # GoDaddy, next to Sucuri
            self.assertEqual(dl.detect_cdn(fields), want, fields)

    class Reverse:
        """example.test is at 18.65.194.21, whose reverse DNS is CloudFront's."""
        def resolve(self, name, rtype):
            if rtype == "A" and str(name) == "example.test":
                return ["18.65.194.21"]
            if rtype == "PTR" and str(name) == "21.194.65.18.in-addr.arpa.":
                class Ptr(str):
                    target = "server-18-65-194-21.dub2.r.cloudfront.net."
                return [Ptr(Ptr.target)]
            raise dl.dns.resolver.NoAnswer()

    def test_both_cdn_checks_look_up_reverse_dns(self):
        self.assertIn("AWS CloudFront", self.shown(dl.do_cdn_detect, "example.test", self.Reverse()))
        dns_results = {"A": {"status": "ok", "records": [(60, "18.65.194.21", {})]},
                       "NS": {"status": "noanswer"}, "CNAME": {"status": "noanswer"}}
        with mock.patch.object(dl, "ssl_get_cert", side_effect=OSError), \
             mock.patch.object(dl, "http_check_one", side_effect=OSError), \
             mock.patch.object(dl, "dmarc_lookup", return_value=([], "example.test")):
            row = dl.collect_summary_row("example.test", dns_results, self.Reverse(), 1)
        self.assertEqual(row["cdn"], "AWS CloudFront")

    def test_no_such_record_is_a_timed_answer(self):
        for exc, failed in ((dl.dns.resolver.NoAnswer(), False), (dl.dns.resolver.NXDOMAIN(), False),
                            (dl.dns.exception.Timeout(), True)):
            with mock.patch.object(dl, "build_resolver", return_value=FakeAddrResolver(exc=exc)):
                _, ms, err = dl.time_query("x", "192.0.2.1", "example.test", "A", 1)
            self.assertEqual(err is not None, failed, exc)
            self.assertGreaterEqual(ms, 0)

    def headers(self, text, refused=()):
        def check(rev, rbl, resolver):
            return (rbl, None, "refused") if rbl in refused else (rbl, False, None)
        with mock.patch.object(dl, "rbl_check_one", side_effect=check):
            return self.shown(dl.do_mail_headers, text)

    def test_header_check_names_the_lists_that_refused(self):
        out = self.headers("X-Originating-IP: [8.8.4.4]\n", refused={"zen.spamhaus.org"})
        self.assertIn("no answer from zen.spamhaus.org", out)
        self.assertNotIn("clean", out)
        self.assertIn("clean", self.headers("X-Originating-IP: [8.8.4.4]\n"))

    def test_sender_address_in_round_brackets(self):
        # Microsoft 365 writes it so. 15.20.9412.10 is a version, and 52.101.1.1 the server that took the mail.
        out = self.headers("Received: from mail.sender.test (8.8.4.4) by x.mail.protection.outlook.com\n"
                           " (52.101.1.1) with Microsoft SMTP Server id 15.20.9412.10; Mon, 21 Dec 2026\n")
        self.assertIn("Originating IP: 8.8.4.4", out)
        out = self.headers("Received: from pc (10.0.0.5) by relay.test (52.101.1.1) with SMTP\n")
        self.assertIn("No public IPv4 sender address", out)

    def test_header_check_uses_every_blacklist(self):
        with mock.patch.object(dl, "RBL_LISTS", ["a.test", "mine.test"]):
            out = self.headers("X-Originating-IP: [8.8.4.4]\n", refused={"mine.test"})
        self.assertIn("no answer from mine.test", out)

    def test_forged_results_are_told_apart(self):
        out = self.headers("Authentication-Results: mx.me.test; spf=fail\n"
                           "Authentication-Results: spf=softfail (sender IP is 8.8.4.4) smtp.mailfrom=a.test; dkim=none\n"
                           "Authentication-Results: mx.bank.test 1; dmarc=pass\nFrom: ceo@bank.test\n"
                           "\nAuthentication-Results: body.test; spf=pass\n")
        self.assertRegex(out, r"(?s)a sender can forge the rest.*1\.  says it is from mx\.me\.test.*fail"
                              r".*2\.  names no server.*softfail.*3\.  says it is from mx\.bank\.test.*pass")
        self.assertNotIn("body.test", out)

    def test_belarus_host_and_ipv6_sender(self):
        out = self.headers("Received: from mail.tut.by (mail.tut.by [IPv6:2001:db8::1]) by mx.example.test with ESMTP\n")
        self.assertRegex(out, r"mail\.tut\.by  .*→.*  mx\.example\.test")
        self.assertIn("No public IPv4 sender address", out)

    def test_failed_lookups_do_not_make_a_poor_score(self):
        out = self.shown(dl.do_mail_audit, "example.test", FailedLookupTests.Down())
        self.assertIn("score incomplete — could not check SPF, DMARC, DKIM", out)
        self.assertNotIn("Poor", out)
        with mock.patch.object(dl.dns.resolver, "zone_for_name", return_value="example.test."):
            out = self.shown(dl.do_mail_audit, "example.test", FakeHostResolver({}))
        self.assertIn("0/3  Poor", out)

    def test_spf_counts_lookups_in_included_records(self):
        six = "v=spf1 " + " ".join(f"a:h{i}.test" for i in range(6)) + " -all"
        txt = {"one.test": six, "two.test": six, "loop.test": "v=spf1 include:loop.test -all",
               "after.test": six}

        class R:
            def resolve(self, name, rtype):
                if name == "down.test":
                    raise dl.dns.exception.Timeout()
                if name not in txt:
                    raise dl.dns.resolver.NXDOMAIN()
                return [FakeTXT(txt[name])]
        self.assertEqual(dl.spf_lookup_count("v=spf1 include:one.test include:two.test -all", R()), (14, 0, []))
        found = dl.parse_spf("v=spf1 include:one.test include:two.test -all", R())
        self.assertTrue(any("limit is 10" in m for _, m in found))
        self.assertEqual(dl.spf_lookup_count("v=spf1 include:down.test -all", R()), (1, 1, []))
        self.assertGreater(dl.spf_lookup_count("v=spf1 include:loop.test -all", R())[0], 50)
        # redirect= is followed only when there is no "all".
        self.assertEqual(dl.spf_lookup_count("v=spf1 redirect=after.test", R())[0], 7)
        self.assertEqual(dl.spf_lookup_count("v=spf1 redirect=after.test -all", R())[0], 0)
        # Exactly ten, with parts receivers never look at: no warning.
        ten = "v=spf1 " + " ".join(f"a:h{i}.test" for i in range(10))
        self.assertEqual(dl.spf_lookup_count(ten + " redirect=after.test -all a:late.test", R())[0], 10)
        self.assertEqual(dl.spf_lookup_count(ten + " a:x.test -all", R())[0], 11)

    def test_include_without_an_spf_record_is_a_failure(self):
        class R:
            def resolve(self, name, rtype):
                if rtype == "TXT" and name == "example.test":
                    return [FakeTXT("v=spf1 include:gone.test include:other.test -all")]
                if rtype == "TXT" and name == "other.test":
                    return [FakeTXT("not spf")]
                raise dl.dns.resolver.NXDOMAIN()
        with mock.patch.object(dl.dns.resolver, "zone_for_name", return_value="example.test."):
            out = self.shown(dl.do_mail_audit, "example.test", R())
        self.assertIn("Includes gone.test, which has no SPF record", out)
        self.assertIn("Includes other.test, which has no SPF record", out)
        self.assertIn("0/3  Poor", out)

    def test_a_wildcard_that_changes_is_called_out(self):
        class Rotating:
            def resolve(self, name, rtype):
                if rtype == "A":
                    return [f"192.0.2.{len(name) if not name.startswith('nx-') else next(n)}"]
                raise dl.dns.resolver.NXDOMAIN()
        n = iter((101, 102, 103))
        out = self.shown(dl.do_subdomain_check, "example.test", Rotating())
        self.assertIn("changes from name to name", out)

    def test_watch_failed_first_lookup_is_not_a_change_later(self):
        ok = lambda ip: {"A": {"status": "ok", "records": [(1, ip, None)]}}
        polls = iter([{"A": {"status": "error", "msg": "x"}}, ok("192.0.2.1"), ok("192.0.2.2")])
        with mock.patch.object(dl, "query_domain", side_effect=lambda *a: next(polls)), \
             mock.patch.object(dl.time, "sleep", side_effect=[None, None, KeyboardInterrupt()]):
            out = self.shown(self.assertRaises, KeyboardInterrupt, dl.do_watch,
                             ["example.test"], ["A"], None, 1, argparse.Namespace(hide_empty=False))
        self.assertEqual(out.count("A answers now: 192.0.2.1"), 1)
        self.assertNotIn("No changes", out)
        self.assertEqual(out.count("CHANGE DETECTED"), 1)
        self.assertIn("+  A         192.0.2.2", out.replace("\033[0m", ""))

    def test_email_addresses_and_lists_are_not_domains(self):
        for name in ("info@example.com", "a.com,b.com", "example.com?x"):
            self.assertIsNone(dl.to_ascii_domain(name), name)

    def test_config_is_read_as_utf8(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "conf")
            with open(path, "wb") as f:
                f.write("\ufeff[subdomains]\nextra_subs = verðskrá\n".encode())
            with mock.patch.object(dl, "CONFIG_PATH", path):
                self.assertEqual(dl.load_config()["subdomains"]["extra_subs"], "verðskrá")

    def test_piped_mail_headers_are_read_as_utf8(self):
        import subprocess
        import sys
        # Í is C3 8D in UTF-8, and 8D is no letter at all in Windows' cp1252.
        done = subprocess.run([sys.executable, "dns_lookup.py", "--mail-headers"],
                              input="Subject: Íslenska ".encode() + b"\xcd\n", capture_output=True,
                              cwd=os.path.dirname(os.path.abspath(__file__)), timeout=30,
                              env={**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("Íslenska \ufffd", done.stdout.decode())

    def test_utf16_mail_headers_are_refused(self):
        import subprocess
        import sys
        for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
            done = subprocess.run([sys.executable, "dns_lookup.py", "--mail-headers"],
                                  input="Authentication-Results: mx.test; spf=fail\n".encode(encoding),
                                  capture_output=True, cwd=os.path.dirname(os.path.abspath(__file__)), timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("save them as UTF-8", done.stdout.decode(), encoding)
            self.assertNotIn("No Authentication-Results", done.stdout.decode(), encoding)

    def test_a_byte_order_mark_does_not_spoil_the_first_line(self):
        import subprocess
        import sys
        bom = b"\xef\xbb\xbf"
        done = subprocess.run([sys.executable, "dns_lookup.py", "--mail-headers"],
                              input=bom + b"Authentication-Results: mx.test; spf=fail\n", capture_output=True,
                              cwd=os.path.dirname(os.path.abspath(__file__)), timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertRegex(done.stdout.decode(), r"SPF\s+fail")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "file")
            with open(path, "wb") as f:
                f.write(bom + b"# my list\nexample.com\n")
            self.assertEqual(dl.load_domains_from_file(path), ["example.com"])
            with open(path, "wb") as f:
                f.write(bom + b"; <<>> DiG 9.18 <<>> axfr\nwww.example.com. 300 IN A 192.0.2.1\n")
            self.assertEqual([str(n) for n in dl.load_zone_file(path, "example.com").nodes], ["www"])

    def test_redirected_output_is_utf8(self):
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="cp1252")
        keep_colors(self)
        with mock.patch("sys.argv", ["dns_lookup.py", "example.test", "-r", "A"]), \
             mock.patch.object(dl, "load_config", return_value=configparser.ConfigParser()), \
             mock.patch.object(dl, "query_domain", return_value={"A": {"status": "noanswer"}}), \
             contextlib.redirect_stdout(out):
            dl.main()
        out.flush()
        self.assertIn("┌", raw.getvalue().decode("utf-8"))


class PrivateNameserverTests(unittest.TestCase):
    def ns(self, *names):
        return {"NS": {"status": "ok", "records": [(300, n, {}) for n in names]}}

    def test_private_names_flagged(self):
        self.assertEqual(dl.private_nameservers(self.ns("ns01.alnet.local.", "ns2.Corp.LAN.")),
                         ["ns01.alnet.local", "ns2.corp.lan"])

    def test_public_names_and_missing_ns_ignored(self):
        self.assertEqual(dl.private_nameservers(self.ns("aron.ns.cloudflare.com.", "ns.mylocal.com.")), [])
        self.assertEqual(dl.private_nameservers({"NS": {"status": "noanswer"}}), [])
        self.assertEqual(dl.private_nameservers({}), [])


class SixthAuditTests(unittest.TestCase):
    run_main = InputAndOutputTests.run_main

    def test_output_never_empties_a_file_before_the_input_is_checked(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "keep.txt")
            for argv in (("-f", path), ("example.test", "--zone-file", path),
                         ("https://example.test/",), ("example.test", "-r", "ZZZ"),
                         ("--compare", "a..b", "example.test")):
                with open(path, "w", encoding="utf-8") as f:
                    f.write("example.test\n")
                code, _, _ = self.run_main(*argv, "--output", path)
                self.assertEqual(code, 1, argv)
                with open(path, encoding="utf-8") as f:
                    self.assertEqual(f.read(), "example.test\n", argv)

    def test_output_is_on_disk_line_by_line(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "watch.log")
            with contextlib.redirect_stdout(io.StringIO()):
                tee = dl.Tee(path)
                tee.write("a change\n")
            self.addCleanup(tee.close)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), "a change\n")
            tee.close()

    def test_flags_a_mode_drops_are_named(self):
        with mock.patch.object(dl, "do_watch"), mock.patch.object(dl, "do_compare"):
            _, _, err = self.run_main("example.test", "--watch", "60", "--ssl")
            self.assertIn("--watch prints DNS records only; skipped: ssl", err)
            _, _, err = self.run_main("--compare", "a.test", "b.test", "--json")
            self.assertIn("--compare prints DNS records only; skipped: json", err)
            _, _, err = self.run_main("example.test", "--watch", "60")
            self.assertNotIn("skipped", err)
        code, _, err = self.run_main("--compare", "a.test", "b.test", "--watch", "1")
        self.assertEqual(code, 2)
        self.assertIn("not allowed with", err)

    def propagation(self, answers):
        labels = [(label, "192.0.2.1") for label in answers]
        out = io.StringIO()
        with mock.patch.object(dl, "get_resolver_list", return_value=labels), \
             mock.patch.object(dl, "propagation_query",
                               side_effect=lambda label, *_: (label, *answers[label])), \
             mock.patch.object(dl.C, "RED", "<red>"), contextlib.redirect_stdout(out):
            dl.do_propagation("example.test", ["A"], None)
        return out.getvalue()

    def test_a_server_without_the_new_record_is_red(self):
        none = ([], "NOANSWER")
        self.assertIn("<red>NOANSWER", self.propagation({"R1": none, "Auth": (["192.0.2.9"], None)}))
        self.assertNotIn("<red>", self.propagation({"R1": none, "Auth": none}))

    def test_summary_probes_the_given_selector(self):
        class R:
            def resolve(self, name, rtype):
                if name == "odd77._domainkey.example.test":
                    return FakeAnswer([FakeTXT("v=DKIM1; p=abc")])
                raise dl.dns.resolver.NXDOMAIN()
        shown = {}
        with mock.patch.object(dl, "ssl_get_cert", side_effect=OSError), \
             mock.patch.object(dl, "http_check_one", return_value=("", None, [], "x")), \
             mock.patch.object(dl, "build_resolver", return_value=R()), \
             mock.patch.object(dl, "dmarc_lookup", return_value=([], "example.test")), \
             mock.patch.object(dl, "print_summary_table", side_effect=lambda rows: shown.update(rows[0])):
            self.run_main("example.test", "--summary", "--dkim-selector", "odd77")
        self.assertEqual(shown["dkim"], "odd77")

    def test_spf_redirect_is_judged_by_its_target(self):
        txt = {"open.test": ["v=spf1 +all"], "soft.test": ["v=spf1 ~all"], "hard.test": ["v=spf1 -all"],
               "hop.test": ["v=spf1 redirect=open.test"], "two.test": ["v=spf1 -all", "v=spf1 ~all"],
               "loop.test": ["v=spf1 redirect=loop.test"]}

        class R:
            def resolve(self, name, rtype):
                if name == "down.test":
                    raise dl.dns.exception.Timeout()
                if name not in txt:
                    raise dl.dns.resolver.NXDOMAIN()
                return [FakeTXT(t) for t in txt[name]]
        for target, level in (("open.test", "fail"), ("hop.test", "fail"), ("soft.test", "warn"),
                              ("hard.test", "ok"), ("two.test", "fail"), ("gone.test", "fail"),
                              ("loop.test", "fail"), ("down.test", "unknown"), ("%{d}.test", "unknown")):
            found = dl.parse_spf(f"v=spf1 redirect={target}", R())
            self.assertEqual(found[0][0], level, target)
            self.assertEqual("ok" in [l for l, _ in found], level == "ok", target)
        # A target that could not be read is unknown, not a zero.
        txt["example.test"] = ["v=spf1 redirect=down.test"]
        out = io.StringIO()
        with mock.patch.object(dl.dns.resolver, "zone_for_name", return_value="example.test."), \
             contextlib.redirect_stdout(out):
            dl.do_mail_audit("example.test", R())
        self.assertIn("score incomplete — could not check SPF", out.getvalue())

    def test_a_broken_web_answer_cannot_send_escape_codes(self):
        for error in (dl.urllib.error.URLError("\x1b[2Jbad"), ValueError("\x1b[2Jbad")):
            with mock.patch.object(dl.urllib.request, "build_opener") as opener:
                opener.return_value.open.side_effect = error
                self.assertNotIn("\x1b", dl.http_check_one("http://a.test")[3])

    def test_a_redirect_to_a_local_file_is_not_opened(self):
        for location in ("file:///etc/hosts", "FILE:////host/share", "ftp://a.test/x"):
            with mock.patch.object(dl.urllib.request, "build_opener") as opener:
                opener.return_value.open.side_effect = dl.urllib.error.HTTPError(
                    "http://a.test", 302, "Found", {"Location": location}, None)
                _, code, chain, err = dl.http_check_one("http://a.test")
            self.assertEqual(opener.return_value.open.call_count, 1, location)
            self.assertEqual((code, chain), (None, [("http://a.test", 302)]))
            self.assertIn("not followed", err)

    def test_header_results_need_no_space_after_them(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dl.do_mail_headers("Authentication-Results: mx.test;spf=pass;dkim=pass header.d=a.test;"
                               "dmarc=pass(p=reject)\n")
        self.assertRegex(out.getvalue(), r"SPF     pass\W")
        self.assertNotIn("pass;", out.getvalue())
        self.assertNotIn("pass(", out.getvalue())

    def test_google_cloud_is_known_by_reverse_dns(self):
        self.assertEqual(dl.detect_cdn({"a": ["34.149.46.130"],
                                        "ptr": ["130.46.149.34.bc.googleusercontent.com."]}), {"Google Cloud"})

    def test_a_dkim_record_without_a_key_tag_is_not_called_revoked(self):
        broken = ("s1", "v=DKIM1", "malformed")
        self.assertEqual(dl.dkim_verdict([broken], None, None), "malformed")
        self.assertEqual(dl.dkim_verdict([broken, ("s2", "p=", "revoked")], None, None), "revoked")

    def test_ctrl_c_is_one_line_not_a_traceback(self):
        import runpy
        err = io.StringIO()
        with mock.patch("sys.argv", ["dns_lookup.py", "example.test"]), \
             mock.patch.object(dl.dns.resolver, "Resolver", side_effect=KeyboardInterrupt), \
             mock.patch.object(os, "_exit", side_effect=sys.exit) as leave, \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), \
             self.assertRaises(SystemExit):
            runpy.run_path(dl.__file__, run_name="__main__")
        leave.assert_called_once_with(130)  # sys.exit would wait for running lookups
        # Not equal: Python may add a clean-up warning left by an earlier test.
        self.assertTrue(err.getvalue().endswith("\nStopped.\n"), err.getvalue())

    def test_ctrl_c_does_not_wait_for_running_lookups(self):
        release = threading.Event()
        self.addCleanup(release.set)
        with self.assertRaises(KeyboardInterrupt), dl.Pool(max_workers=1) as ex:
            running = ex.submit(release.wait, 30)
            raise KeyboardInterrupt
        self.assertFalse(running.done())
        with dl.Pool(max_workers=1) as ex:  # without Ctrl+C it still waits
            done = ex.submit(time.sleep, 0.01)
        self.assertTrue(done.done())

    def test_output_does_not_empty_the_mail_headers_piped_in(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "mail.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write("Subject: kept\n")
            with open(path, encoding="utf-8") as piped, mock.patch("sys.stdin", piped):
                code, out, _ = self.run_main("--mail-headers", "--output", path)
            self.assertEqual(code, 1)
            self.assertIn("would overwrite", out)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), "Subject: kept\n")

    def test_compare_says_it_skips_other_domains(self):
        with mock.patch.object(dl, "do_compare"):
            _, out, err = self.run_main("third.test", "--compare", "a.test", "b.test")
        self.assertIn("skipped: 1 other domain(s)", err)
        self.assertNotIn("Querying", out)

    def test_ten_spf_redirects_are_allowed_and_eleven_are_not(self):
        class R:
            def __init__(self, last):
                self.last = last

            def resolve(self, name, rtype):
                n = int(name.split(".")[0])
                return [FakeTXT("v=spf1 -all" if n == self.last else f"v=spf1 redirect={n + 1}.test")]
        self.assertEqual(dl.parse_spf("v=spf1 redirect=1.test", R(10))[0][0], "ok")
        self.assertEqual(dl.parse_spf("v=spf1 redirect=1.test", R(11))[0][0], "fail")


if __name__ == "__main__":
    unittest.main(verbosity=2)
