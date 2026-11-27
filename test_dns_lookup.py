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
import os
import tempfile
import unittest

import dns_lookup as dl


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
        self.assertEqual(dl.classify_dkim_txt("v=DKIM1; p=   "), "revoked")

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
        _, listed, err = self.check(exc=dl.dns.resolver.NXDOMAIN())
        self.assertIs(listed, False)
        self.assertIsNone(err)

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
