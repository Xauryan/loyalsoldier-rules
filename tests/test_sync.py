"""Offline checks for the parser, client exports, and published providers."""
import fnmatch
import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path

from sync_rules import ROOT, build, fields, play_wildcards, read_cidrs, read_geosite, read_mapping, render


def field(key, data):
    """Tiny fixtures use single-byte tags and lengths."""
    assert len(data) < 128
    return bytes([key * 8 + 2, len(data)]) + data


def domain(name, *attrs):
    return field(2, b"\x08\x02" + field(2, name)
                 + b"".join(field(3, field(1, attr)) for attr in attrs))


SITE = field(1, field(1, b"GOOGLE-PLAY") + domain(b"example.com")
             + domain(b"local.example.com", b"CN", b"ads"))


class ReaderTests(unittest.TestCase):
    def test_all_and_filtered_selections_coexist(self):
        result = read_geosite(SITE, {"google-play", "google-play@cn", "google-play@ads"})
        self.assertEqual(len(result["google-play"]), 2)
        self.assertEqual(result["google-play@cn"], {("DOMAIN-SUFFIX", "local.example.com")})
        self.assertEqual(result["google-play@cn"], result["google-play@ads"])

    def test_duplicate_missing_and_empty(self):
        for data, target in [(SITE * 2, "google-play"), (SITE, "google-play@missing"),
                             (SITE, "missing"), (field(1, field(1, b"test")), "test")]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                read_geosite(data, {target})

    def test_invalid_wire_data(self):
        for data in [b"\x80", b"\x00\x01", b"\x0a\x05abc", b"\xff" * 10, b"\x0f"]:
            with self.subTest(data=data), self.assertRaises(ValueError):
                list(fields(data))

    def test_invalid_domain(self):
        for value in [b"", b" padded", b"host,REJECT", b"multi\nline", b"\x00"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                read_geosite(field(1, field(1, b"x") + domain(value)), {"x"})

    def test_mapping_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "categories.tsv"
            path.write_text("A\tcategory-!cn google-play@CN\tfile.txt\n")
            self.assertEqual(read_mapping(path)["A"], (["category-!cn", "google-play@cn"], ["file.txt"]))
            for row in ["", "A\t", "A", "A\tx\nA\ty", "A\tx\na\tx", "A\tx@",
                        "A\tx@@y", "../A\tx", "A\tx\t../net.txt"]:
                path.write_text(row)
                with self.subTest(row=row), self.assertRaises(ValueError):
                    read_mapping(path)

    def test_cidr(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "net.txt"
            path.write_text("payload:\n  - '10.0.0.0/8'\n  - 'fc00::/7'\n")
            self.assertEqual(read_cidrs(path), ["IP-CIDR,10.0.0.0/8,no-resolve",
                                                "IP-CIDR6,fc00::/7,no-resolve"])
            for contents in ["", "payload:", "payload:\n  - 10.1.1.1/8", "payload:\n  - ::1"]:
                path.write_text(contents)
                with self.subTest(contents=contents), self.assertRaises(ValueError):
                    read_cidrs(path)

    def test_build_checksum_and_reproducibility(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            args = (root, "1", "2", {"Test": (["google-play@cn"], [])})
            (root / "geosite.dat").write_bytes(SITE)
            sha = root / "geosite.dat.sha256sum"
            for digest in ["", "0" * 64]:
                sha.write_text(digest)
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    build(*args)
            sha.write_text(hashlib.sha256(SITE).hexdigest() + "  geosite.dat\n")
            result = build(*args)
            self.assertEqual(build(*args), result)
            self.assertEqual(result["Clash/Test.list"], result["Surge/Test.list"])
            self.assertNotIn("DOMAIN-SUFFIX,example.com", result["Clash/Test.list"])

    def test_regex_limits_and_deduplication(self):
        rules = {("DOMAIN", "example.com"), ("DOMAIN-REGEX", "a{2,3}"), ("DOMAIN-REGEX", "^b$")}
        ips = ["IP-CIDR,10.0.0.0/8,no-resolve"] * 2
        clash, surge, counts = render("Test", rules, ips)
        self.assertEqual((len(clash), len(surge)), (3, 2))
        self.assertEqual((counts["clash_regex_skipped"], counts["surge_regex_skipped"]), (1, 2))
        with self.assertRaises(ValueError):
            list(play_wildcards(r"^.*\.com$"))


def matches(lines, host):
    for line in lines:
        kind, _, value = line.partition(",")
        if kind == "DOMAIN" and value == host:
            return True
        if kind == "DOMAIN-REGEX" and re.search(value, host, re.ASCII):
            return True
        if kind == "DOMAIN-WILDCARD" and fnmatch.fnmatchcase(host, value):
            return True
        if kind == "DOMAIN-SUFFIX" and (host == value or host.endswith("." + value)):
            return True
    return False


class PublishedTests(unittest.TestCase):
    def test_play_specific_before_general(self):
        for client in ("Clash", "Surge"):
            base = ROOT / "rule" / client
            local = (base / "GooglePlayCN.list").read_text(encoding="utf-8").splitlines()
            general = (base / "Google.list").read_text(encoding="utf-8").splitlines()
            for host in ("rr4---sn-2x3edn7e.xn--ngstr-lra8j.com",
                         "rr1.sn-ni57rn7d.xn--ngstr-lra8j.com",
                         "r12---sn-j5o76n7z.xn--ngstr-lra8j.com"):
                with self.subTest(client=client, host=host):
                    self.assertTrue(matches(local, host))
                    self.assertTrue(matches(general, host))
            for host in ("xn--ngstr-lra8j.com", "rr4---sn-zzzedn7e.xn--ngstr-lra8j.com",
                         "rr4---sn-2x3edn7e.xn--ngstr-lra8j.com.example.org",
                         "play.googleapis.com", "accounts.google.com"):
                with self.subTest(client=client, host=host):
                    self.assertFalse(matches(local, host))

    def test_manifests_and_provider_syntax(self):
        root = ROOT / "rule"
        meta = json.loads((root / "sources.json").read_text(encoding="utf-8"))
        self.assertEqual(set(read_mapping(ROOT / "categories.tsv")), set(meta["rules"]))
        for client in ("Clash", "Surge"):
            files = {p.stem: p for p in (root / client).glob("*.list")}
            self.assertEqual(set(files), set(meta["rules"]))
            for name, path in files.items():
                with self.subTest(client=client, name=name):
                    lines = [line for line in path.read_text(encoding="utf-8").splitlines()
                             if not line.startswith("#")]
                    self.assertEqual(len(lines), meta["rules"][name][client.lower()])
                    self.assertGreater(len(lines), 0)
                    self.assertEqual(len(set(lines)), len(lines))
                    for line in lines:
                        kind, value, *options = line.split(",")
                        self.assertTrue(value)
                        if kind in {"IP-CIDR", "IP-CIDR6"}:
                            self.assertEqual(options, ["no-resolve"])
                        else:
                            self.assertFalse(options)
                            allowed = "DOMAIN-REGEX" if client == "Clash" else "DOMAIN-WILDCARD"
                            self.assertIn(kind, {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", allowed})


if __name__ == "__main__":
    unittest.main()
