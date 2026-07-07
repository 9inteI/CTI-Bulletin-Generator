"""Tests for the regex IOC extractor."""

from cti_bulletin.ioc_extractor import extract_iocs, refang


class TestRefang:
    def test_hxxp(self):
        assert refang("hxxp://evil.com hxxps://bad.net") == "http://evil.com https://bad.net"

    def test_bracket_dot(self):
        assert refang("evil[.]com 1.2.3[.]4 test(.)org bad[dot]io") == "evil.com 1.2.3.4 test.org bad.io"


class TestIPv4:
    def test_basic(self):
        iocs = extract_iocs("C2 server at 185.220.101.45 and 8.8.8.8")
        assert iocs.ipv4 == ["185.220.101.45", "8.8.8.8"]

    def test_defanged(self):
        assert extract_iocs("beacons to 45.61.136[.]39").ipv4 == ["45.61.136.39"]

    def test_invalid_octets_rejected(self):
        assert extract_iocs("version 999.888.777.666 shipped").ipv4 == []

    def test_version_strings_not_matched(self):
        # 1.2.3.4 IS a valid IP shape; but 1.2.3 alone must not match
        assert extract_iocs("upgrade to v1.2.3 now").ipv4 == []


class TestIPv6:
    def test_full(self):
        iocs = extract_iocs("traffic from 2001:0db8:85a3:0000:0000:8a2e:0370:7334")
        assert iocs.ipv6 == ["2001:0db8:85a3:0000:0000:8a2e:0370:7334"]

    def test_compressed(self):
        assert extract_iocs("listener on 2607:f8b0:4004:c07::66").ipv6 == ["2607:f8b0:4004:c07::66"]


class TestDomains:
    def test_basic(self):
        iocs = extract_iocs("resolves to malicious-panel.top and cdn.evil-domain.ru")
        assert "malicious-panel.top" in iocs.domains
        assert "cdn.evil-domain.ru" in iocs.domains

    def test_defanged(self):
        assert "exfil-server.com" in extract_iocs("data sent to exfil-server[.]com").domains

    def test_benign_feed_domains_excluded(self):
        iocs = extract_iocs("as reported by bleepingcomputer.com and www.cisa.gov")
        assert iocs.domains == []

    def test_filenames_not_domains(self):
        iocs = extract_iocs("drops payload.exe and loader.dll then invoice.pdf")
        assert iocs.domains == []

    def test_domain_inside_url_not_duplicated(self):
        iocs = extract_iocs("payload at http://bad-host.net/drop.bin")
        assert iocs.urls == ["http://bad-host.net/drop.bin"]
        assert "bad-host.net" not in iocs.domains


class TestURLs:
    def test_basic(self):
        iocs = extract_iocs("stage 2 from https://evil.example.net/a/b.php?x=1")
        assert iocs.urls == ["https://evil.example.net/a/b.php?x=1"]

    def test_defanged_url(self):
        iocs = extract_iocs("hxxps://malware-c2[.]xyz/gate.php")
        assert iocs.urls == ["https://malware-c2.xyz/gate.php"]

    def test_trailing_punctuation_excluded(self):
        iocs = extract_iocs('see "http://x-evil.co/p".')
        assert iocs.urls == ["http://x-evil.co/p"]


class TestHashes:
    MD5 = "d41d8cd98f00b204e9800998ecf8427e"
    SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_md5(self):
        assert extract_iocs(f"sample hash {self.MD5}").md5 == [self.MD5]

    def test_sha1(self):
        assert extract_iocs(f"sha1: {self.SHA1}").sha1 == [self.SHA1]

    def test_sha256(self):
        assert extract_iocs(f"sha256 {self.SHA256}").sha256 == [self.SHA256]

    def test_sha256_not_double_counted_as_md5(self):
        iocs = extract_iocs(self.SHA256)
        assert iocs.sha256 == [self.SHA256]
        assert iocs.md5 == []
        assert iocs.sha1 == []

    def test_case_insensitive_dedupe(self):
        iocs = extract_iocs(f"{self.MD5} {self.MD5.upper()}")
        assert len(iocs.md5) == 1


class TestCVE:
    def test_basic(self):
        assert extract_iocs("exploits CVE-2024-3400 in the wild").cves == ["CVE-2024-3400"]

    def test_lowercase_normalized(self):
        assert extract_iocs("cve-2023-23397 abused").cves == ["CVE-2023-23397"]

    def test_long_id(self):
        assert extract_iocs("CVE-2021-4428871 hypothetical").cves == ["CVE-2021-4428871"]


class TestIntegration:
    def test_realistic_advisory(self):
        text = """
        The actor exploited CVE-2024-21887 to deploy a webshell. The implant
        beacons to hxxps://update-checker[.]net/ping and 103.27.109[.]217.
        Dropped file (SHA256:
        aec070645fe53ee3b3763059376134f058cc337247c978add178b6ccdfb0019f)
        persists via scheduled task. Reported by bleepingcomputer.com.
        """
        iocs = extract_iocs(text)
        assert iocs.cves == ["CVE-2024-21887"]
        assert iocs.ipv4 == ["103.27.109.217"]
        assert iocs.urls == ["https://update-checker.net/ping"]
        assert iocs.sha256 == ["aec070645fe53ee3b3763059376134f058cc337247c978add178b6ccdfb0019f"]
        assert iocs.domains == []

    def test_empty_text(self):
        assert extract_iocs("").is_empty()
        assert extract_iocs("nothing interesting here").is_empty()
