"""Tests for session_sources.py -- Burp/Caido XML + Mozilla cookie-jar parsers that feed
`redstrike session import`. Pure parsing, no network. Stdlib only."""
import base64
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # cli/

from redstrike_cli import session_sources as ss  # noqa: E402


def _burp(raw, host="app.example.com", b64=True):
    body = base64.b64encode(raw.encode()).decode() if b64 else raw
    attr = ' base64="true"' if b64 else ""
    return (f'<?xml version="1.0"?><items><item><host>{host}</host>'
            f'<request{attr}>{body}</request></item></items>')


class TestBurp(unittest.TestCase):
    RAW = ("GET /me HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: X\r\n"
           "Authorization: Bearer JWT123\r\nCookie: sid=C00K; csrf=T\r\nX-API-Key: K\r\n\r\n")

    def test_fields_from_burp(self):
        fields, hosts = ss.fields_from_burp(_burp(self.RAW))
        self.assertEqual(fields["token"], "JWT123")               # bearer -> token
        self.assertEqual(fields["cookie"], "sid=C00K; csrf=T")
        self.assertEqual(fields["headers"], {"X-API-Key": "K"})   # custom kept
        self.assertNotIn("user-agent", {k.lower(): v for k, v in fields["headers"].items()})
        self.assertEqual(fields["base_url"], "https://app.example.com")
        self.assertEqual(hosts, ["app.example.com"])

    def test_host_filter(self):
        ra = base64.b64encode(b"GET / HTTP/1.1\r\nHost: a.example.com\r\nCookie: x=1\r\n\r\n").decode()
        rb = base64.b64encode(b"GET / HTTP/1.1\r\nHost: b.example.com\r\nCookie: y=2\r\n\r\n").decode()
        two = ('<?xml version="1.0"?><items>'
               f'<item><host>a.example.com</host><request base64="true">{ra}</request></item>'
               f'<item><host>b.example.com</host><request base64="true">{rb}</request></item>'
               '</items>')
        fields, hosts = ss.fields_from_burp(two, host="b.example.com")
        self.assertEqual(hosts, ["b.example.com"])
        self.assertEqual(fields["cookie"], "y=2")

    def test_plaintext_request(self):
        fields, _ = ss.fields_from_burp(_burp(self.RAW, b64=False))
        self.assertEqual(fields["token"], "JWT123")

    def test_no_auth_items_raises(self):
        raw = "GET /public HTTP/1.1\r\nHost: app.example.com\r\nAccept: */*\r\n\r\n"
        with self.assertRaises(ss.SourceError):
            ss.fields_from_burp(_burp(raw))

    def test_bad_xml_raises(self):
        with self.assertRaises(ss.SourceError):
            ss.fields_from_burp("<<not xml")


class TestJar(unittest.TestCase):
    JAR = ("# Netscape HTTP Cookie File\n"
           "app.example.com\tFALSE\t/\tTRUE\t0\tsid\tJARV\n"
           "app.example.com\tFALSE\t/\tTRUE\t2000000000\tcsrf\tTOK\n")

    def test_fields_from_jar(self):
        fields, hosts, earliest = ss.fields_from_jar(self.JAR)
        self.assertEqual(fields["cookie"], "sid=JARV; csrf=TOK")
        self.assertEqual(hosts, ["app.example.com"])
        self.assertEqual(earliest, 2000000000)                    # 0 (session) ignored
        self.assertEqual(fields["base_url"], "https://app.example.com")

    def test_httponly_prefix_and_no_magic_header(self):
        jar = "#HttpOnly_app.example.com\tFALSE\t/\tTRUE\t0\tsid\tV\n"   # no magic header line
        fields, hosts, _ = ss.fields_from_jar(jar)
        self.assertEqual(hosts, ["app.example.com"])
        self.assertEqual(fields["cookie"], "sid=V")

    def test_empty_jar_raises(self):
        with self.assertRaises(ss.SourceError):
            ss.fields_from_jar("# Netscape HTTP Cookie File\n")

    def test_malformed_rows_skipped(self):
        jar = "app.example.com\tFALSE\t/\n# comment\napp.example.com\tFALSE\t/\tTRUE\t0\tok\tV\n"
        fields, _, _ = ss.fields_from_jar(jar)
        self.assertEqual(fields["cookie"], "ok=V")


if __name__ == "__main__":
    unittest.main()
