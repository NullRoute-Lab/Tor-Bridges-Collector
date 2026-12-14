"""Synthetic records only. Never contact any bridge."""
import base64
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import feed

FP = "A" * 40
V4 = "8.8.8.8:443"
CERT = "A" * 70
RAW = {
    "bridges-obfs4": f"obfs4 {V4} {FP} cert={CERT} iat-mode=0\n".encode(),
    "bridges-obfs4-ipv6": f"obfs4 [2606:4700:4700::1111]:443 {FP} cert={CERT} iat-mode=2\n".encode(),
    "bridges-webtunnel": f"webtunnel [2001:db8::1]:443 {FP} url=https://unit.example/endpoint ver=0.0.3\n".encode(),
    "bridges-vanilla": f"{V4} {FP}\n".encode(),
}
SHA = "a" * 40


def fixture():
    tree = []
    api = {"/commits/main": {"sha": SHA, "commit": {"tree": {"sha": SHA},
                                                    "verification": {"verified": True}}},
           "/git/trees/" + SHA: {"sha": SHA, "tree": tree, "truncated": False}}
    for name, data in RAW.items():
        blob = hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()
        tree.append(dict(path=name, type="blob", mode="100644", sha=blob, size=len(data)))
        api["/git/blobs/" + blob] = dict(sha=blob, size=len(data), encoding="base64",
                                         content=base64.b64encode(data).decode())
    return api


class FeedTests(unittest.TestCase):
    def test_generation(self):
        with patch("feed.api", fixture().__getitem__):
            self.assertEqual(feed.source(SHA, SHA), (SHA, RAW))
        for name, data in RAW.items():
            self.assertEqual(feed.sanitize(name, data, data)[0], data)

    def test_reject_bad_source_object(self):
        for field, bad in (("path", "../bridges-obfs4"), ("type", "tree"), ("mode", "120000"),
                           ("mode", "100755"), ("size", feed.LIMIT + 1), ("size", 1)):
            data = fixture()
            data["/git/trees/" + SHA]["tree"][0][field] = bad
            with patch("feed.api", data.__getitem__), self.assertRaises(ValueError):
                feed.source(SHA, SHA)
        data = fixture()
        data["/commits/main"]["commit"]["verification"]["verified"] = False
        with patch("feed.api", data.__getitem__), self.assertRaises(ValueError):
            feed.source(SHA, SHA)

    def test_refuse_rewind_or_race(self):
        newer = "b" * 40
        data = fixture()
        data[f"/compare/{newer}...{SHA}?per_page=1"] = {"status": "behind"}
        with patch("feed.api", data.__getitem__):
            with self.assertRaises(ValueError):
                feed.source(SHA, newer)
            with self.assertRaises(ValueError):
                feed.source(newer, SHA)

    def test_reject_injected_directives(self):
        for name, data in RAW.items():
            for injection in (b"DataDirectory /tmp\n", b"%include x\n", b"\r", b"#", b"\\",
                              b"\x00", b"x" * 2049):
                with self.assertRaises(ValueError):
                    feed.sanitize(name, data + injection, data)
            for bad in (b"", data * 8, b"z" * (feed.LIMIT + 1)):
                with self.assertRaises(ValueError):
                    feed.sanitize(name, bad, data)

    def test_url_safety(self):
        name = "bridges-webtunnel"
        for url in (b"http://unit.example", b"https://127.0.0.1", b"https://127.1",
                    b"https://unit.example@localhost", b"https://localhost",
                    b"https://192.168.1.1", b"https://unit.example:65536"):
            bad = RAW[name].replace(b"https://unit.example", url)
            with self.assertRaises(ValueError):
                feed.sanitize(name, bad, None)

    def test_remove_and_quarantine(self):
        name = "bridges-vanilla"
        previous = b"".join(f"8.8.8.8:{port} {FP}\n".encode() for port in range(1, 101))
        fresh = b"".join(previous.splitlines(keepends=True)[1:])
        new, meta = feed.sanitize(name, fresh + V4.encode() + b" " + RAW[name], previous)
        self.assertEqual(new, fresh)
        self.assertEqual(meta["rejected"], {"fields": 1})
        with self.assertRaises(ValueError):
            feed.sanitize(name, RAW[name], previous)

    def test_publish_and_noop(self):
        original = Path.cwd()
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, {}, clear=True):
            self.addCleanup(os.chdir, original)
            os.chdir(work)
            manifest = {"schema": 1, "upstream_sha": SHA, "files": {}}
            for name, data in RAW.items():
                Path(name).write_bytes(data)
                manifest["files"][name] = {"sha256": feed.digest(data)}
            Path("feed.json").write_text(json.dumps(manifest))
            updated = dict(RAW)
            name = "bridges-vanilla"
            updated[name] += updated[name].replace(b":443", b":442")
            with patch("feed.source", return_value=(SHA, updated)), contextlib.redirect_stdout(io.StringIO()):
                feed.build(SHA, False)
                self.assertEqual(Path(name).read_bytes(), RAW[name])
                feed.build(SHA, True)
                self.assertEqual(Path(name).read_bytes(), updated[name])
                old = Path("feed.json").read_bytes()
                feed.build(SHA, True)
                self.assertEqual(Path("feed.json").read_bytes(), old)
                Path(name).unlink()
                Path(name).symlink_to("bridges-obfs4")
                with self.assertRaises(ValueError):
                    feed.build(SHA, True)
            os.chdir(original)
