"""Checks that need no model."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "aurditor", Path(__file__).resolve().parent.parent / "yay-aurditor.py")
aurditor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aurditor)

BROKEN = '{"risk":"critical", broken'
LOW = '{"risk":"low","summary":"ok","findings":[]}'


class Review(unittest.TestCase):
    def run_review(self, *replies):
        replies = iter(replies)
        aurditor.ask = lambda batch, binaries=(): next(replies)
        return aurditor.review([])

    def test_broken_reply_is_not_cleared(self):
        self.assertEqual(self.run_review(BROKEN, LOW)["risk"], "critical")

    def test_risk_survives_later_broken_replies(self):
        self.assertEqual(self.run_review(BROKEN, "no", "no")["risk"], "critical")

    def test_useless_replies_fail(self):
        with self.assertRaises(ValueError):
            self.run_review("no", "no", "no")


class Files(unittest.TestCase):
    def scan(self, **contents):
        with tempfile.TemporaryDirectory() as root:
            for name, data in {"PKGBUILD": b"pkgname=x\n", **contents}.items():
                Path(root, name).write_bytes(data)
            return aurditor.package_files(root)

    def test_hidden_files_are_read(self):
        files, _, _ = self.scan(**{".gitignore": b"a\n", ".SRCINFO": b"b\n"})
        self.assertEqual(set(files), {"PKGBUILD", ".gitignore", ".SRCINFO"})

    def test_any_binary_is_listed_not_read(self):
        data = b"\0" + bytes(aurditor.MAX_TOTAL)
        files, problems, binaries = self.scan(**{"icon.png": data, "blob.xyz": b"echo\n\0"})
        self.assertEqual((list(files), problems), (["PKGBUILD"], []))
        self.assertEqual(binaries, ["blob.xyz", "icon.png"])

    def test_binary_script_is_reported(self):
        _, problems, _ = self.scan(**{"x.install": b"echo\n\0"})
        self.assertEqual(problems, ["x.install: binary data in a script"])


class Output(unittest.TestCase):
    def test_invisible_characters_are_spelled_out(self):
        self.assertEqual(aurditor.clean("a\u202eb\u2028c\udcff"), "a\\u202eb\\u2028c\\udcff")


class Chunks(unittest.TestCase):
    def test_small_pkgbuild_is_repeated(self):
        parts = list(aurditor.chunks({"PKGBUILD": "p", "big": "x" * 30000}))
        self.assertGreater(len(parts), 1)
        for part in parts:
            self.assertEqual(part[0], ("PKGBUILD", "p"))


if __name__ == "__main__":
    unittest.main()
