from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

if __package__:
    from .instruction_bundle import ROOT, compose
else:
    from instruction_bundle import ROOT, compose


ACTIVITIES = ("authority-setup", "designer", "authority", "provisioner", "verifier", "subject")


class InstructionBundle(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "instructions"
        self.root.mkdir()
        self.manifest = self.root / "manifest.json"
        self.modules = {}
        self.header = dict(version="draft-01", protocol="draft-01", profile="urn:oasi:provisioning-plan:v1",
                           license="Apache-2.0", language="en", modules=self.modules)
        for name in ("common", *ACTIVITIES):
            self.module(name, f" {name} è \n\n".encode())
        self.save()

    def module(self, name, data):
        path = self.root / (name + ".md")
        path.write_bytes(data)
        self.modules[name] = dict(file=path.name, bytes=len(data), sha256=sha256(data).hexdigest())

    def save(self):
        self.manifest.write_bytes((json.dumps(self.header) + "\n").encode())

    def load(self, activity="authority-setup", **kwargs):
        return compose(activity, root=self.root, **kwargs)

    def test_draft_and_pin_are_checked_independently(self):
        manifest = json.loads((ROOT / "manifest.json").read_bytes())
        self.assertEqual(manifest["version"], "draft-01")
        self.assertEqual(self.header["version"], manifest["version"])
        trusted_pin = sha256(self.manifest.read_bytes()).hexdigest()
        self.header["version"] = "unsupported"
        self.save()
        with self.assertRaisesRegex(ValueError, "pin mismatch"):
            self.load(manifest_sha256=trusted_pin)
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            self.load()

    def test_exact_bytes_and_pin(self):
        pin = sha256(self.manifest.read_bytes()).hexdigest()
        for activity in ACTIVITIES:
            with self.subTest(activity=activity):
                expected = f" common è \n\n\n {activity} è \n\n"
                self.assertEqual(self.load(activity, manifest_sha256=pin), expected)
                self.assertEqual(self.load(activity), expected)
        self.manifest.write_bytes(self.manifest.read_bytes() + b"\n")
        for value in (pin, "", "0" * 64, False, 1, []):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.load(manifest_sha256=value)

    def test_only_selected_files_are_loaded(self):
        for name in ACTIVITIES[1:]:
            (self.root / (name + ".md")).unlink()
        self.assertIn("authority-setup", self.load())
        with self.assertRaises(ValueError):
            self.load("authority")
        (self.root / "common.md").unlink()
        with self.assertRaises(ValueError):
            self.load()

    def test_no_aliases_or_multiple_activities(self):
        for activity in (None, {}, [], "common", "unknown", "Authority", " authority", "designer.md",
                         "designer\n", "../designer", "authority/../designer", "authority,subject"):
            with self.subTest(activity=activity), self.assertRaises(ValueError):
                self.load(activity)

    def test_size_counts_utf8_bytes_and_separator(self):
        self.module("common", "è\n".encode())
        for size in (4095, 4096, 4097):
            self.module("subject", b"a" * (size - 5) + b"\n")
            self.save()
            if size == 4095:
                self.assertEqual(len(self.load("subject").encode()), size)
            else:
                with self.subTest(size=size), self.assertRaises(ValueError):
                    self.load("subject")

    def test_closed_manifest(self):
        for key in self.header:
            missing = self.header.copy()
            del missing[key]
            for value in (missing, {**self.header, key: "unexpected"}):
                self.manifest.write_bytes(json.dumps(value).encode())
                with self.subTest(key=key), self.assertRaises(ValueError):
                    self.load()
        for value in ([], None, dict(self.header, source="other"),
                      dict(self.header, modules=dict(self.modules, extra={})),
                      dict(self.header, modules={"common": self.modules["common"]})):
            self.manifest.write_bytes(json.dumps(value).encode())
            with self.assertRaises(ValueError):
                self.load()

    def test_rejects_malformed_and_ambiguous_manifest(self):
        raw = self.manifest.read_bytes()
        for data in (b"", b"{", b"\xff", b"\xef\xbb\xbf" + raw, raw + b"\r\n",
                     b'{"language":"en",' + raw[1:],
                     raw.replace(b'"file":', b'"file":"common.md","file":', 1),
                     b"[" * 2000 + b"]" * 2000, raw + b" " * 16384):
            self.manifest.write_bytes(data)
            with self.assertRaises(ValueError):
                self.load()

    def test_all_entries_have_exact_shape_and_names_even_when_unselected(self):
        entry = self.modules["subject"]
        for invalid in (None, [], {}, dict(entry, extra=0), dict(entry, file="designer.md"),
                        dict(entry, file="../subject.md"), dict(entry, file="/subject.md"),
                        dict(entry, file="https://example.invalid/subject.md"),
                        dict(entry, bytes=True), dict(entry, bytes=1.0), dict(entry, bytes=0),
                        dict(entry, bytes=4096), dict(entry, sha256=None), dict(entry, sha256="a" * 63),
                        dict(entry, sha256="A" * 64), dict(entry, sha256="g" * 64)):
            self.modules["subject"] = invalid
            self.save()
            with self.subTest(entry=invalid), self.assertRaises(ValueError):
                self.load()

    def test_rejects_changed_module_and_wrong_declared_length(self):
        for name in ("common", "authority-setup"):
            path = self.root / (name + ".md")
            original = path.read_bytes()
            for data in (original.upper(), original[:-1], original + b"\n"):
                path.write_bytes(data)
                with self.subTest(name=name), self.assertRaises(ValueError):
                    self.load()
            path.write_bytes(original)
            for delta in (-1, 1):
                self.modules[name]["bytes"] = len(original) + delta
                self.save()
                with self.subTest(name=name, delta=delta), self.assertRaises(ValueError):
                    self.load()
            self.modules[name]["bytes"] = len(original)
            self.save()

    def test_invalid_module_text_even_with_matching_digest(self):
        for data in (b"", b"no final LF", b"\xff\n", b"\xef\xbb\xbftext\n",
                     b"a\r\n", b"a\rb\n", b"text\x00\n"):
            self.module("common", data)
            self.save()
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.load()

    def test_directory_links_and_parent_traversal(self):
        alias = self.root.parent / "alias"
        alias.symlink_to(self.root)
        ancestor = self.root.parent / "ancestor"
        ancestor.symlink_to(self.root.parent)
        for root in (None, alias, ancestor / self.root.name, self.root / ".." / self.root.name):
            with self.subTest(root=root), self.assertRaises(ValueError):
                compose("designer", root=root)

    def test_rejects_links_and_nonregular_files(self):
        for name in ("manifest.json", "common.md", "authority-setup.md"):
            path = self.root / name
            copy = path.rename(self.root.parent / name)
            path.symlink_to(copy)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.load()
            path.unlink()
            os.mkfifo(path)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.load()
            path.unlink()
            copy.rename(path)


class CheckoutBundle(unittest.TestCase):
    def test_all_activities_require_the_same_provider_authentication(self):
        for activity in ACTIVITIES:
            with self.subTest(activity=activity):
                instructions = compose(activity)
                self.assertIn("integration.method.authentication", instructions)
                self.assertIn("build and use, even manual plans", instructions)
                self.assertIn("without fallback", instructions)
                self.assertIn("Authentication grants no native rights", instructions)
                for method in ("http.bearer", "http.basic", "http.api_key",
                               "tls.client_certificate", "ssh.public_key"):
                    self.assertIn(method, instructions)
                for header in ("X-Auth-Token", "X-API-Key", "Api-Key"):
                    self.assertIn(header, instructions)

    def test_every_activity_in_the_checkout(self):
        common = (ROOT / "common.md").read_bytes()
        for activity in ACTIVITIES:
            with self.subTest(activity=activity):
                expected = common + b"\n" + (ROOT / (activity + ".md")).read_bytes()
                self.assertEqual(compose(activity).encode(), expected)
                self.assertLess(len(expected), 4096)


if __name__ == "__main__":
    unittest.main()
