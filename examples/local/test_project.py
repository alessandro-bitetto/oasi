import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import project
else:
    import project


class ProjectTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "work"
        self.root.mkdir()

    def put(self, path, text=b"example"):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(text)
        return file

    def excerpt(self, path, start=1, lines=1):
        return project.read(self.root, "excerpt", dict(path=path, start=start, lines=lines))

    def search(self, text):
        return project.read(self.root, "search", {"text": text})

    def test_infrastructure_and_excluded_names(self):
        allowed = ("infra/main.tf", "infra/modules.tf.json", "service.tofu", "terragrunt.hcl",
                   "deploy.yaml", "compose.yml", "Dockerfile", "Containerfile", "Makefile",
                   "config.toml")
        for path in allowed:
            self.put(path)
            self.assertEqual(self.excerpt(path), "example")
        for path in ("plain.json", "secrets.yaml", "prod-SeCrEt-values.yml", "local.env.toml",
                     ".env", "state/deploy.yaml", "terraform.tfstate.tf.json", "state.hcl",
                     "prod.tfvars.hcl", "credentials.toml", "variables.hcl", "terraform.lock.hcl"):
            self.put(path)
            with self.assertRaises(ValueError):
                self.excerpt(path)
        self.assertEqual(project.read(self.root, "index", {}).splitlines(), sorted(allowed))
        self.assertEqual(self.search("example").splitlines(), [p + ":1" for p in sorted(allowed)])

    def test_search_returns_locations_only(self):
        self.put("a.tf", b"first\nprivate value with AZ.* and az.*\nAZanything\naz.*")
        self.put("b.yml", b"az.*\xff")
        self.put("c.md", b"az.*\x00")
        self.assertEqual(self.search("az.*"), "a.tf:2\na.tf:4")
        self.assertEqual(self.search("unmatched"), "")
        for text in ("", "a", "   ", "a\nb", "\x00a", "x" * 81, None, 1):
            with self.assertRaises(ValueError):
                self.search(text)
        with self.assertRaises(ValueError):
            project.validate("search", {"text": "valid", "regex": True})

    def test_search_limits_count_invalid_bytes_and_cap_results(self):
        for i in range(4):
            self.put(f"{i}.tf", b"\xff" * (2**21))
        self.put("z.tf", b"hit\n" * 70)
        self.assertEqual(project.discovery(self.root, "search", {"text": "hit"}),
                         dict(result="", limits=["non_text", "search_bytes"]))
        (self.root / "0.tf").unlink()
        hits = "\n".join(f"z.tf:{n}" for n in range(1, 51))
        self.assertEqual(project.discovery(self.root, "search", {"text": "hit"}),
                         dict(result=hits, limits=["match_count", "non_text"]))

    def test_search_skips_files_outside_remaining_budget_but_keeps_later_hits(self):
        self.put("a.md", b"first")
        self.put("b.md", b"hit here")
        self.put("c.md", b"hit")
        with patch.object(project, "_MAX_SEARCH", 9):
            self.assertEqual(project.discovery(self.root, "search", {"text": "hit"}),
                             dict(result="c.md:1", limits=["file_over_budget"]))

    def test_entry_budget_is_shared_across_directories_and_reported_by_search(self):
        self.put("src/nested/file.py", b"hit")
        with patch.object(project, "_MAX_ENTRIES", 2):
            self.assertEqual(project.discovery(self.root, "index", {}),
                             dict(result="", limits=["entries"]))
            self.assertEqual(project.discovery(self.root, "search", {"text": "hit"}),
                             dict(result="", limits=["entries"]))

    def test_search_does_not_read_another_file_to_confirm_a_limit(self):
        body = b"hit\n" * 50
        self.put("a.md", body)
        self.put("b.md", b"hit")
        with patch.object(project, "_MAX_SEARCH", len(body)), \
                patch.object(project, "_read_bytes", wraps=project._read_bytes) as read:
            data = project.discovery(self.root, "search", {"text": "hit"})
        self.assertEqual(data["limits"], ["match_count", "search_bytes"])
        self.assertEqual(len(data["result"].splitlines()), 50)
        self.assertEqual(read.call_count, 1)

    def test_results_without_limits_keep_plain_text_and_exclusions_private(self):
        self.put("secrets.yaml", b"hit")
        self.put("a.md", b"hello")
        self.assertEqual(project.discovery(self.root, "index", {}), "a.md")
        self.assertEqual(project.discovery(self.root, "search", {"text": "hit"}), "")
        self.assertEqual(project.discovery(self.root, "search", {"text": "hello"}), "a.md:1")
        self.assertEqual(project.discovery(self.root, "excerpt", dict(path="a.md", start=1, lines=1)),
                         "hello")

    def test_search_rechecks_indexed_paths(self):
        target = self.put("actual/deploy.tf")
        (self.root / "infra").symlink_to(target.parent)
        (self.root / "file.tf").symlink_to(target)
        for stale in ("infra/deploy.tf", "file.tf", "../x.tf", "secrets.yaml"):
            with patch.object(project, "_index", return_value=stale):
                with self.assertRaises(ValueError):
                    self.search("example")

    def test_scoped_index_and_utf8_excerpt(self):
        self.put("src/query.sql", "one\nè\nthree\nfour".encode())
        self.put("README.md")
        for path in (".env", ".config/x.go", "vendor/lib.js", "node_modules/x.ts",
                     "BUILD/file.rs", "src/key.pem", "a\nb.py"):
            self.put(path)
            with self.assertRaises(ValueError):
                self.excerpt(path)
        self.assertEqual(project.read(self.root, "index", {}), "README.md\nsrc/query.sql")
        self.assertEqual(self.excerpt("src/query.sql", 2, 2), "è\nthree\n")
        self.assertEqual(self.excerpt("src/query.sql", 4, 160), "four")

    def test_invalid_args(self):
        for path in ("../x.py", "src/../x.py", "src//x.py", "/x.py", "./x.py",
                     "src\\x.py", "x.py\x00", "a/" * 16 + "x.py", None):
            with self.assertRaises(ValueError):
                project.validate("excerpt", dict(path=path, start=1, lines=1))
        for start, lines in ((0, 1), (-1, 1), (1, 0), (1, 161), (True, 1), (1, 1.5)):
            with self.assertRaises(ValueError):
                project.validate("excerpt", dict(path="x.rs", start=start, lines=lines))
        for action, args in (("index", {"path": "x"}), ("excerpt", {}), ("other", {})):
            with self.assertRaises(ValueError):
                project.validate(action, args)

    def test_links_and_special_files(self):
        outside = self.root.parent / "outside"
        outside.mkdir()
        secret = outside / "secret.py"
        secret.write_text("outside")
        (self.root / "file.py").symlink_to(secret)
        (self.root / "dir").symlink_to(outside)
        os.link(secret, self.root / "alias.py")
        os.mkfifo(self.root / "pipe.py")
        self.assertEqual(project.read(self.root, "index", {}), "")
        for name in ("file.py", "dir/secret.py", "alias.py", "pipe.py", "missing.py"):
            with self.assertRaises(ValueError):
                self.excerpt(name)

    def test_text_limits(self):
        for bad in (b"\x00", b"\xff", b"\x1b[0m", b"a" * (2**21 + 1), "è".encode() * 6145):
            self.put("file.md", bad)
            with self.assertRaises(ValueError):
                self.excerpt("file.md")
        self.put("file.md", b"a" * 12288)
        self.assertEqual(len(self.excerpt("file.md")), 12288)
        with self.assertRaises(ValueError):
            self.excerpt("file.md", 2)

    def test_index_limits(self):
        for i in range(610):
            self.put(f"{i}.rs")
        limits = set()
        self.assertEqual(len(project.read(self.root, "index", {}, limits=limits).splitlines()), 600)
        self.assertEqual(limits, {"paths"})
        for i in range(610):
            (self.root / f"{i}.rs").rename(self.root / f"{i:060}.rs")
        limits = set()
        names = project.read(self.root, "index", {}, limits=limits)
        self.assertEqual(limits, {"index_bytes"})
        self.assertLess(len(names.encode()), 24 * 1024)
        self.assertGreater(len(names), 23000)


if __name__ == "__main__":
    unittest.main()
