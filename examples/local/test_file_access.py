import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

if __package__:
    from . import file_access
else:
    import file_access


class FileAccess(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.directory = self.root / "output"
        self.directory.mkdir()
        self.target = self.directory / "result.md"
        self.params = {"name": self.target.name}

    def prepare(self):
        operation = file_access.prepare(self.directory, self.params)
        self.addCleanup(operation.close)
        return operation

    def test_creation_is_deferred_scoped_and_single_use(self):
        operation = self.prepare()
        self.params["name"] = "other.txt"
        operation.inspect()["name"] = "third.txt"
        self.assertEqual(operation.inspect(), {"name": "result.md"})
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertEqual(operation("caffè\n"), {"created": "result.md"})
        self.assertEqual(self.target.read_bytes(), "caffè\n".encode())
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
        self.target.unlink()
        with self.assertRaises(ValueError):
            operation("replay")
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_revoke_leaves_no_files(self):
        operation = self.prepare()
        operation.close()
        operation.close()
        with self.assertRaises(ValueError):
            operation.inspect()
        with self.assertRaises(ValueError):
            operation("late")
        self.assertFalse(self.target.exists())

    def test_invalid_names_and_extra_parameters(self):
        for name in (None, "", ".", "..", ".env", "a/.env", "../x.txt", "/x.md",
                     "x\\y.log", "x\0.md", "x.md\n", "x.sh", "token.txt", "secret.json",
                     "credentials.json", "package.json", "AGENTS.md", "CON.txt", "x" * 100 + ".txt"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                file_access.validate({"name": name})
        for params in (None, {}, {**self.params, "overwrite": True}):
            with self.assertRaises(ValueError):
                file_access.validate(params)

    def test_existing_or_late_target_is_never_replaced(self):
        operation = self.prepare()
        self.target.write_text("original")
        with self.assertRaises(ValueError):
            self.prepare()
        with self.assertRaises(ValueError):
            operation.inspect()
        with self.assertRaises(ValueError):
            operation("replacement")
        self.assertEqual(self.target.read_text(), "original")

    def test_collision_after_final_check(self):
        operation = self.prepare()
        real_open = os.open

        def race(path, flags, *args, **kwargs):
            if flags & os.O_CREAT:
                self.target.write_text("racer")
            return real_open(path, flags, *args, **kwargs)

        with patch("os.open", side_effect=race), self.assertRaises(ValueError):
            operation("replacement")
        self.assertEqual(self.target.read_text(), "racer")

    def test_directory_must_exist_and_retain_identity(self):
        with self.assertRaises(ValueError):
            file_access.prepare(self.root / "missing", self.params)
        operation = self.prepare()
        moved = self.root / "moved"
        self.directory.rename(moved)
        self.directory.mkdir()
        with self.assertRaises(ValueError):
            operation.inspect()
        with self.assertRaises(ValueError):
            operation("late")
        self.assertEqual(list(moved.iterdir()), [])
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_rejects_directory_links_and_dangling_output_links(self):
        alias = self.root / "alias"
        alias.symlink_to(self.directory)
        (self.directory / "nested").mkdir()
        for path in (alias, alias / "nested"):
            with self.assertRaises(ValueError):
                file_access.prepare(path, self.params)
        operation = self.prepare()
        outside = self.root / "outside"
        self.target.symlink_to(outside)
        with self.assertRaises(ValueError):
            self.prepare()
        with self.assertRaises(ValueError):
            operation("late")
        self.assertTrue(self.target.is_symlink())
        self.assertFalse(outside.exists())

    def test_bound_is_on_encoded_bytes(self):
        for text in (None, b"bytes", "a\0b", "\ud800", "è" * (file_access.LIMIT // 2 + 1)):
            with self.assertRaises(ValueError):
                self.prepare()(text)
            self.assertFalse(self.target.exists())
        self.prepare()("è" * (file_access.LIMIT // 2))
        self.assertEqual(self.target.stat().st_size, file_access.LIMIT)


if __name__ == "__main__":
    unittest.main()
