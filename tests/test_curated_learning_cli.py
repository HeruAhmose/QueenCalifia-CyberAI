import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import stat

from core import curated_learning_cli as cli


class CliTest(unittest.TestCase):
    @patch.object(cli, "_dir", side_effect=AssertionError("must not touch filesystem"))
    def test_default_off(self, _unused):
        self.assertEqual(cli.main(["--lab-dir", "does-not-exist"]), 0)

    def test_loads_only_fixed_owner_paths(self):
        root = Path("lab")
        body = b"Benign art fixture"
        row = dict(source="art-note", version=1, subject="art",
                   digest=hashlib.sha256(body).hexdigest())
        payload = {root / "manifest.json": json.dumps([row]).encode(),
                   root / "art-note.1.txt": body}
        with patch.object(cli, "_read", side_effect=lambda path, size: payload[path]) as read:
            rows, inputs = cli.load_snapshot(root)
        self.assertEqual(read.call_count, 2)
        self.assertEqual(rows[0].source, "art-note")
        self.assertEqual(inputs, {("art-note", 1): body})

    def test_manifest_rejects_indirection_and_devices(self):
        base = dict(source="art-note", version=1, subject="art", digest="a" * 64)
        for row in (base | {"source": "../notes"}, base | {"source": "con"},
                    base | {"source": "C:notes"}, base | {"include": "other.json"}):
            with self.subTest(row=row), patch.object(cli, "_read", return_value=json.dumps([row]).encode()) as r:
                with self.assertRaises(ValueError):
                    cli.load_snapshot(Path("lab"))
                self.assertEqual(r.call_count, 1)

    def test_symlink_hardlink_and_reparse_rejected_at_stat_gate(self):
        for inode in (SimpleNamespace(st_mode=stat.S_IFLNK, st_nlink=1),
                      SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2),
                      SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=1, st_file_attributes=0x400)):
            with patch.object(Path, "lstat", return_value=inode), self.assertRaises(ValueError):
                cli._regular(Path("entry.txt"))

    def test_duplicate_json_key_rejected(self):
        with patch.object(cli, "_read", return_value=b'[{"source":"a","source":"b"}]'):
            with self.assertRaises(ValueError):
                cli.load_snapshot(Path("lab"))
