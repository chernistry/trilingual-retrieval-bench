"""Exercise the batch acceptance CLI against a temporary synthetic corpus."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class GoldAcceptance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "tools").mkdir()
        checker = Path(__file__).resolve().parents[1] / "tools/check_corpus.py"
        shutil.copy(checker, self.root / "tools")
        (self.root / "gold").mkdir()
        (self.root / "corpus/en").mkdir(parents=True)
        self.paths = [f"corpus/en/b01-note-{i}.md" for i in range(8)]
        for path in self.paths:
            (self.root / path).write_text("# Note\n" + "sample " * 125, encoding="utf-8")
        (self.root / "gold/b01.files").write_text("\n".join(self.paths), encoding="utf-8")
        self.row = {"q": "Where is the note?", "lang": "en", "kind": "fact", "expect": self.paths[:1]}

    def check_batch(self, middle):
        rows = [self.row, middle, self.row]
        (self.root / "gold/b01.jsonl").write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
        return subprocess.run(
            [sys.executable, "tools/check_corpus.py", "b01"], cwd=self.root,
            capture_output=True, text=True,
        )

    def test_accepts_cross_language_query_with_multiple_answers(self):
        result = self.check_batch(dict(self.row, q="איפה הפתק?", lang="he", expect=self.paths[:2]))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_rejects_unusable_rows(self):
        for field, values in (("q", (None, "", "  ")), ("expect", (None, [], "", [None], [" "]))):
            for value in values:
                with self.subTest(field=field, value=value):
                    result = self.check_batch({**self.row, field: value})
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("gold row 2", result.stdout)
                    self.assertIn(field, result.stdout)
                    self.assertNotIn("Traceback", result.stderr)

    def test_duplicate_rows_do_not_fill_the_manifest(self):
        manifest = self.root / "gold/b01.files"
        manifest.write_text("\n".join(self.paths[:7] + self.paths[:1]), encoding="utf-8")
        result = self.check_batch(self.row)
        self.assertEqual(result.returncode, 1)
        self.assertIn("7 distinct", result.stdout)
        self.assertIn("duplicate", result.stdout)

    def test_rejects_duplicate_above_the_minimum(self):
        (self.root / "gold/b01.files").write_text(
            "\n".join(self.paths + [self.paths[1]]), encoding="utf-8")
        self.assertIn("duplicate", self.check_batch(self.row).stdout)

    def test_answer_members_are_distinct_within_a_query(self):
        result = self.check_batch(dict(self.row, expect=self.paths[:1] * 2))
        self.assertEqual(result.returncode, 1)
        self.assertIn("gold row 2", result.stdout)
        self.assertIn("duplicate", result.stdout)
        self.assertEqual(self.check_batch(self.row).returncode, 0)

    def test_noncanonical_paths_are_not_additional_documents(self):
        for alias in ("corpus/en/./b01-note-0.md", "corpus/en/../en/b01-note-0.md",
                      "corpus/en", "gold/b01.files", "corpus/en//b01-note-0.md",
                      "corpus/en/b01-NOTE-0.md", "corpus/en/b02-note-0.md", str(self.root / self.paths[0])):
            with self.subTest(alias=alias):
                (self.root / "gold/b01.files").write_text(
                    "\n".join(self.paths + [alias]), encoding="utf-8")
                result = self.check_batch(dict(self.row, expect=[alias]))
                self.assertEqual(result.returncode, 1)
                self.assertIn("gold row 2", result.stdout)
                self.assertIn("manifest", result.stdout)
                self.assertNotIn("Traceback", result.stderr)

    def test_symlink_alias_does_not_count_twice(self):
        alias = self.root / self.paths[-1]
        alias.unlink()
        try:
            alias.symlink_to(self.root / self.paths[0])
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        result = self.check_batch(self.row)
        self.assertEqual(result.returncode, 1)
        self.assertIn("manifest", result.stdout)

    def test_missing_manifest_prevents_acceptance_of_all_batches(self):
        self.assertEqual(self.check_batch(self.row).returncode, 0)
        (self.root / "gold/b11.jsonl").write_text(
            (self.root / "gold/b01.jsonl").read_text(), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "tools/check_corpus.py", "--all"], cwd=self.root,
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("b11.files", result.stderr)

    def test_missing_entire_required_batch_blocks_acceptance(self):
        for number in range(1, 11):
            if number != 7:
                for suffix in ("jsonl", "files"):
                    (self.root / f"gold/b{number:02d}.{suffix}").touch()
        result = subprocess.run(
            [sys.executable, "tools/check_corpus.py", "--all"], cwd=self.root,
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("b07.files", result.stderr)
        self.assertIn("b07.jsonl", result.stderr)

    def test_manifest_paths_require_exact_spelling(self):
        (self.root / "gold/b01.files").write_text(
            "\n".join(self.paths[:-1] + [self.paths[-1] + " "]), encoding="utf-8")
        self.assertEqual(self.check_batch(self.row).returncode, 1)

    def test_merge_derives_relevance_from_checked_answers(self):
        merge = Path(__file__).resolve().parents[1] / "tools/merge_gold.py"
        shutil.copy(merge, self.root / "tools")
        self.assertEqual(self.check_batch(dict(self.row, relevant=["stale"])).returncode, 0)
        result = subprocess.run(
            [sys.executable, "tools/merge_gold.py"], cwd=self.root,
            capture_output=True, text=True, check=True,
        )
        row = json.loads(result.stdout.splitlines()[1])
        self.assertEqual(row["relevant"], row["expect"])
        self.assertEqual(row["expect"], [str(self.root.resolve() / self.paths[0])])

    def test_rejects_null_row(self):
        result = self.check_batch(None)
        self.assertEqual(result.returncode, 1)
        self.assertIn("gold row 2", result.stdout)
        self.assertNotIn("Traceback", result.stderr)
