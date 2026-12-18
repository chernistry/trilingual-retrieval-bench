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

    def test_rejects_null_row(self):
        result = self.check_batch(None)
        self.assertEqual(result.returncode, 1)
        self.assertIn("gold row 2", result.stdout)
        self.assertNotIn("Traceback", result.stderr)
