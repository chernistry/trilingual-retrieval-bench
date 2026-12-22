#!/usr/bin/env python3
"""Verify one synthetic-corpus batch: files exist, language matches folder,
length is in range, gold rows point at real files, no identifier shapes that
could be mistaken for real ones. Exit 0 = batch accepted."""
import json, re, subprocess, sys
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if sys.argv[1:] == ["--all"]:
    batches = {f"b{i:02d}" for i in range(1, 11)}
    batches.update(p.stem for suffix in ("files", "jsonl")
                   for p in (ROOT / "gold").glob(f"b*.{suffix}"))
    missing = [f"{name}.{suffix}" for name in sorted(batches)
               for suffix in ("files", "jsonl")
               if not (ROOT / "gold" / f"{name}.{suffix}").is_file()]
    if missing:
        sys.exit("missing batch files: " + ", ".join(missing))
    for name in sorted(batches):
        result = subprocess.run([sys.executable, __file__, name])
        if result.returncode:
            sys.exit(1)
    sys.exit(0)
if len(sys.argv) != 2:
    sys.exit("usage: check_corpus.py bNN | --all")
batch = sys.argv[1]
if not re.fullmatch(r"b[0-9]{2}", batch):
    sys.exit("expected a batch such as b01")
gold = ROOT / "gold" / f"{batch}.jsonl"
errs = []

@lru_cache(maxsize=3)
def names(directory):
    # Require exact spelling even on case-insensitive filesystems.
    return {entry.name for entry in directory.iterdir()}


def document(path, where):
    """Accept one canonical spelling for a file owned by this batch."""
    if not re.fullmatch(rf"corpus/(ru|en|he)/{batch}-[^/\\\x00]+\.md", path):
        errs.append(f"{where}: expected a canonical corpus path for {batch}")
        return False
    file = ROOT / path
    if any(p.is_symlink() for p in (ROOT / "corpus", file.parent, file)):
        errs.append(f"{where}: symlink in corpus path")
        return False
    if not file.is_file() or file.name not in names(file.parent):
        errs.append(f"{where}: missing document")
        return False
    return True


def lang_of(text):
    cyr = len(re.findall(r"[Ѐ-ӿ]", text))
    heb = len(re.findall(r"[֐-׿]", text))
    lat = len(re.findall(r"[A-Za-z]", text))
    tot = cyr + heb + lat or 1
    return max((("ru", cyr), ("he", heb), ("en", lat)), key=lambda x: x[1])[0], max(cyr, heb, lat) / tot

if not gold.exists():
    sys.exit(f"missing {gold}")
rows = [json.loads(l) for l in gold.read_text().splitlines() if l.strip()]
if len(rows) < 3:
    errs.append(f"gold: {len(rows)} rows, need >= 3")
docs = set()
for i, r in enumerate(rows, 1):
    if not isinstance(r, dict):
        errs.append(f"gold row {i} must be an object")
        continue
    if not isinstance(r.get("q"), str) or not r["q"].strip():
        errs.append(f"gold row {i} needs nonblank text in q")
    if r.get("lang") not in ("ru", "en", "he"):
        errs.append(f"gold row {i} needs lang set to ru, en or he")
    if "kind" not in r:
        errs.append(f"gold row {i} is missing kind")
    expected = r.get("expect")
    if not isinstance(expected, list) or not expected:
        errs.append(f"gold row {i} needs a nonempty list in expect")
        continue
    answers = set()
    for p in expected:
        if not isinstance(p, str) or not p.strip():
            errs.append(f"gold row {i} needs nonblank paths in expect")
            continue
        if p in answers:
            errs.append(f"gold row {i}: duplicate path in expect")
            continue
        answers.add(p)
        if document(p, f"gold row {i} expect"):
            docs.add(p)

manifest = ROOT / "gold" / f"{batch}.files"
if not manifest.exists():
    sys.exit(f"missing {manifest} (one corpus path per line)")
paths = [l for l in manifest.read_text().splitlines() if l.strip()]
distinct = set()
for i, p in enumerate(paths, 1):
    if p in distinct:
        errs.append(f"manifest row {i}: duplicate document")
        continue
    if not document(p, f"manifest row {i}"):
        continue
    distinct.add(p)
    f = ROOT / p
    t = f.read_text(encoding="utf-8", errors="replace")
    words = len(t.split())
    if not 120 <= words <= 1200:
        errs.append(f"{p}: {words} words, want 120..1200")
    folder = f.parent.name
    l, share = lang_of(t)
    if l != folder or share < 0.7:
        errs.append(f"{p}: folder {folder} but text is {l} ({share:.0%})")
    if re.search(r"\b\d{9}\b", t):
        errs.append(f"{p}: 9-digit number (looks like a real ID); use 0XX-XXX-XXX style placeholders")
    if re.search(r"\b05\d[- ]?\d{7}\b", t):
        errs.append(f"{p}: real-shaped IL mobile number")
    if re.search(r"[\w.+-]+@(gmail|walla|hotmail|yahoo|outlook)\.", t):
        errs.append(f"{p}: real-provider email; use example.com")
    for m in re.finditer(r"[\w.+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", t):
        dom = m.group(1).lower().rstrip(".")
        if dom not in ("example.com", "example.org", "example.net") and not dom.endswith(".example"):
            errs.append(f"{p}: e-mail domain {dom} is not a reserved example domain")
    if not t.lstrip().startswith("#"):
        errs.append(f"{p}: must start with a markdown heading")
if len(distinct) < 8:
    errs.append(f"manifest: {len(distinct)} distinct documents, need >= 8")
if docs - distinct:
    errs.append("gold points outside this batch")
print(f"{batch}: {len(distinct)} files, {len(rows)} gold rows")
if errs:
    print("\n".join(errs)); sys.exit(1)
