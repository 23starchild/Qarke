"""Dedup the QARMR/harness exclusion set in the qarke script (Path A).

Replaces the two identical inline name-sets (stage_static ~line 91,
stage_protocol ~line 130) with one module-level constant
SCAN_EXCLUDED_NAMES. Leaves the per-stage suffix sets untouched.

Run from ~/Qarke:
  python3 dedup_qarke_exclusions.py
Then re-verify:
  ./qarke sweep full --authorize-hostile
"""
import pathlib
import re
import shutil
import subprocess
import sys

PATH = pathlib.Path("qarke")
EXCLUDED_LITERAL = '{"qarke", "security_policy.yaml", "points-of-influence-watch-baseline.md", "qarmr", "qarmrlite.py", "qarmrplus.py", "test_qarmr_v9.py"}'
CONST_NAME = "SCAN_EXCLUDED_NAMES"


def main():
    if not PATH.exists():
        print("qarke script not found in current directory; cd ~/Qarke first")
        return 1
    s = PATH.read_text()
    if CONST_NAME in s:
        print("already deduped: SCAN_EXCLUDED_NAMES exists, nothing to do")
        return 0
    n = s.count(EXCLUDED_LITERAL)
    if n != 2:
        print(f"expected 2 copies of the exclusion set, found {n}; aborting")
        return 1
    backup = PATH.with_suffix(".bak")
    shutil.copy(PATH, backup)
    s = s.replace(EXCLUDED_LITERAL, CONST_NAME)
    const_def = (
        f"{CONST_NAME} = {EXCLUDED_LITERAL}  # files excluded from repo-wide scans:\n"
        "#   QARMR files (qarmr, qarmrlite.py, qarmrplus.py) use fixed-size packets\n"
        "#   (8192 / 32768 bytes) -- a different protocol from the tunnel's framing;\n"
        "#   the harness itself, its policy file, the watch baseline, and the\n"
        "#   stub-backed test are not scan targets.\n\n"
    )
    lines = s.split("\n")
    try:
        idx = next(
            i for i, ln in enumerate(lines) if re.match(r"^(def |class )", ln)
        )
    except StopIteration:
        print("no top-level def/class found for insertion; aborting")
        return 1
    # Walk back over any decorator lines directly above the def/class so the
    # constant never lands between a decorator and the thing it decorates.
    while idx > 0 and lines[idx - 1].startswith("@"):
        idx -= 1
    pos = sum(len(ln) + 1 for ln in lines[:idx])
    s = s[:pos] + const_def + s[pos:]
    PATH.write_text(s)
    after = PATH.read_text()
    if after.count(CONST_NAME) != 3 or after.count(EXCLUDED_LITERAL) != 1:
        shutil.copy(backup, PATH)
        print("verification failed (constant count wrong); restored from qarke.bak")
        return 1
    r = subprocess.run(
        [sys.executable, "-m", "py_compile", str(PATH)],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        shutil.copy(backup, PATH)
        print("py_compile FAILED; restored from qarke.bak:\n" + r.stderr)
        return 1
    print("dedup done: 2 inline sets -> SCAN_EXCLUDED_NAMES (1 definition + 2 uses)")
    print("py_compile clean; backup at qarke.bak")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
