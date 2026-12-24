"""Compare two JSON reports and fail if the remediation did not help.

Usage: assert_improved.py before.json after.json [--expect-higher-score]
                          [--expect-fixed id,id,...]

The score alone is not always the right assertion: a failing critical check caps
it at 49, so a container with an extra UID 0 account stays at 49 no matter how
much else was fixed. The default assertion is therefore "fewer failures and no
regressions", and --expect-higher-score is used for the phase where the manual
step has been done too. --expect-fixed names checks that must pass afterwards, so
a fix that is applied but has no effect cannot hide behind the others.
"""

import json
import sys
from pathlib import Path


def load(path: str) -> dict:
    return json.loads(Path(path).read_text())


def failing(report: dict) -> set[str]:
    return {r["check_id"] for r in report["results"] if r["status"] == "fail"}


def main(argv: list[str]) -> int:
    before, after = load(argv[1]), load(argv[2])
    options = argv[3:]
    expect_higher_score = "--expect-higher-score" in options
    expect_fixed: list[str] = []
    if "--expect-fixed" in options:
        expect_fixed = options[options.index("--expect-fixed") + 1].split(",")

    before_failing, after_failing = failing(before), failing(after)
    fixed = sorted(before_failing - after_failing)
    regressed = sorted(after_failing - before_failing)

    print(f"score:    {before['score']} -> {after['score']}")
    print(f"failures: {len(before_failing)} -> {len(after_failing)}")
    print(f"fixed:    {', '.join(fixed) or 'nothing'}")

    if regressed:
        return f"checks that now fail and did not before: {regressed}"
    if not fixed:
        return "the remediation fixed nothing"
    passing = {r["check_id"] for r in after["results"] if r["status"] == "pass"}
    if not_fixed := sorted(set(expect_fixed) - passing):
        return f"the playbook was supposed to fix these and did not: {not_fixed}"
    if after["score"] < before["score"]:
        return f"the score dropped: {before['score']} -> {after['score']}"
    if expect_higher_score and after["score"] <= before["score"]:
        return f"the score did not improve: {before['score']} -> {after['score']}"

    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
