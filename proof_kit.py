"""The checks of one proof part, run by proof-go.yml, proof-py.yml or proof-ts.yml inside a fork's CI, never on this PC.

    python3 proof_kit.py alone | suite-red | suite-green | cases      (working directory: the clone under test)

alone        red, green, revert (and mutation) in turn: the new test alone, REPEAT times each. A run counts as «fail» only
             if a test ran, failed and the output matches REASON; as «pass» only if a test ran and none failed. A
             selector that matches nothing, a cached Go result or a broken import is neither, and the leg is not ok.
             The revert must have the tree of the red, or fail on the same tests.
suite-<leg>  the repository's own command, once: it must fail on red, for REASON, and pass on green.
cases        the hunter's file on the base and on the green. It prints one «case<TAB>result» line per case.

Each leg is checked out by sha, cleaned (ignored files stay) and set up again with SETUP. Every result is a line
«PROOF {json}» in the log, which scripts/fork_proof.py reads, and a row in the run's summary. Exit 1 when one is not ok.
"""
import json
import os
import re
import shutil
import subprocess
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")
NAMES = {"go": r"^\s*--- FAIL: (\S+)", "py": r"^(?:FAILED|ERROR) (\S+::\S+)",
         "ts": r"^\s*(?:FAIL|✖|●)\s+(.+?)(?:\s+\(?[\d.]+ ?ms\)?)?$"}
SUMMARY = re.compile(r"^FAIL\s+\S+\s+[\d.(]|\b\d+ (passed|failed|passing|failing)\b|^TOTAL\s|total coverage|"
                     r"^[ℹ#] (pass|fail) ", re.I)
CASES = {"go": ("pc_cases/main.go", "go run ./pc_cases"), "py": ("pc_cases.py", "python pc_cases.py"),
         "ts": ("pc-cases.ts", "npx --yes tsx pc-cases.ts"), "sh": ("pc-cases.sh", "bash pc-cases.sh")}
LIMIT = "600"  # seconds for one run of the new test, or of the cases


def plain(text):
    return ANSI.sub("", text).replace("\r", "")


def counts(kit, text):
    """(passed, failed) tests that ran, from the runner's own output; (0, 0) when nothing ran."""
    if kit == "go":
        return tuple(len(re.findall(rf"^\s*--- {w}:", text, re.M)) for w in ("PASS", "FAIL"))
    if kit == "py":
        line = ([x for x in text.splitlines() if re.search(r"\d+ \w+.* in [\d.]+s", x)] or [""])[-1]
        num = lambda w: sum(map(int, re.findall(rf"(\d+) {w}", line)))  # noqa: E731
        return num("passed"), num("failed")
    out = []
    for word in ("pass", "fail"):  # vitest and jest «Tests ...», node:test «# pass 3», mocha «3 passing»
        found = (re.findall(rf"^\s*Tests:?\s.*?(\d+) {word}ed", text, re.M) or re.findall(rf"^[ℹ#] {word} (\d+)", text, re.M)
                 or re.findall(rf"^\s*(\d+) {word}ing\b", text, re.M))
        out.append(int(found[-1]) if found else 0)
    return tuple(out)


def verdict(kit, code, text, reason):
    """'pass', 'fail', or why the run is neither."""
    passed, failed = counts(kit, text)
    if kit == "go" and "(cached)" in text:
        return "cached result"
    if not passed + failed:
        return f"no test ran (exit {code})"
    if code == 0:
        return "pass" if not failed else "exit 0 with a failed test"
    if not failed:
        return f"exit {code} with no failed test"
    return "fail" if re.search(reason, text, re.M) else "failed for another reason"


def names(kit, text):
    """The failing tests; of nested Go tests, only the innermost."""
    found = sorted(set(re.findall(NAMES[kit], text, re.M)))
    return [x for x in found if kit != "go" or not any(y.startswith(x + "/") for y in found)]


def failing(text, reason, limit=3):
    return list(dict.fromkeys(x.strip()[:300] for x in text.splitlines()
                              if reason and re.search(reason, x) and not x.startswith("::")))[:limit]


def parse_cases(text):
    return dict(x.split("\t", 1) for x in text.splitlines() if "\t" in x)


def case_rows(base, green):
    """[case, base, green] in the order printed; a case that one side never printed says so."""
    return [[c, base.get(c, "(not printed)"), green.get(c, "(not printed)")] for c in dict.fromkeys([*base, *green])]


def sh(cmd, limit=None):
    argv = (["timeout", "-k", "5", limit] if limit else []) + ["bash", "-eo", "pipefail", "-c", cmd]
    p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, plain(p.stdout.decode("utf-8", "replace"))


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout.strip()


def switch(sha):
    if subprocess.run(["git", "cat-file", "-e", sha + "^{commit}"], capture_output=True).returncode:
        git("fetch", "--no-tags", "origin", sha)
    git("checkout", "--force", "--detach", sha)
    git("clean", "-fdq")
    code, out = sh(os.environ["SETUP"])
    if code:
        print(out)
        sys.exit(f"SETUP failed on {sha}: exit {code}")
    dirty = git("status", "--porcelain")
    print(f"HEAD is now at {git('rev-parse', 'HEAD')}" + (f"\nSETUP changed the tree:\n{dirty}" if dirty else ""), flush=True)


def report(row):
    print("PROOF " + json.dumps(row), flush=True)
    cell = lambda x: str(x).replace("|", "\\|").replace("\n", " ")  # noqa: E731
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
        if "rows" in row:
            f.write("| Case | Base | Green | |\n|---|---|---|---|\n")
            for c, b, g in row["rows"]:
                f.write(f"| {cell(c)} | {cell(b)} | {cell(g)} | {'same' if b == g else '**changed**'} |\n")
        else:
            f.write(f"- **{row['part']} {row['leg']}** `{row['sha']}`: {row['result']}{'' if row['ok'] else ' **NOT OK**'}\n")
            f.writelines(f"  - `{x}`\n" for x in row["lines"])
    return row["ok"]


def alone(kit, env):
    for leg in ("RED", "GREEN", "REVERT"):
        if git("merge-base", env["BASE"], env[leg]) != env["BASE"]:
            sys.exit(f"{leg} {env[leg]} is not built on BASE {env['BASE']}")
        print(f"{leg} against the base:\n{git('diff', '--stat', env['BASE'], env[leg])}")
    want = {"RED": "fail", "GREEN": "pass", "REVERT": "fail", "MUTATION": "fail"}
    cmd, n, ok, red = f"{env['RUNNER']} {env['TEST']}", int(env["REPEAT"]), True, None
    print("$ " + cmd)
    for leg in [x for x in want if env[x]]:
        switch(env[leg])
        reason, got = "" if leg == "MUTATION" else env["REASON"], []
        for i in range(n):
            code, out = sh(cmd, LIMIT)
            got.append(verdict(kit, code, out, reason))
            if i == 0:
                print(out)
                failed, lines = names(kit, out), failing(out, env["REASON"])
        tree = git("rev-parse", "HEAD^{tree}")
        good = got == [want[leg]] * n
        result = ", ".join(f"{got.count(v)}/{n} {v}" for v in dict.fromkeys(got))
        if leg == "RED":
            red = tree, failed
        if leg == "REVERT":
            same = failed == red[1]
            result += "; tree equal to red" if tree == red[0] else f"; another tree, {'the same' if same else 'OTHER'} failing tests"
            good &= tree == red[0] or same
        ok &= report({"part": "alone", "leg": leg.lower(), "sha": env[leg], "ok": good, "result": result, "tests": failed,
                      "lines": [] if leg == "GREEN" else lines})
    return ok


def suite(kit, env, leg):
    sha = env[leg.upper()]
    switch(sha)
    print("$ " + env["SUITE"], flush=True)
    code, out = sh(env["SUITE"])
    print(out)
    hit = bool(re.search(env["REASON"], out, re.M))
    good = code == 0 if leg == "green" else code != 0 and hit
    result = f"exit {code}" + ("" if leg == "green" else ", for the reason given" if hit else ", REASON not in the output")
    if kit == "go":
        result += f", {len(re.findall(r'^ok ', out, re.M))} packages ok"
    return report({"part": "suite", "leg": leg, "sha": sha, "ok": good, "result": result,
                   "tests": names(kit, out) if code else [],
                   "lines": [x.strip()[:200] for x in out.splitlines() if SUMMARY.search(x.strip())][-8:]})


def cases(env):
    target, cmd = CASES[env["CASES"].rsplit(".", 1)[-1]]
    sides, codes = [], []
    for leg in ("BASE", "GREEN"):
        switch(env[leg])
        os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
        shutil.copy(f"{env['GITHUB_WORKSPACE']}/kit/{env['CASES']}", target)
        code, out = sh(cmd, LIMIT)
        print(f"{leg} {env[leg]}: exit {code}\n{out}", flush=True)
        sides.append(parse_cases(out))
        codes.append(code)
    rows = case_rows(*sides)
    return report({"part": "cases", "leg": "base, green", "sha": f"{env['BASE']} {env['GREEN']}", "rows": rows, "codes": codes,
                   "ok": codes == [0, 0] and bool(rows) and "(not printed)" not in sum(rows, [])})


if __name__ == "__main__":
    part, e = sys.argv[1], os.environ
    done = alone(e["KIT"], e) if part == "alone" else cases(e) if part == "cases" else suite(e["KIT"], e, part.split("-")[1])
    sys.exit(0 if done else 1)
