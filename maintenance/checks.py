"""Install, test and audit candidates against the exact base. Runs without credentials."""
import argparse
from importlib import metadata
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from xml.etree import ElementTree

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from maintenance.updater import git, require, upgraded

HELPER = "ms-identity-python"


def normal(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def run(args, cwd=None):
    done = subprocess.run([str(a) for a in args], cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = done.stdout.decode(errors="replace")
    print(text, flush=True)
    return done.returncode, text


def install(root, env):
    """Return the interpreter, or the resolver output when the requirements do not install."""
    require(run([sys.executable, "-m", "venv", env])[0] == 0, "Cannot create a virtual environment")
    python = env / "bin" / "python"
    for args in (["install", "-r", root / "requirements.txt"], ["check"]):
        code, text = run([python, "-m", "pip", "--disable-pip-version-check"] + args)
        if code:
            return None, text[-4000:]
    return python, ""


def packages(env):
    return list(metadata.distributions(path=[str(site(env))]))


def site(env):
    found = list(env.glob("lib/python*/site-packages"))
    require(len(found) == 1, "Cannot locate site-packages")
    return found[0]


def findings(report, versions):
    """Flatten a pip-audit report, refusing any package it could not assess."""
    audited, found = set(), set()
    for item in report["dependencies"]:
        name = normal(item["name"])
        audited.add(name)
        # The helper is not a PyPI release; updater.py checks its GitHub advisories instead.
        require("skip_reason" not in item or name == HELPER, f"No advisory evidence for {name}")
        found.update(f"{name}:{v['id']}" for v in item.get("vulns", []))
    require(set(versions) <= audited, "Advisory evidence is incomplete")
    return sorted(found)


def audit(env, versions):
    with tempfile.TemporaryDirectory() as temp:
        out = Path(temp, "audit.json")
        run(["pip-audit", "--path", site(env), "--format", "json", "--output", out, "--progress-spinner", "off"])
        require(out.is_file() and out.stat().st_size, "pip-audit produced no evidence")
        return findings(json.loads(out.read_text()), versions)


def failures(junit):
    root = ElementTree.parse(str(junit)).getroot()
    cases = list(root.iter("testcase"))
    require(cases and not list(root.iter("skipped")), "Tests were missing or skipped")
    return [{"test": case.get("name"), "message": (problem.get("message") or "")[:1000],
             "detail": (problem.text or "")[-4000:]}
            for case in cases for problem in case if problem.tag in ("failure", "error")]


def evaluate(root, env, base):
    python, problem = install(root, env)
    if not python:
        return {"status": "rejected", "detail": problem}
    versions = {normal(d.metadata["Name"]): d.version for d in packages(env)}
    found = audit(env, versions)
    result = {"packages": versions, "findings": found}
    if base is None:
        return result
    new = sorted(set(found) - set(base["findings"]))
    if new:
        return dict(result, status="rejected", detail="New production advisories", new_findings=new)
    require(run([python, "-m", "pip", "install", "pytest"])[0] == 0, "Cannot install pytest")
    junit = env / "junit.xml"
    compiled, log = run([python, "-m", "compileall", "-q", "app.py", "app_config.py"], cwd=root)
    tested, _ = run([python, "-m", "pytest", "-q", "test_app.py", f"--junitxml={junit}"], cwd=root)
    problems = failures(junit) + ([{"test": "compileall", "detail": log[-4000:]}] if compiled else [])
    require(bool(problems) == bool(compiled or tested), "Test result and report disagree")
    return dict(result, status="failed" if problems else "passed", failures=problems)


def checkout(ref, path):
    git("worktree", "add", "--detach", str(path), ref)
    return path


def baseline(ref, work):
    base = evaluate(checkout(ref, work / "base"), work / "base-env", None)
    require("findings" in base, "The exact base does not install")
    return base


def save_api(env, dest):
    """Keep the installed identity sources as API evidence for the agents."""
    for dist in packages(env):
        if normal(dist.metadata["Name"]) in (HELPER, "msal"):
            for file in dist.files or []:
                if file.suffix in (".py", ".html") and ".." not in file.parts:
                    target = dest / file
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(str(dist.locate_file(file)), str(target))


def probe(evidence, out, work):
    """Try every eligible release as a dependency-only change."""
    head = git("rev-parse", "HEAD").strip()
    base = baseline(head, work)
    save_api(work / "base-env", out / "api" / "current")
    results = {"base": base}
    for candidate in evidence["candidates"]:
        sha, version = candidate["source"], candidate["version"]
        root = checkout(head, work / version)
        manifest = root / "requirements.txt"
        manifest.write_bytes(upgraded(manifest.read_bytes(), sha))
        results[sha] = evaluate(root, work / f"{version}-env", base)
        print(f"Dependency-only {version}: {results[sha]['status']}")
        if results[sha]["status"] != "rejected":
            save_api(work / f"{version}-env", out / "api" / version)
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["probe", "recheck", "verify"])
    parser.add_argument("out", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--base")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp())
    if args.mode == "probe":
        result = probe(json.loads(args.evidence.read_text()), args.out, work)
    else:
        result = evaluate(Path.cwd(), work / "env", baseline(args.base, work))
    (args.out / "result.json").write_text(json.dumps(result, indent=2))
    if args.mode != "probe":
        print(f"Candidate: {result['status']} {result.get('new_findings', '')}")
        require(result["status"] == "passed" or (args.mode == "recheck" and result["status"] == "failed"),
                "Candidate did not pass")


if __name__ == "__main__":
    main()
