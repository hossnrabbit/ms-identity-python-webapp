"""Gather release evidence and materialize a proposal. Never installs or runs dependencies."""
import argparse
import base64
import configparser
import json
import operator
import os
from pathlib import Path
import re
import subprocess
from urllib.request import urlopen


SOURCE = "Azure-Samples/ms-identity-python"
PREFIX = "ms_identity_python[flask] @ https://github.com/azure-samples/ms-identity-python/archive/"
LINE = r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
SHA = r"[0-9a-f]{40}"
REQ = re.compile(re.escape(PREFIX) + rf"(?:refs/heads/({LINE})|({SHA}))\.zip")
FAMILY = re.compile(r"(?i)[+-]\s*(?:ms[-_.]identity[-_.]python|identity|msal)(?![\w-])")
EDITABLE = re.compile(r"(?:app|app_config)\.py|templates/[\w-]+\.html")
COMPARE = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge, "=": operator.eq}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(*args):
    return subprocess.check_output(("git",) + args).decode()


def api(path, pages=False):
    args = ["gh", "api", path] + (["--paginate", "--slurp"] if pages else [])
    result = json.loads(subprocess.check_output(args))
    return [item for page in result for item in page] if pages else result


def source_file(ref, path):
    data = api(f"repos/{SOURCE}/contents/{path}?ref={ref}")
    return base64.b64decode(data["content"]).decode("utf-8-sig")


def latest_msal():
    with urlopen("https://pypi.org/pypi/msal/json", timeout=30) as response:
        return json.loads(response.read().decode())["info"]["version"]


def numbers(version):
    return tuple(map(int, version.split(".")))


def affected(version, advisories):
    found = set()
    for advisory in advisories:
        for item in advisory["vulnerabilities"]:
            clauses = [re.fullmatch(r"\s*(<=|>=|<|>|=)\s*(\d+\.\d+\.\d+)\s*", part)
                       for part in item["vulnerable_version_range"].split(",")]
            require(all(clauses), "Unreadable advisory range")
            if all(COMPARE[c[1]](numbers(version), numbers(c[2])) for c in clauses):
                found.add(advisory["ghsa_id"])
    return sorted(found)


def release(ref, advisories):
    """Describe a helper revision from its own metadata, which also names its import package."""
    sha = api(f"repos/{SOURCE}/commits/{ref}")["sha"]
    require(re.fullmatch(SHA, sha), "Invalid source revision")
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.read_string(source_file(sha, "setup.cfg"))
    package = re.fullmatch(r"attr: (\w+)\.__version__", cfg["metadata"]["version"].strip())
    require(cfg["metadata"]["name"] == "ms-identity-python" and package
            and cfg["options.extras_require"]["flask"], "Unexpected helper metadata")
    require(cfg["options"]["python_requires"].strip() == ">=3.8", "Runtime policy changed; review separately")
    version = re.search(rf'^__version__ = "({LINE}\.(?:0|[1-9]\d*))"',
                        source_file(sha, f"{package[1]}/version.py"), re.M)
    require(version, "Missing stable source version")
    msal = re.search(r"^\s*(msal\b.*)$", cfg["options"]["install_requires"], re.M)
    require(msal, "Helper no longer requires MSAL")
    return {"version": version[1], "source": sha, "msal": msal[1].strip(),
            "advisories": affected(version[1], advisories)}


def requirement(manifest):
    direct = [s for s in manifest.decode().splitlines() if FAMILY.match("+" + s)]
    match = REQ.fullmatch(direct[0]) if len(direct) == 1 else None
    require(match, "Expected one supported direct helper requirement")
    return match


def overlap(repo):
    """Find an open PR that already changes the identity requirement."""
    for pr in api(f"repos/{repo}/pulls?state=open&base=main&per_page=100", pages=True):
        files = api(f"repos/{repo}/pulls/{pr['number']}/files?per_page=100", pages=True)
        require(len(files) < 3000, "PR file inventory may be truncated")
        for file in files:
            if "requirements.txt" in (file["filename"], file.get("previous_filename")):
                if "patch" not in file or any(map(FAMILY.match, file["patch"].splitlines())):
                    return pr["number"]
    return None


def discover(manifest, repo):
    match = requirement(manifest)
    advisories = api(f"repos/{SOURCE}/security-advisories?per_page=100", pages=True)
    current = release(match[2] or match[1], advisories)
    # The helper publishes no tags. Its default-branch README names the supported release line.
    readme = source_file("HEAD", "README.md")
    advertised = set(re.findall(re.escape(PREFIX) + rf"refs/heads/({LINE})\.zip", readme))
    require(len(advertised) == 1, "No unambiguous maintainer installation recommendation")
    line = advertised.pop()
    latest = release(line, advisories)
    require(latest["version"].startswith(line + "."), "Release line and version disagree")
    require(numbers(current["version"]) <= numbers(latest["version"]), "Refusing downgrade")
    evidence = {"current": current, "candidates": [], "msal_latest": latest_msal()}
    if current["version"] == latest["version"]:
        return dict(evidence, status="current")
    duplicate = overlap(repo)
    if duplicate is not None:
        return dict(evidence, status="overlap", pr=duplicate)
    candidates = [latest]
    lines = [b["name"] for b in api(f"repos/{SOURCE}/branches?per_page=100", pages=True)
             if re.fullmatch(LINE, b["name"]) and numbers(b["name"]) < numbers(line)]
    for name in sorted(lines, key=numbers, reverse=True):
        try:
            earlier = release(name, advisories)
        except (ValueError, KeyError):
            continue
        if numbers(current["version"]) < numbers(earlier["version"]) < numbers(latest["version"]):
            candidates.append(earlier)
            break
    evidence["candidates"] = [c for c in candidates if set(c["advisories"]) <= set(current["advisories"])]
    require(evidence["candidates"], "Every newer release adds a published helper advisory")
    return dict(evidence, status="update")


def upgraded(manifest, sha):
    return manifest.replace(requirement(manifest)[0].encode(), f"{PREFIX}{sha}.zip".encode(), 1)


def sources():
    entries = [e.split("\t") for e in git("ls-tree", "-r", "-z", "HEAD").split("\0") if e]
    return {path: git("show", f"HEAD:{path}") for mode, path in entries
            if mode.startswith("100644 ") and EDITABLE.fullmatch(path)}


def check_changes(changes, source):
    require(isinstance(changes, list) and len(changes) <= 10, "Invalid change plan")
    paths = [c["path"] for c in changes]
    outside = [p for p in paths if p not in source]
    require(not outside, f"These files may not be changed: {outside}")
    require(len(set(paths)) == len(paths), "A file is planned twice")
    require(all(isinstance(c["reason"], str) and c["reason"].strip() for c in changes), "Missing change rationale")
    return paths


def edited(changes, edits, source):
    paths = check_changes(changes, source)
    require(isinstance(edits, list) and len(edits) <= 40, "Invalid edit list")
    result = {}
    for edit in edits:
        path, before, after = edit["path"], edit["before"], edit["after"]
        require(path in paths and before.strip() and before != after and "\0" not in after, "Invalid edit")
        text = result.get(path, source[path])
        require(text.count(before) == 1, f"Edit must match one exact span in {path}")
        result[path] = text.replace(before, after)
    require(set(result) == set(paths) and all(result[p] != source[p] for p in paths), "Planned file is unchanged")
    return result


def apply(evidence, proposal):
    """Write exactly the proposed candidate over a clean base and return its Git tree."""
    require(proposal["base"] == git("rev-parse", "HEAD").strip(), "Proposal is for another base")
    require(proposal["release"] in [c["source"] for c in evidence["candidates"]], "Unverified release")
    require(not git("status", "--porcelain", "--untracked-files=no"), "Base checkout is not clean")
    files = {"requirements.txt": upgraded(Path("requirements.txt").read_bytes(), proposal["release"])}
    for path, text in edited(proposal["changes"], proposal["edits"], sources()).items():
        files[path] = text.encode()
    for path, data in files.items():
        Path(path).write_bytes(data)
    git("add", "--", *files)
    return git("write-tree").strip()


def output(**values):
    for key, value in values.items():
        print(f"{key}={value}")
        if os.getenv("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a") as out:
                print(f"{key}={value}", file=out)


def body(evidence, proposal):
    chosen = next(c for c in evidence["candidates"] if c["source"] == proposal["release"])
    run = "{GITHUB_SERVER_URL}/{GITHUB_REPOSITORY}/actions/runs/{GITHUB_RUN_ID}".format(**os.environ)

    def plain(text):
        return re.sub(r"[^\w\s.,:;()/'=+-]", "", " ".join(text.split()))[:600]
    changes = [f"- `{c['path']}`: {plain(c['reason'])}" for c in proposal["changes"]]
    return "\n".join([
        f"Updates `ms_identity_python` from {evidence['current']['version']} to {chosen['version']}, pinned to "
        f"[{chosen['source'][:12]}](https://github.com/{SOURCE}/commit/{chosen['source']}).",
        "", f"MSAL stays transitive (`{chosen['msal']}`). The newest stable MSAL is {evidence['msal_latest']}.",
        "", "## Source changes", "",
        *(changes or ["None. The dependency-only candidate passed the existing tests."]),
        "", "## Planner rationale", "", plain(proposal["reason"]),
        "", f"Validated against base {proposal['base']}: [builds, tests and advisory comparison]({run}).",
        "", "AI-assisted change. Human review is required. Live tenant sign-in was not tested.", ""])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["discover", "apply", "publishable"])
    parser.add_argument("evidence", type=Path)
    parser.add_argument("proposal", type=Path, nargs="?")
    args = parser.parse_args()
    if args.mode == "discover":
        evidence = discover(Path("requirements.txt").read_bytes(), os.environ["GITHUB_REPOSITORY"])
        args.evidence.write_text(json.dumps(evidence, indent=2))
        print(json.dumps(evidence, indent=2))
        output(status=evidence["status"])
        return
    evidence, proposal = (json.loads(p.read_text()) for p in (args.evidence, args.proposal))
    if args.mode == "publishable":
        live = discover(Path("requirements.txt").read_bytes(), os.environ["GITHUB_REPOSITORY"])
        if live["status"] == "update":
            require(proposal["release"] in [c["source"] for c in live["candidates"]], "Release evidence changed")
            args.proposal.with_name("body.md").write_text(body(evidence, proposal))
        output(status=live["status"])
        return
    tree = apply(evidence, proposal)
    require(os.getenv("TREE", tree) == tree, "Candidate differs from the proposed tree")
    output(tree=tree)


if __name__ == "__main__":
    main()
