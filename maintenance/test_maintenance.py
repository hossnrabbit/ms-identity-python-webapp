from unittest import TestCase
from unittest.mock import patch

from maintenance import agents, checks, updater as u


class DiscoverTests(TestCase):
    # version, import package and revision of each published helper line
    lines = {"0.8": ("0.8.0", "ms_identity_python", "8" * 40), "0.9": ("0.9.2", "identity", "9" * 40),
             "0.10": ("0.10.0", "identity", "a" * 40)}

    def discover(self, line="0.9", manifest=None, prs=(), requires=">=3.8", advisories=()):
        by_ref = {ref: info for name, info in self.lines.items() for ref in (name, info[2])}

        def file(ref, path):
            if path == "README.md":
                return u.PREFIX + "refs/heads/0.10.zip"
            version, package, _ = by_ref[ref]
            if path == f"{package}/version.py":
                return f'__version__ = "{version}"'
            policy = requires if version == "0.10.0" else ">=3.8"
            return (f"[metadata]\nname=ms-identity-python\nversion = attr: {package}.__version__\n"
                    f"[options]\npython_requires={policy}\ninstall_requires =\n    msal>=1.28,<2\n"
                    "[options.extras_require]\nflask=Flask-Session")

        def api(path, pages=False):
            if path.endswith("/files?per_page=100"):
                return prs[int(path.split("/")[-2])]
            if "/pulls?" in path:
                return [{"number": n} for n in range(len(prs))]
            if "security-advisories" in path:
                return list(advisories)
            if "/branches?" in path:
                return [{"name": n} for n in list(self.lines) + ["main"]]
            return {"sha": by_ref[path.rsplit("/", 1)[1]][2]}

        manifest = manifest or f"Flask>=2.2\n{u.PREFIX}refs/heads/{line}.zip\n".encode()
        with patch.object(u, "source_file", file), patch.object(u, "api", api), \
                patch.object(u, "latest_msal", lambda: "1.40.0"):
            return u.discover(manifest, "owner/sample")

    def versions(self, **kwargs):
        return [c["version"] for c in self.discover(**kwargs)["candidates"]]

    def test_offers_newest_then_one_earlier_upgrade(self):
        self.assertEqual(self.versions(line="0.8"), ["0.10.0", "0.9.2"])
        self.assertEqual(self.versions(line="0.9"), ["0.10.0"])

    def test_pinned_result_is_current(self):
        manifest = u.upgraded(f"{u.PREFIX}refs/heads/0.9.zip\r\nFlask\r\n".encode(), "a" * 40)
        self.assertTrue(manifest.endswith(b".zip\r\nFlask\r\n"))
        self.assertEqual(self.discover(manifest=manifest)["status"], "current")

    def test_only_identity_requirement_changes_overlap(self):
        def file(patch):
            return [{"filename": "requirements.txt", "patch": patch}]
        unrelated = file("@@ -1 +1,2 @@\n ms_identity_python[flask] @ x\n+azure-identity\n+identity-extras")
        self.assertEqual(self.discover(prs=[unrelated])["status"], "update")
        for patch_text in ("-ms_identity_python[flask] @ x", "+msal>=1.40"):
            result = self.discover(prs=[unrelated, file(patch_text)])
            self.assertEqual((result["status"], result["pr"]), ("overlap", 1))
        self.assertEqual(self.discover(prs=[[{"filename": "requirements.txt"}]])["status"], "overlap")

    def test_helper_advisories_block_only_when_new(self):
        def advisory(affected):
            return [{"ghsa_id": "GHSA-x", "vulnerabilities": [{"vulnerable_version_range": affected}]}]
        self.assertEqual(self.versions(line="0.8", advisories=advisory("= 0.10.0")), ["0.9.2"])
        self.assertEqual(self.versions(advisories=advisory(">= 0.9.0, <= 0.10.0")), ["0.10.0"])
        for affected in (">= 0.10.0", "all versions"):
            with self.assertRaises(ValueError):
                self.discover(advisories=advisory(affected))

    def test_blocks_unproven_input(self):
        for kwargs in ({"manifest": b"msal==1"}, {"requires": ">=3.9"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.discover(**kwargs)


class ProposalTests(TestCase):
    source = {"app.py": "from old import Auth\nAuth()\n"}
    plan = [{"path": "app.py", "reason": "module renamed"}]
    evidence = {"candidates": [{"source": "new"}, {"source": "mid"}]}

    def test_edits_stay_inside_the_plan(self):
        edit = {"path": "app.py", "before": "from old", "after": "from new"}
        self.assertEqual(u.edited(self.plan, [edit], self.source), {"app.py": "from new import Auth\nAuth()\n"})
        for plan, edits in ((self.plan, []), ([], [edit]), (self.plan, [dict(edit, before="Auth")]),
                            (self.plan, [dict(edit, path="test_app.py")]),
                            ([{"path": "test_app.py", "reason": "x"}], [])):
            with self.subTest(plan=plan, edits=edits), self.assertRaises(ValueError):
                u.edited(plan, edits, self.source)

    def check(self, release, changes, new="failed", previous=None):
        probe = {"new": {"status": new}, "mid": {"status": "passed"}}
        plan = {"release": release, "reason": "why", "changes": changes}
        agents.check_plan(plan, self.evidence, probe, previous, self.source)

    def test_plan_follows_the_probe(self):
        self.check("new", self.plan)
        self.check("new", [], new="passed")
        self.check("mid", [], new="rejected")
        self.check("mid", [], previous={"release": "new"})
        for args in (("new", []), ("mid", []), ("other", self.plan)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.check(*args)
        with self.assertRaises(ValueError):
            self.check("new", self.plan, new="passed")


class AuditTests(TestCase):
    def test_requires_evidence_for_every_package(self):
        vulnerable = {"name": "Flask_Session", "vulns": [{"id": "PYSEC-1"}]}
        helper = {"name": "ms-identity-python", "skip_reason": "not on PyPI"}
        report = {"dependencies": [vulnerable, helper]}
        self.assertEqual(checks.findings(report, {"flask-session": "1"}), ["flask-session:PYSEC-1"])
        with self.assertRaises(ValueError):
            checks.findings(report, {"msal": "1"})
        with self.assertRaises(ValueError):
            checks.findings({"dependencies": [{"name": "msal", "skip_reason": "offline"}]}, {})
