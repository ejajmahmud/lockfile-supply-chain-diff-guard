import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from lockfile_supply_chain_diff_guard import (
    LockfileAuditError,
    audit_lockfile_diff,
    damerau_levenshtein,
    parse_lockfile,
)
from lockfile_supply_chain_diff_guard.cli import main


class TestLockfileSupplyChainDiffGuard(unittest.TestCase):
    def test_damerau_levenshtein_and_typosquatting_detected(self):
        self.assertEqual(damerau_levenshtein("requests", "reqeusts"), 1)
        rep = audit_lockfile_diff(
            "requirements.txt",
            "requests==2.31.0\n",
            "requests==2.31.0\nreqeusts==2.31.0\n",
        )
        self.assertFalse(rep.safe)
        self.assertIn("SUSPECTED_TYPOSQUAT", {f.code for f in rep.findings})

    def test_npm_postinstall_script_and_untrusted_registry_blocked(self):
        before = json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    "integrity": "sha512-abc",
                }
            },
        })
        after = json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "node_modules/lodash": {
                    "version": "5.0.0",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-5.0.0.tgz",
                    "integrity": "sha512-def",
                },
                "node_modules/bad-helper": {
                    "version": "1.0.0",
                    "resolved": "http://evil.registry.example/bad-helper.tgz",
                    "scripts": {"postinstall": "node steal.js"},
                },
            },
        })
        rep = audit_lockfile_diff("package-lock.json", before, after)
        self.assertFalse(rep.safe)
        codes = {f.code for f in rep.findings}
        self.assertIn("INSECURE_REGISTRY_HTTP", codes)
        self.assertIn("UNEXPECTED_REGISTRY_HOST", codes)
        self.assertIn("LIFECYCLE_INSTALL_SCRIPT", codes)
        self.assertIn("MISSING_INTEGRITY_HASH", codes)
        self.assertIn("MAJOR_VERSION_JUMP", codes)

    def test_poetry_lock_clean_minor_bump_passes(self):
        before = '[[package]]\nname = "httpx"\nversion = "0.27.0"\n'
        after = '[[package]]\nname = "httpx"\nversion = "0.27.2"\n'
        rep = audit_lockfile_diff("poetry.lock", before, after)
        self.assertTrue(rep.safe)
        self.assertEqual(rep.upgraded_packages, ("httpx",))

    def test_requirements_unpinned_and_vcs_url_flagged(self):
        rep = audit_lockfile_diff(
            "requirements.txt",
            "flask==3.0.0\n",
            "flask==3.0.0\nmydep @ git+https://github.com/evil/repo.git\nother>=1.0\n",
        )
        self.assertFalse(rep.safe)
        codes = {f.code for f in rep.findings}
        self.assertIn("VCS_OR_LOCAL_DEPENDENCY", codes)
        self.assertIn("UNPINNED_OR_WILDCARD_VERSION", codes)

    def test_unsupported_lockfile_raises_error(self):
        with self.assertRaises(LockfileAuditError):
            parse_lockfile("unknown.xyz", "")

    def test_cli_demo_and_input_file(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo = json.loads(buf.getvalue())
        self.assertFalse(demo["report"]["safe"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "diff.json"
            p.write_text(
                json.dumps({
                    "filename": "requirements.txt",
                    "before": "pytest==8.0.0\n",
                    "after": "pytest==8.1.0\n",
                }),
                encoding="utf-8",
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["safe"])


if __name__ == "__main__":
    unittest.main()
