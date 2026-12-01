import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.verify_github_baseline_config import (
    REQUIRED_STATUS_CHECKS,
    evaluate_github_baseline,
)


def valid_fixture():
    repo_meta = {
        "delete_branch_on_merge": True,
        "security_and_analysis": {
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "enabled"},
        },
    }
    pvr_meta = {"enabled": True}
    rulesets = [
        {
            "name": "main-baseline-protection",
            "target": "branch",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"]}},
            "bypass_actors": [
                {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}
            ],
            "rules": [
                {"type": "deletion"},
                {"type": "non_fast_forward"},
                {
                    "type": "pull_request",
                    "parameters": {
                        "required_approving_review_count": 1,
                        "dismiss_stale_reviews_on_push": True,
                        "require_review_thread_resolution": True,
                    },
                },
                {
                    "type": "required_status_checks",
                    "parameters": {
                        "required_status_checks": [
                            {"context": c} for c in sorted(REQUIRED_STATUS_CHECKS)
                        ]
                    },
                },
            ],
        }
    ]
    return repo_meta, pvr_meta, True, rulesets


class GithubBaselineConfigTests(unittest.TestCase):
    def test_valid_baseline_passes_and_missing_controls_fail(self):
        self.assertEqual(
            set(REQUIRED_STATUS_CHECKS),
            {
                "repository-integrity",
                "verify",
                "Analyze python",
                "Analyze javascript-typescript",
                "dependency-review",
            },
        )
        repo_meta, pvr_meta, vuln_ok, rulesets = valid_fixture()
        self.assertEqual(evaluate_github_baseline(repo_meta, pvr_meta, vuln_ok, rulesets), [])

        bad_errors = evaluate_github_baseline(repo_meta, {"enabled": False}, False, [])
        self.assertTrue(any("private_vulnerability_reporting" in e for e in bad_errors))
        self.assertTrue(any("vulnerability_alerts" in e for e in bad_errors))
        self.assertTrue(any("ruleset" in e for e in bad_errors))

    def test_requirements_aiohttp_is_patched_against_ghsa_3_14_3(self):
        req_txt = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        m = re.search(r"^aiohttp==(\d+)\.(\d+)\.(\d+)\s*$", req_txt, re.M)
        self.assertIsNotNone(m, "requirements.txt must pin aiohttp==X.Y.Z")
        ver = tuple(int(x) for x in m.groups())
        self.assertGreaterEqual(ver, (3, 14, 4), f"Expected aiohttp >= 3.14.4, got {ver}")


if __name__ == "__main__":
    unittest.main()
