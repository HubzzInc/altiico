#!/usr/bin/env python3
"""Verify GitHub repository protection baseline configuration.

The module exposes :func:`evaluate_github_baseline`, a pure evaluator used by
the test suite, and a small ``--live`` CLI that gathers the same inputs through
``gh api``.  It intentionally uses only the Python standard library so it can
run before optional project dependencies are installed.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Mapping, Sequence
from typing import Any

REQUIRED_STATUS_CHECKS = (
    "repository-integrity",
    "verify",
    "Analyze python",
    "Analyze javascript-typescript",
    "dependency-review",
)

_DEFAULT_BRANCH_REFS = ("~DEFAULT_BRANCH", "refs/heads/main")


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _as_sequence(value: Any) -> Sequence[Any]:
    if isinstance(value, (list, tuple)):
        return value
    return ()


def _is_true(value: Any) -> bool:
    return value is True


def _secret_scanning_status(repo_meta: Mapping[str, Any], key: str) -> Any:
    security = _as_mapping(repo_meta.get("security_and_analysis"))
    feature = _as_mapping(security.get(key))
    return feature.get("status")


def _targets_default_branch(ruleset: Mapping[str, Any]) -> bool:
    conditions = _as_mapping(ruleset.get("conditions"))
    ref_name = _as_mapping(conditions.get("ref_name"))
    includes = ref_name.get("include")
    if isinstance(includes, str):
        includes = [includes]
    return any(item in includes for item in _DEFAULT_BRANCH_REFS)


def _rule_types(ruleset: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    result: dict[str, Mapping[str, Any]] = {}
    for rule in _as_sequence(ruleset.get("rules")):
        rule_meta = _as_mapping(rule)
        rule_type = rule_meta.get("type")
        if isinstance(rule_type, str):
            result[rule_type] = rule_meta
    return result


def _required_status_contexts(rule: Mapping[str, Any]) -> set[str]:
    parameters = _as_mapping(rule.get("parameters"))
    checks = parameters.get("required_status_checks")
    if not isinstance(checks, list):
        # Some API versions call this collection "checks".
        checks = parameters.get("checks")
    contexts: set[str] = set()
    for check in _as_sequence(checks):
        if isinstance(check, str):
            contexts.add(check)
            continue
        check_meta = _as_mapping(check)
        context = check_meta.get("context", check_meta.get("name"))
        if isinstance(context, str):
            contexts.add(context)
    return contexts


def _evaluate_rulesets(rulesets: Any) -> list[str]:
    errors: list[str] = []
    candidates: list[Mapping[str, Any]] = []
    for ruleset in _as_sequence(rulesets):
        ruleset_meta = _as_mapping(ruleset)
        if (
            ruleset_meta.get("target") == "branch"
            and ruleset_meta.get("enforcement") == "active"
            and _targets_default_branch(ruleset_meta)
        ):
            candidates.append(ruleset_meta)

    if not candidates:
        return [
            "missing active branch ruleset targeting ~DEFAULT_BRANCH or "
            "refs/heads/main"
        ]

    candidate_errors: list[str] = []
    for index, ruleset in enumerate(candidates, start=1):
        name = ruleset.get("name")
        label = f"ruleset {name!r}" if isinstance(name, str) and name else f"ruleset #{index}"
        rules = _rule_types(ruleset)
        current_errors: list[str] = []

        if "deletion" not in rules:
            current_errors.append(f"{label} must enable the deletion rule")

        if "non_fast_forward" not in rules:
            current_errors.append(f"{label} must enable the non_fast_forward rule")

        pull_request = rules.get("pull_request")
        if pull_request is None:
            current_errors.append(f"{label} must enable the pull_request rule")
        else:
            parameters = _as_mapping(pull_request.get("parameters"))
            approvals = parameters.get("required_approving_review_count")
            if (
                not isinstance(approvals, int)
                or isinstance(approvals, bool)
                or approvals < 1
            ):
                current_errors.append(
                    f"{label} pull_request rule requires at least one approving review"
                )
            if not _is_true(parameters.get("dismiss_stale_reviews_on_push")):
                current_errors.append(
                    f"{label} pull_request rule must dismiss stale reviews on push"
                )
            if not (
                _is_true(parameters.get("required_review_thread_resolution"))
                or _is_true(parameters.get("require_review_thread_resolution"))
            ):
                current_errors.append(
                    f"{label} pull_request rule must require review thread resolution"
                )

        status_checks_rule = rules.get("required_status_checks")
        if status_checks_rule is None:
            current_errors.append(
                f"{label} must enable the required_status_checks rule"
            )
        else:
            present = _required_status_contexts(status_checks_rule)
            missing = [check for check in REQUIRED_STATUS_CHECKS if check not in present]
            if missing:
                current_errors.append(
                    f"{label} required_status_checks is missing: {', '.join(missing)}"
                )

        if "bypass_actors" not in ruleset or not isinstance(
            ruleset.get("bypass_actors"), list
        ):
            current_errors.append(
                f"{label} must explicitly define bypass_actors as a list "
                "(an empty list is allowed)"
            )

        if not current_errors:
            return []
        candidate_errors.extend(current_errors)

    # Prefix each detail with "ruleset" so callers can reliably detect a
    # ruleset-level failure while retaining the specific missing controls.
    return ["ruleset validation failed: " + error for error in candidate_errors]


def evaluate_github_baseline(
    repo_meta: Mapping[str, Any] | None,
    pvr_meta: Mapping[str, Any] | None,
    vuln_alerts_enabled: bool,
    rulesets: Sequence[Mapping[str, Any]] | None,
) -> list[str]:
    """Return human-readable errors for a GitHub protection baseline.

    An empty list means every required control is present.  All inputs are
    treated defensively so malformed API responses produce errors rather than
    exceptions.
    """

    repo_meta = _as_mapping(repo_meta)
    pvr_meta = _as_mapping(pvr_meta)
    errors: list[str] = []

    if not _is_true(repo_meta.get("delete_branch_on_merge")):
        errors.append("delete_branch_on_merge must be true")

    if _secret_scanning_status(repo_meta, "secret_scanning") != "enabled":
        errors.append("security_and_analysis.secret_scanning must be enabled")

    if (
        _secret_scanning_status(repo_meta, "secret_scanning_push_protection")
        != "enabled"
    ):
        errors.append(
            "security_and_analysis.secret_scanning_push_protection must be enabled"
        )

    if not _is_true(pvr_meta.get("enabled")):
        errors.append("private_vulnerability_reporting must be enabled")

    if not _is_true(vuln_alerts_enabled):
        errors.append("vulnerability_alerts must be enabled")

    errors.extend(_evaluate_rulesets(rulesets))
    return errors


def _run_gh_api(endpoint: str) -> tuple[bool, Any, str]:
    """Run ``gh api ENDPOINT`` and parse its JSON output.

    Returns ``(ok, parsed_value, error_message)``.  A successful HTTP 204
    response has no body and is represented by ``None`` with ``ok=True``.
    """

    try:
        completed = subprocess.run(
            ["gh", "api", endpoint],
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return False, None, "gh executable not found"
    except OSError as exc:
        return False, None, f"could not execute gh: {exc}"

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        if not detail:
            detail = f"gh api exited with status {completed.returncode}"
        return False, None, detail

    output = (completed.stdout or "").strip()
    if not output:
        return True, None, ""
    try:
        return True, json.loads(output), ""
    except json.JSONDecodeError as exc:
        return False, None, f"gh api returned invalid JSON: {exc}"


def _fetch_live_baseline(repo: str) -> tuple[dict[str, Any], list[str]]:
    """Fetch baseline inputs for ``OWNER/REPO`` through the GitHub CLI."""

    if repo.count("/") != 1 or any(not part for part in repo.split("/", 1)):
        return {}, ["--repo must use the OWNER/REPO format"]

    errors: list[str] = []

    ok, repo_meta, error = _run_gh_api(f"repos/{repo}")
    if not ok or not isinstance(repo_meta, dict):
        errors.append(
            f"unable to fetch repository metadata for {repo}: "
            f"{error or 'response was not a JSON object'}"
        )
        repo_meta = {}

    ok, pvr_meta, error = _run_gh_api(
        f"repos/{repo}/private-vulnerability-reporting"
    )
    if not ok or not isinstance(pvr_meta, dict):
        pvr_meta = {"enabled": False}
        if error:
            errors.append(f"unable to fetch private_vulnerability_reporting: {error}")

    ok, alerts_value, error = _run_gh_api(f"repos/{repo}/vulnerability-alerts")
    if not ok:
        vuln_alerts_enabled = False
        if error:
            errors.append(f"unable to fetch vulnerability_alerts: {error}")
    elif isinstance(alerts_value, dict) and "enabled" in alerts_value:
        vuln_alerts_enabled = _is_true(alerts_value.get("enabled"))
    else:
        # GitHub's vulnerability-alerts endpoint returns HTTP 204 when enabled.
        vuln_alerts_enabled = True

    ok, ruleset_list, error = _run_gh_api(f"repos/{repo}/rulesets")
    rulesets: list[Any] = []
    if not ok or not isinstance(ruleset_list, list):
        errors.append(
            f"unable to fetch rulesets for {repo}: "
            f"{error or 'response was not a JSON array'}"
        )
    else:
        for ruleset in ruleset_list:
            if not isinstance(ruleset, dict):
                rulesets.append(ruleset)
                continue
            if "rules" in ruleset:
                rulesets.append(ruleset)
                continue
            ruleset_id = ruleset.get("id")
            if ruleset_id is None:
                errors.append(
                    f"ruleset {ruleset.get('name', '<unnamed>')!r} has no id and "
                    "its detail could not be fetched"
                )
                rulesets.append(ruleset)
                continue
            detail_ok, detail, detail_error = _run_gh_api(
                f"repos/{repo}/rulesets/{ruleset_id}"
            )
            if detail_ok and isinstance(detail, dict):
                rulesets.append(detail)
            else:
                errors.append(
                    f"unable to fetch ruleset {ruleset_id} details: "
                    f"{detail_error or 'response was not a JSON object'}"
                )
                rulesets.append(ruleset)

    summary_inputs = {
        "repo_meta": repo_meta,
        "pvr_meta": pvr_meta,
        "vuln_alerts_enabled": vuln_alerts_enabled,
        "rulesets": rulesets,
    }
    return summary_inputs, errors


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--live",
        action="store_true",
        help="query GitHub through the gh CLI instead of only printing help",
    )
    parser.add_argument(
        "--repo",
        metavar="OWNER/REPO",
        help="repository to inspect in live mode",
    )
    args = parser.parse_args(argv)

    if not args.live:
        parser.print_help()
        return 0
    if not args.repo:
        parser.error("--live requires --repo OWNER/REPO")

    inputs, fetch_errors = _fetch_live_baseline(args.repo)
    errors = fetch_errors + evaluate_github_baseline(
        inputs.get("repo_meta"),
        inputs.get("pvr_meta"),
        inputs.get("vuln_alerts_enabled") is True,
        inputs.get("rulesets"),
    )
    summary = {
        "repo": args.repo,
        "errors": errors,
        "passed": not errors,
        "delete_branch_on_merge": inputs.get("repo_meta", {}).get(
            "delete_branch_on_merge"
        ),
        "private_vulnerability_reporting": inputs.get("pvr_meta", {}).get(
            "enabled"
        ),
        "vulnerability_alerts": inputs.get("vuln_alerts_enabled"),
        "rulesets": inputs.get("rulesets", []),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
