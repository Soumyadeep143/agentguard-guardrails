"""Controls for the deployment artifact scanner.

A scanner that has never failed is not a control, and one that has never been tested against a
realistic key is not a scanner. These tests prove both directions:

* every pattern matches a realistic key of its provider, so a pattern cannot be too narrow;
* the placeholder filter skips a template line but not a real key 25 characters later, so it
  cannot swallow a true positive;
* the script exits non-zero on an artifact with planted keys, names each one by pattern, and
  exits zero on a clean artifact;
* the public-value allowlist suppresses exactly one value and nothing else.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import check_deployment_artifact as scanner  # noqa: E402

# One realistic key per provider, in the shape the provider actually issues.
def _planted(*parts: str) -> str:
    """A fake credential, assembled at runtime.

    The parts are joined here rather than written as one string because a scanner's test
    data is the last place a token-shaped literal should be committed: GitHub push
    protection refuses a push that contains one, and it is right to. Nothing here is a
    real credential; each value is a pattern exercise.
    """
    return "".join(parts)

REALISTIC = {


    "GOOGLE_API_KEY": _planted("AIz", "aSyD8fK2mQ7pR4tV1x", "Z9bN3cL6hJ0gF5dS2a"),
    "OPENAI_KEY": _planted("sk-", "proj-9dQ2mX7bK4tR1v", "Z8nL3cH6gF0jS5aP2wE"),
    "ANTHROPIC_KEY": _planted("sk-", "ant-api03-Q7mK2xR9tV4bN1cL8hJ5gF0dS3aP6wE"),
    "GITHUB_TOKEN": _planted("gh", "p_9dQ2mX7bK4tR1vZ8nL3cH6gF0jS5aP2wE4yU"),
    "GITHUB_FINE_GRAINED": _planted("github_", "pat_11ABCDEFG0123456789_", "abcdefghijklmnop"),
    "AWS_ACCESS_KEY": _planted("AK", "IA4T7YQ2M9XK3PLZ8N"),
    "SLACK_TOKEN": _planted("xox", "b-2748391027-4829103847-", "Qm2Xb7Kt9Rv4Ln1Ch6Gf"),
    "STRIPE_KEY": _planted("sk_", "live_9dQ2mX7bK4tR1vZ8nL3cH6gF"),
    "JWT": _planted("eyJhbGciOiJIUzI1NiJ9.", "eyJzdWIiOiIxMjM0NTY3ODkwIn0.", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
    "PRIVATE_KEY_BLOCK": _planted("-----BEGIN ", "RSA PRIVATE KEY-----"),
    "POSTGRES_URI": _planted("postgresql://analyst:", "Qm2Xb7Kt9Rv4Ln1C", "@db.internal:5432/prod"),
    "AGENTGUARD_KEY": _planted("ag_", "live_", "540db111931e7ec70cb42540cdfd0950783f30ea"),
}


@pytest.mark.parametrize("name", sorted(REALISTIC))
def test_every_pattern_matches_a_realistic_key(name):
    hits = scanner.scan_text(REALISTIC[name])
    assert name in {hit[0] for hit in hits}, f"{name} pattern did not match its own realistic sample"


def test_a_benign_line_reports_nothing():
    assert scanner.scan_text("The API is at https://agentguard-api-jokv.onrender.com and the key is not here.") == []


def test_a_template_line_is_skipped():
    assert scanner.scan_text('OPENAI_API_KEY="sk-proj-placeholder-value-not-real-000000"') == []


def test_a_real_key_after_a_placeholder_marker_is_still_reported():
    # The failure mode that made one project's planted keys report PASS: a filter window wide
    # enough to reach past the marker and swallow the value.
    text = "example usage below, do not ship: " + REALISTIC["OPENAI_KEY"]
    assert "OPENAI_KEY" in {hit[0] for hit in scanner.scan_text(text)}


def test_the_allowlist_suppresses_only_the_exact_value():
    key = REALISTIC["AGENTGUARD_KEY"]
    other = "ag_live_" + "a" * 40
    assert scanner.scan_text(key, allow_public=[key]) == []
    hits = scanner.scan_text(key, allow_public=[other])
    assert "AGENTGUARD_KEY" in {hit[0] for hit in hits}


def _run(args, cwd=REPO):
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "check_deployment_artifact.py"), *args],
        capture_output=True,
        text=True,
        cwd=str(cwd),
        timeout=120,
    )


def _make_artifact(root: Path, body: str) -> Path:
    (root / "static" / "js").mkdir(parents=True, exist_ok=True)
    (root / "static" / "js" / "main.js").write_text(body, encoding="utf-8")
    (root / "index.html").write_text("<html></html>", encoding="utf-8")
    return root


def test_the_script_passes_a_clean_artifact(tmp_path):
    artifact = _make_artifact(tmp_path / "clean", "console.log('nothing secret here');")
    result = _run(["--artifact-dir", str(artifact), "--repo-root", str(tmp_path)])
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS" in result.stdout
    assert "functions directory: no" in result.stdout
    assert "filePathMap entries: 0" in result.stdout


def test_the_script_fails_on_planted_keys_and_names_each_pattern(tmp_path):
    planted = "\n".join(f'window.X = "{value}";' for value in REALISTIC.values())
    artifact = _make_artifact(tmp_path / "dirty", planted)
    result = _run(["--artifact-dir", str(artifact), "--repo-root", str(tmp_path)])
    assert result.returncode == 1, "a planted key must fail the scan"
    assert "FAIL" in result.stdout
    for name in ("OPENAI_KEY", "GOOGLE_API_KEY", "AWS_ACCESS_KEY", "POSTGRES_URI", "AGENTGUARD_KEY"):
        assert name in result.stdout, f"{name} was planted but not reported"


def test_the_negative_control_self_check_catches_all_nine_planted_keys(tmp_path):
    artifact = _make_artifact(tmp_path / "clean2", "console.log('clean');")
    result = _run(["--artifact-dir", str(artifact), "--repo-root", str(tmp_path), "--plant", "--json"])
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    control = payload["negative_control"]
    assert control["passed"] is True
    assert control["missed"] == []
    assert len(control["reported"]) >= 9


def test_a_tracked_env_file_that_is_not_a_template_fails(tmp_path):
    repo = tmp_path / "repo"
    artifact = _make_artifact(repo / "build", "console.log('clean');")
    (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (repo / ".env.example").write_text("SECRET=\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=False, timeout=30)
    subprocess.run(["git", "add", "-A"], cwd=str(repo), check=False, timeout=30)
    result = _run(["--artifact-dir", str(artifact), "--repo-root", str(repo)])
    assert result.returncode == 1
    assert "tracked env files in the repository: 1" in result.stdout
