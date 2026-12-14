"""Repository hygiene: what must never be committable.

This exists because of a near miss on a sibling project. `vercel link` writes a root
`.env.local` holding a VERCEL_OIDC_TOKEN and `vercel pull` writes
`.vercel/.env.production.local`; a `git add -A` swept both into a local commit along
with the whole `.vercel/output` build artifact. It was caught before pushing.

A `.gitignore` rule is cheap and a rewritten published history is not, so the rules are
asserted here rather than trusted. Each test fails if a rule is removed.
"""

import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]

# Paths that must never be stageable: CLI state, and env files in every shape.
MUST_BE_IGNORED = [
    ".vercel",
    ".vercel/",
    ".vercel/project.json",
    ".vercel/output",
    ".vercel/.env.production.local",
    ".env",
    ".env.local",
    ".env.production",
    ".env.production.local",
    "frontend/.env.local",
]

# Templates are the one env shape that belongs in the repository.
MUST_BE_TRACKED = ["backend/.env.example", "frontend/.env.example"]


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=REPO, capture_output=True, text=True, check=False
    ).stdout


def test_the_gitignore_covers_cli_state_and_every_env_shape():
    for path in MUST_BE_IGNORED:
        result = subprocess.run(
            ["git", "check-ignore", "-q", path], cwd=REPO, capture_output=True
        )
        assert result.returncode == 0, f"{path} is not ignored; a `git add -A` would stage it"


def test_the_env_templates_are_still_tracked():
    tracked = set(git("ls-files").splitlines())
    for path in MUST_BE_TRACKED:
        assert path in tracked, f"{path} is no longer tracked; contributors lose the variable list"


def test_no_tracked_file_is_an_env_file_except_a_template():
    """A tracked env file is a secret in the repository until proven otherwise."""
    for path in git("ls-files").splitlines():
        name = Path(path).name
        if name.startswith(".env") and name != ".env.example":
            pytest.fail(f"tracked env file: {path}")


def test_no_vercel_state_is_tracked():
    for path in git("ls-files").splitlines():
        assert not path.startswith(".vercel/"), f"tracked Vercel CLI state: {path}"


def test_no_vercel_or_env_file_ever_reached_any_ref():
    """History, not just the working tree: a file added and later deleted is still published."""
    added = git("log", "--all", "--diff-filter=A", "--name-only", "--pretty=format:").splitlines()
    offenders = [
        path
        for path in set(added)
        if path
        and (path.startswith(".vercel/") or Path(path).name == ".vercel")
        or (Path(path).name.startswith(".env") and Path(path).name != ".env.example")
    ]
    assert offenders == [], f"these paths were added in some commit: {sorted(offenders)}"
