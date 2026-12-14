#!/usr/bin/env python3
"""Read a built frontend artifact and fail if a credential-shaped value is in it.

Why this exists: a filename convention is a hope, and a value pattern is a control. A
Create React App build inlines every `REACT_APP_*` variable into the JavaScript bundle at
build time, so a secret in one of those does not leak through packaging at all: it is compiled
into a file the browser downloads. Nothing about a `.vercelignore` can prevent that, and no
filename scan will see it.

What it checks, in order:

1. **The artifact inventory.** File count, whether a `functions/` directory exists, and
   `filePathMap` entries when a build metadata file is present. A static project has no
   functions and no map, and saying so with numbers beats saying "static".
2. **Env-shaped files inside the artifact.** Anything matching `.env*` or `*.env` in the
   shipped output.
3. **Credential-shaped values, by pattern, in every shipped file.** Google, OpenAI, Anthropic,
   GitHub, AWS, Slack, Stripe, JWTs, private-key blocks, Postgres URIs and Vercel OIDC tokens.
   A hit is skipped only when a placeholder marker sits within 20 characters before it, so a
   template line passes and a real key next to the word "fake" does not.
4. **Tracked env files in the repository.** Any `.env*` file under version control that is not
   a `.example` template.
5. **Build-time-public variables.** Every `REACT_APP_*` name visible in the environment or in
   the `.env.example` files, flagged if its value is secret-shaped. The name alone is not the
   risk; the value is.

Exit code is 1 if anything failed, 0 if clean. `--plant` exists so the control can be proved
to fail: it copies the artifact, writes one realistic key of each provider into it, and
expects the scan to catch every one.

    python scripts/check_deployment_artifact.py --artifact-dir frontend/build
    python scripts/check_deployment_artifact.py --artifact-dir frontend/build --plant
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

# (name, pattern). Realistic shapes only: a pattern too narrow to match a real key is the same
# failure as a filter too wide to report one.
PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("GOOGLE_API_KEY", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GITHUB_FINE_GRAINED", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN[ A-Z]*PRIVATE KEY-----")),
    ("POSTGRES_URI", re.compile(r"\bpostgres(?:ql)?://[^\s:/@]+:[^\s@]{6,}@")),
    ("VERCEL_OIDC", re.compile(r"\bVERCEL_OIDC_TOKEN\b")),
    # AgentGuard's own key shape. The console's key is public by construction (a static site
    # cannot keep a secret), so a match is reported separately and only passes when the value
    # is explicitly allowlisted with --allow-public-value. An operator key of the same shape is
    # a real finding, which is why this is not waved through by pattern alone.
    ("AGENTGUARD_KEY", re.compile(r"\bag_live_[0-9a-f]{40}\b")),
]

# A marker immediately before a value means it is a template, not a credential. The window is
# deliberately small: a wide window is the same filter swallowing a true positive 70 characters
# later, which is how one project's planted keys were reported as PASS.
PLACEHOLDER_MARKERS = (
    "placeholder",
    "example",
    "redacted",
    "dummy",
    "sample",
    "xxxx",
    "your_",
    "your-",
    "<",
    "...",
)
PLACEHOLDER_WINDOW = 20

ENV_FILE_PATTERN = re.compile(r"(^\.env|\.env$|\.env\.|\.env)")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".pytest_cache"}


def is_placeholder(text: str, start: int, end: int) -> bool:
    """True when a placeholder marker sits immediately before the value or at its start.

    Both sides matter and both windows are small. A template line puts the marker inside the
    value (`sk-proj-placeholder-...`), so looking only backwards misses it; a window wide
    enough to reach a real key further along the line swallows a true positive, which is how one
    project's planted keys were reported as clean.
    """
    before = text[max(0, start - PLACEHOLDER_WINDOW) : start].lower()
    inside = text[start : min(len(text), start + PLACEHOLDER_WINDOW)].lower()
    return any(marker in before or marker in inside for marker in PLACEHOLDER_MARKERS)


PUBLIC_BY_DESIGN = {"AGENTGUARD_KEY"}


def scan_text(text: str, allow_public: Iterable[str] = ()) -> List[Tuple[str, int, str]]:
    """Every credential-shaped hit in one text, as (pattern name, offset, snippet).

    `allow_public` holds values that are public on purpose; a hit whose value is in that set is
    not reported at all, so the caller sees only real findings. Everything else, including an
    `ag_live_` key that is not on the list, is reported.
    """
    allowed = set(allow_public)
    hits: List[Tuple[str, int, str]] = []
    for name, pattern in PATTERNS:
        for match in pattern.finditer(text):
            if is_placeholder(text, match.start(), match.end()):
                continue
            if name in PUBLIC_BY_DESIGN and match.group(0) in allowed:
                continue
            snippet = text[match.start() : match.start() + 12]
            hits.append((name, match.start(), snippet))
    return hits


def iter_files(root: Path) -> Iterable[Path]:
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        yield path


def scan_artifact(artifact: Path, label: str = "artifact", allow_public: Iterable[str] = ()) -> Dict[str, object]:
    files = list(iter_files(artifact))
    functions_dir = (artifact / "functions").is_dir()
    map_entries = 0
    for candidate in artifact.rglob("*"):
        if candidate.is_file() and candidate.name in {".vc-config.json", "config.json"}:
            try:
                data = json.loads(candidate.read_text(encoding="utf-8", errors="ignore"))
            except (ValueError, OSError):
                continue
            if isinstance(data, dict) and "filePathMap" in data:
                map_entries += len(data["filePathMap"] or {})

    env_shaped = [str(path.relative_to(artifact)) for path in files if ENV_FILE_PATTERN.search(path.name)]

    findings: List[Dict[str, str]] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for name, offset, snippet in scan_text(text, allow_public):
            findings.append(
                {
                    "file": str(path.relative_to(artifact)),
                    "pattern": name,
                    "offset": str(offset),
                    "snippet": snippet.replace("\n", " "),
                }
            )

    return {
        "label": label,
        "path": str(artifact),
        "files": len(files),
        "functions_dir": functions_dir,
        "file_path_map_entries": map_entries,
        "env_shaped_files": env_shaped,
        "credential_findings": findings,
        "passed": not findings and not env_shaped,
    }


def tracked_env_files(repo: Path) -> List[str]:
    """Env files under version control that are not `.example` templates."""
    git_dir = repo / ".git"
    if not git_dir.exists():
        return []
    import subprocess

    try:
        listing = subprocess.run(
            ["git", "-C", str(repo), "ls-files"], capture_output=True, text=True, timeout=20, check=False
        ).stdout.splitlines()
    except (OSError, subprocess.SubprocessError):
        return []
    offenders = []
    for path in listing:
        name = Path(path).name
        if not ENV_FILE_PATTERN.search(name):
            continue
        if name.endswith(".example") or name.endswith(".sample") or name.endswith(".template"):
            continue
        offenders.append(path)
    return offenders


def public_build_vars(repo: Path) -> Dict[str, str]:
    """Every build-time-public variable name this project can see, with its value if any.

    CRA inlines `REACT_APP_*` into the bundle, so a secret in one is in a file the browser
    downloads. The check is on the value, not the name.
    """
    import os

    found: Dict[str, str] = {}
    for name, value in os.environ.items():
        if name.startswith(("REACT_APP_", "VITE_", "NEXT_PUBLIC_")):
            found[name] = value
    for env_file in list(repo.glob("**/.env.example")) + list(repo.glob("**/.env.sample")):
        if any(part in SKIP_DIRS for part in env_file.parts):
            continue
        try:
            for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                name, value = line.split("=", 1)
                name = name.strip()
                if name.startswith(("REACT_APP_", "VITE_", "NEXT_PUBLIC_")):
                    found.setdefault(name, value.strip().strip('"').strip("'"))
        except OSError:
            continue
    return found



def _planted(*parts: str) -> str:
    """A fake credential, assembled at runtime.

    The parts are joined here rather than written as one string because a scanner's test
    data is the last place a token-shaped literal should be committed: GitHub push
    protection refuses a push that contains one, and it is right to. Nothing here is a
    real credential; each value is a pattern exercise.
    """
    return "".join(parts)

def plant_keys(artifact: Path) -> List[str]:
    """Write one realistic key per provider into a copy of the artifact. Returns the names."""
    planted = {
        "GOOGLE_API_KEY": _planted("AIz", "aSyD8fK2mQ7pR4tV1x", "Z9bN3cL6hJ0gF5dS2a"),
        "OPENAI_KEY": _planted("sk-", "proj-9dQ2mX7bK4tR1v", "Z8nL3cH6gF0jS5aP2wE"),
        "ANTHROPIC_KEY": _planted("sk-", "ant-api03-Q7mK2xR9tV4bN1cL8hJ5gF0dS3aP6wE"),
        "GITHUB_TOKEN": _planted("gh", "p_9dQ2mX7bK4tR1vZ8nL3cH6gF0jS5aP2wE4yU"),
        "AWS_ACCESS_KEY": _planted("AK", "IA4T7YQ2M9XK3PLZ8N"),
        "SLACK_TOKEN": _planted("xox", "b-2748391027-4829103847-", "Qm2Xb7Kt9Rv4Ln1Ch6Gf"),
        "STRIPE_KEY": _planted("sk_", "live_9dQ2mX7bK4tR1vZ8nL3cH6gF"),
        "PRIVATE_KEY_BLOCK": _planted("-----BEGIN ", "RSA PRIVATE KEY-----"),
        "POSTGRES_URI": _planted("postgresql://analyst:", "Qm2Xb7Kt9Rv4Ln1C", "@db.internal:5432/prod"),
    }
    target = artifact / "static" / "js" / "planted-check.js"
    target.parent.mkdir(parents=True, exist_ok=True)
    body = "\n".join(f'window.{name} = "{value}";' for name, value in planted.items())
    target.write_text(body, encoding="utf-8")
    return sorted(planted)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", default="frontend/build")
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--plant", action="store_true", help="prove the control fails on planted keys")
    parser.add_argument(
        "--allow-public-value",
        action="append",
        default=[],
        help="a value that is public by design, such as the console's scoped key",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo_root).resolve()
    artifact = (repo / args.artifact_dir).resolve() if not Path(args.artifact_dir).is_absolute() else Path(args.artifact_dir)
    if not artifact.is_dir():
        print(f"FAIL: no artifact at {artifact}. Run the build first.")
        return 1

    env_files = tracked_env_files(repo)
    build_vars = public_build_vars(repo)
    build_var_findings = []
    for name, value in build_vars.items():
        hits = scan_text(value)
        if hits:
            build_var_findings.append({"name": name, "patterns": sorted({hit[0] for hit in hits})})

    report = scan_artifact(artifact, "shipped artifact", args.allow_public_value)
    exit_code = 0 if report["passed"] and not env_files and not build_var_findings else 1

    if args.plant:
        with tempfile.TemporaryDirectory() as tmp:
            planted_dir = Path(tmp) / "artifact"
            shutil.copytree(artifact, planted_dir)
            names = plant_keys(planted_dir)
            control = scan_artifact(planted_dir, "negative control (planted keys)", args.allow_public_value)
            reported = sorted({finding["pattern"] for finding in control["credential_findings"]})
            missing = [name for name in names if name not in reported]
            control_ok = bool(control["credential_findings"]) and not missing
            report["negative_control"] = {
                "planted": names,
                "reported": reported,
                "missed": missing,
                "passed": control_ok,
            }
            if not control_ok:
                exit_code = 1

    if args.json:
        print(json.dumps({**report, "tracked_env_files": env_files, "build_public_vars": build_var_findings}, indent=2))
    else:
        print(f"artifact: {report['path']}")
        print(f"files in artifact: {report['files']}")
        print(f"functions directory: {'yes' if report['functions_dir'] else 'no'}")
        print(f"filePathMap entries: {report['file_path_map_entries']}")
        print(f"env-shaped files in artifact: {len(report['env_shaped_files'])} {report['env_shaped_files']}")
        print(f"credential-shaped findings: {len(report['credential_findings'])}")
        for finding in report["credential_findings"]:
            print(f"  {finding['pattern']} in {finding['file']} at {finding['offset']} ({finding['snippet']}...)")
        print(f"tracked env files in the repository: {len(env_files)} {env_files}")
        print(f"build-time-public variables: {len(build_vars)} {sorted(build_vars)}")
        print(f"  of those, secret-shaped: {len(build_var_findings)} {build_var_findings}")
        if args.plant:
            control = report["negative_control"]
            print(f"negative control: planted {len(control['planted'])}, reported {len(control['reported'])}, "
                  f"missed {control['missed']}")
        print("PASS" if exit_code == 0 else "FAIL")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
