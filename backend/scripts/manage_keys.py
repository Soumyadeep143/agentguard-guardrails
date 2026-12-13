"""Create, list and revoke developer API keys.

Only SHA-256 digests go into configuration. The plaintext key is printed once, here,
and is never stored by the service.

    python scripts/manage_keys.py create --label alice --scopes analyze,pipeline
    python scripts/manage_keys.py create --label ci --scopes admin --spec-out /tmp/spec.txt
    python scripts/manage_keys.py list --spec "$AGENTGUARD_API_KEYS"
    python scripts/manage_keys.py revoke --label alice --spec "$AGENTGUARD_API_KEYS"
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.security.api_keys import (  # noqa: E402
    SCOPES,
    ApiKey,
    KeyStore,
    generate_key,
    hash_key,
    parse_key_spec,
    render_spec,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create", help="generate a new key")
    create.add_argument("--label", required=True)
    create.add_argument("--scopes", default="analyze,pipeline,events")
    create.add_argument("--spec", default="", help="existing spec to append to")
    create.add_argument("--spec-out", default="", help="write the updated spec to this file")

    listing = sub.add_parser("list", help="list labels and scopes")
    listing.add_argument("--spec", required=True)

    revoke = sub.add_parser("revoke", help="drop a key by label")
    revoke.add_argument("--label", required=True)
    revoke.add_argument("--spec", required=True)
    revoke.add_argument("--spec-out", default="")

    args = parser.parse_args()

    if args.command == "create":
        scopes = [scope.strip() for scope in args.scopes.split(",") if scope.strip()]
        unknown = [scope for scope in scopes if scope not in SCOPES]
        if unknown:
            print(f"unknown scopes: {unknown}; valid: {sorted(SCOPES)}", file=sys.stderr)
            return 2
        key = generate_key()
        entries = [entry for entry in parse_key_spec(args.spec) if entry.label != args.label]
        entries.append(ApiKey(label=args.label, scopes=set(scopes), digest=hash_key(key)))
        spec = render_spec(entries)
        print(f"key      {key}")
        print(f"label    {args.label}")
        print(f"scopes   {','.join(scopes)}")
        print(f"digest   {hash_key(key)}")
        print(f"spec     {spec}")
        if args.spec_out:
            Path(args.spec_out).write_text(spec)
            print(f"written  {args.spec_out}")
        return 0

    if args.command == "list":
        store = KeyStore(parse_key_spec(args.spec))
        for key in store.public_view():
            print(f"{key['label']:<16} {','.join(key['scopes'])}")
        return 0

    if args.command == "revoke":
        entries = [entry for entry in parse_key_spec(args.spec) if entry.label != args.label]
        spec = render_spec(entries)
        print(f"spec     {spec}")
        if args.spec_out:
            Path(args.spec_out).write_text(spec)
            print(f"written  {args.spec_out}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
