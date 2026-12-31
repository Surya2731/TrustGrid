"""CLI for key management operations: list, rotate, rewrap (FND-21).

Usage:
    python -m trustgrid.crypto list
    python -m trustgrid.crypto rotate --purpose secrets
    python -m trustgrid.crypto rewrap
"""

import argparse
import json
import sys

from trustgrid.core.config import get_settings
from trustgrid.crypto.manager import KeyManager, KeyPurpose
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m trustgrid.crypto",
        description="Manage TRUSTGRID encryption keys and live rotation.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="List encryption key metadata (never prints key material)")
    rot = sub.add_parser("rotate", help="Rotate the active DEK and re-encrypt secrets")
    rot.add_argument("--purpose", choices=("secrets", "backups"), default="secrets")
    rot.add_argument("--no-reencrypt", action="store_true")
    sub.add_parser("rewrap", help="Re-wrap all DEKs under the active KEK provider")

    args = parser.parse_args(argv)
    settings = get_settings()
    engine = create_db_engine(settings.db_url)
    factory = make_session_factory(engine)
    manager = KeyManager(settings)
    try:
        with session_scope(factory) as session:
            if args.command == "list":
                keys = manager.list_keys(session)
                print(
                    json.dumps(
                        [
                            {
                                "version": k.version,
                                "purpose": k.purpose,
                                "status": k.status,
                                "provider": k.provider,
                                "kek_ref": k.kek_ref,
                                "created_at": k.created_at.isoformat(),
                                "rotated_at": k.rotated_at.isoformat() if k.rotated_at else None,
                            }
                            for k in keys
                        ],
                        indent=2,
                    )
                )
            elif args.command == "rotate":
                purpose: KeyPurpose = args.purpose
                res = manager.rotate_key(
                    session,
                    purpose,
                    reencrypt=not args.no_reencrypt,
                    actor_email="cli",
                )
                print(
                    json.dumps(
                        {
                            "purpose": res.purpose,
                            "previous_version": res.previous_version,
                            "new_version": res.new_version,
                            "provider": res.provider,
                            "kek_ref": res.kek_ref,
                            "mfa_reencrypted": res.mfa_reencrypted,
                            "collectors_reencrypted": res.collectors_reencrypted,
                            "live_connections_reencrypted": res.live_connections_reencrypted,
                        },
                        indent=2,
                    )
                )
            elif args.command == "rewrap":
                count = manager.rewrap_keys(session)
                print(json.dumps({"keys_rewrapped": count}, indent=2))
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
