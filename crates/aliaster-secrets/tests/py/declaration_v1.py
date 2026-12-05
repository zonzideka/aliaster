"""Write and read `.aliaster-secrets.json` version 1.

Stdout is JSON and never includes secret bytes. The keychain account is
``<store_id>/<name>`` with service ``aliaster``, matching Python.
"""

import hashlib
import json
import os
import sys
from pathlib import Path

from aliaster.secret_store import (
    Declaration,
    MigratedSource,
    PendingMigration,
    keychain_username,
    load_declaration,
    save_declaration,
    workspace_identity_digest,
)

FAKE_SECRET = b"fixture-secret-value"
STORE_ID = "ab" * 16


def write_private(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    os.chmod(path, 0o600)


def init_keychain(workspace: Path) -> None:
    workspace.mkdir(parents=True, exist_ok=True)
    os.chmod(workspace, 0o700)
    migrated = MigratedSource(
        recorded_key="SIMPLELOGIN_API_KEY_FILE",
        path="file:simplelogin",
        sha256=hashlib.sha256(FAKE_SECRET).hexdigest(),
    )
    declaration = Declaration(
        workspace=workspace.resolve(),
        backend="keychain",
        store_id=STORE_ID,
        managed=("gmail-oauth-token", "simplelogin-api-key"),
        migrated_from={"simplelogin-api-key": migrated},
        pending=None,
        created_for_realpath_sha256=workspace_identity_digest(workspace),
    )
    save_declaration(declaration)
    write_private(workspace / "keychain-bytes", FAKE_SECRET)
    print(
        json.dumps(
            {
                "account": keychain_username(STORE_ID, "simplelogin-api-key"),
                "realpath_sha256": workspace_identity_digest(workspace),
                "secret_file": "keychain-bytes",
                "secret_sha256": hashlib.sha256(FAKE_SECRET).hexdigest(),
                "service": "aliaster",
                "store_id": STORE_ID,
            },
            sort_keys=True,
        )
    )


def init_pending(workspace: Path) -> None:
    workspace.mkdir(parents=True, exist_ok=True)
    os.chmod(workspace, 0o700)
    pending = PendingMigration(
        to="keychain",
        store_id=STORE_ID,
        prior_backend="K",
        sources={
            "simplelogin-api-key": MigratedSource(
                recorded_key="SIMPLELOGIN_API_KEY_FILE",
                path="file:simplelogin",
                sha256="a" * 64,
            )
        },
    )
    declaration = Declaration(
        workspace=workspace.resolve(),
        backend="file",
        store_id=None,
        managed=("simplelogin-api-key",),
        migrated_from={},
        pending=pending,
        created_for_realpath_sha256=workspace_identity_digest(workspace),
    )
    save_declaration(declaration)
    print(json.dumps({"ok": True}, sort_keys=True))


def inspect(workspace: Path) -> None:
    declaration = load_declaration(workspace)
    payload = declaration.to_payload()
    payload["is_keychain_read"] = declaration.is_keychain_read
    payload["realpath_sha256"] = workspace_identity_digest(workspace)
    print(json.dumps(payload, sort_keys=True))


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(2)
    command, raw = sys.argv[1], Path(sys.argv[2])
    if command == "init-keychain":
        init_keychain(raw)
    elif command == "init-pending":
        init_pending(raw)
    elif command == "inspect":
        inspect(raw)
    else:
        raise SystemExit(2)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        sys.stderr.write("declaration_v1_failed\n")
        sys.exit(1)
