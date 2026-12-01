#!/usr/bin/env python3
"""Reconcile CyberBrokers PFP and Genesis Mechs as distinct catalog identities.

This script is intentionally narrow, deterministic, and idempotent. It repairs
one historical identity contamination in ``data/vrm_index.db``:

* ``cyberbrokers`` is the CyberBrokers PFP collection at
  ``0x892848074ddea461a15f337250da3ce55580ca85``. It must not inherit the
  Genesis Mechs metadata pointer, VRM URL pattern, or reachability result.
* ``cyberbrokers-genesis-mechs`` is the separate CyberBrokers Genesis Mechs
  collection at ``0xb286ac8eff9f44e2c377c6770cad5fc78bff9ed6``. Its metadata
  exposes ``vrm_url``, but the binary endpoint times out, so no public VRM URL
  is manufactured.

The script only writes the two CyberBrokers identities and their identity /
license rows. It does not fetch the network, manufacture URLs, or mutate other
collections.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB = ROOT / "data" / "vrm_index.db"

PFP_ID = "cyberbrokers"
PFP_CONTRACT = "0x892848074ddea461a15f337250da3ce55580ca85"
MECHS_ID = "cyberbrokers-genesis-mechs"
MECHS_CONTRACT = "0xb286ac8eff9f44e2c377c6770cad5fc78bff9ed6"

PFP_UPDATE: dict[str, Any] = {
    "vrm_param": None,
    "vrm_url_pattern": None,
    "vrm_url_https": "",
    "sample_metadata_url": "",
    "vrm_reachable": None,
    "vrm_check_status": "no_url",
    "vrm_check_url": None,
    "ready": 0,
    "readiness_score": 7,
    "avatar_delivery_status": "holder_vrm_confirmed",
    "file_access_mode": "holder_gated",
    "file_access_requires_ownership": 1,
    "tier": "B",
}

MECHS_ROW: dict[str, Any] = {
    "id": MECHS_ID,
    "name": "CyberBrokers Genesis Mechs",
    "tier": "A",
    "chain": "ethereum",
    "contract": MECHS_CONTRACT,
    "opensea_slug": "cyberbrokers-genesis-mechs",
    "vrm_param": "vrm_url",
    "vrm_url_pattern": "m.cyberbrokers.com/eth/mech/{id}/files/mech_1k.0.vrm",
    # The sample metadata exposes a VRM pointer, but the binary endpoint times
    # out unauthenticated. Never manufacture an unvalidated public VRM URL.
    "vrm_url_https": "",
    "sample_metadata_url": "https://m.cyberbrokers.com/eth/mech/1",
    "project_url": "https://cyberbrokers.com",
    "discord_url": "https://discord.gg/cyberbrokers",
    "twitter_username": "CyberBrokers_",
    "license_category": "yellow",
    "vrm_license": "Holder commercial license",
    "commercial_use": "Allow",
    "allowed_user": "ExplicitlyLicensedPerson",
    "redistribution": "unknown",
    "source": "curated",
    "url_status": "alive",
    "chain_namespace": "eip155",
    "chain_reference": "1",
    "vrm_reachable": 0,
    "vrm_check_status": "timeout",
    "vrm_check_url": (
        "https://m.cyberbrokers.com/eth/mech/1/files/mech_1k.0.vrm"
    ),
    "ready": 0,
    "readiness_score": 4,
    "readiness_criteria": (
        '{"vrm_ok": false, "license_ok": true, "identity_ok": true, '
        '"banner_ok": false, "pfp_ok": false, "desc_ok": true, '
        '"social_ok": true, "count_ok": false}'
    ),
    "hubzz_status": "absent",
    "avatar_delivery_status": "holder_vrm_confirmed",
    "file_access_mode": "holder_gated",
    "file_access_requires_ownership": 1,
    "description": (
        "CyberBrokers Genesis Mechs 3D mech collection on Ethereum; metadata "
        "exposes vrm_url while VRM binary delivery times out unauthenticated."
    ),
    "notes": (
        "Separated exact contract "
        "0xb286ac8eff9f44e2c377c6770cad5fc78bff9ed6 from CyberBrokers PFP "
        "0x892848074ddea461a15f337250da3ce55580ca85."
    ),
}

# Deterministic timestamps keep repeated reconciliations byte-for-byte stable.
SOURCE_VERIFIED_AT = "2026-07-20T23:49:35Z"
LICENSE_ASSESSED_AT = "2026-08-10T15:57:04.627964+00:00"
LICENSE_TERMS = {
    "vrm_license": "Holder commercial license",
    "commercial_use": "Allow",
    "allowed_user": "ExplicitlyLicensedPerson",
    "redistribution": "unknown",
    "license_category": "yellow",
}
LICENSE_RAW_TERMS = json.dumps(LICENSE_TERMS, ensure_ascii=False)
LICENSE_EXTERNAL_URLS = '["https://cyberbrokers.com"]'


def _upsert(
    conn: sqlite3.Connection,
    table: str,
    row: dict[str, Any],
    conflict_columns: tuple[str, ...],
) -> None:
    columns = list(row)
    placeholders = ", ".join("?" for _ in columns)
    updates = ", ".join(
        f'"{column}" = excluded."{column}"'
        for column in columns
        if column not in conflict_columns
    )
    quoted_columns = ", ".join(f'"{column}"' for column in columns)
    quoted_conflicts = ", ".join(f'"{column}"' for column in conflict_columns)
    sql = (
        f'INSERT INTO "{table}" ({quoted_columns}) '
        f"VALUES ({placeholders}) "
        f"ON CONFLICT ({quoted_conflicts}) DO UPDATE SET {updates}"
    )
    conn.execute(sql, [row[column] for column in columns])


def reconcile(db_path: Path = DEFAULT_DB) -> dict[str, Any]:
    """Apply the CyberBrokers identity split and return a concise summary."""
    if not db_path.exists():
        raise FileNotFoundError(f"database not found: {db_path}")

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        # Enforce the schema's declared foreign keys for this connection.
        conn.execute("PRAGMA foreign_keys=ON")
        if conn.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise RuntimeError("could not enable SQLite foreign_keys")

        with conn:
            # Repair the PFP identity. The exact contract remains the PFP
            # contract and all Genesis Mech-only evidence is removed.
            assignments = ", ".join(f'"{key}" = ?' for key in PFP_UPDATE)
            conn.execute(
                f'UPDATE collections SET {assignments} WHERE id = ?',
                [PFP_UPDATE[key] for key in PFP_UPDATE] + [PFP_ID],
            )
            if conn.execute(
                "SELECT 1 FROM collections WHERE id = ?", (PFP_ID,)
            ).fetchone() is None:
                raise RuntimeError(f"missing required PFP collection row: {PFP_ID}")

            # Upsert the Genesis Mechs collection.
            _upsert(conn, "collections", MECHS_ROW, ("id",))

            # Primary contract binding.
            _upsert(
                conn,
                "contracts",
                {
                    "collection_id": MECHS_ID,
                    "address": MECHS_CONTRACT,
                    "chain": "ethereum",
                    "token_standard": None,
                    "is_primary": 1,
                },
                ("collection_id", "address"),
            )

            # Primary identity binding plus its OpenSea slug alias.
            _upsert(
                conn,
                "collection_identifiers",
                {
                    "collection_id": MECHS_ID,
                    "namespace": "contract_token",
                    "value": MECHS_CONTRACT,
                    "chain": "ethereum",
                    "contract": MECHS_CONTRACT,
                    "token_id": None,
                    "verified_at": SOURCE_VERIFIED_AT,
                    "resolution_source": "manual",
                    "chain_namespace": "eip155",
                    "chain_reference": "1",
                    "asset_namespace": None,
                },
                ("collection_id", "namespace", "value"),
            )
            _upsert(
                conn,
                "collection_identifiers",
                {
                    "collection_id": MECHS_ID,
                    "namespace": "opensea_slug",
                    "value": "cyberbrokers-genesis-mechs",
                    "chain": "ethereum",
                    "contract": MECHS_CONTRACT,
                    "token_id": None,
                    "verified_at": SOURCE_VERIFIED_AT,
                    "resolution_source": "manual",
                    "chain_namespace": "eip155",
                    "chain_reference": "1",
                    "asset_namespace": None,
                },
                ("collection_id", "namespace", "value"),
            )

            # License dimensions for the Genesis Mechs identity.
            _upsert(
                conn,
                "license_dimensions",
                {
                    "collection_id": MECHS_ID,
                    "raw_collection_terms": LICENSE_RAW_TERMS,
                    "raw_embedded_vrm_meta_json": None,
                    "raw_external_urls": LICENSE_EXTERNAL_URLS,
                    "use_scope": "explicitly_licensed",
                    "commercial_scope": "personal_profit",
                    "credit": None,
                    "redistribute_original": None,
                    "modify": None,
                    "redistribute_modified": None,
                    "corporate_use": None,
                    "terminates_on_transfer": None,
                    "hate_speech_termination": None,
                    "color": "yellow",
                    "reason_codes": "[]",
                    "confidence": "collection",
                    "conflict_flag": 0,
                    "assessed_at": LICENSE_ASSESSED_AT,
                },
                ("collection_id",),
            )

            # Remove the Genesis Mechs metadata pointer from the PFP candidate
            # and narrow the PFP license source to its actual project URL.
            conn.execute(
                "UPDATE opensea_candidates "
                "SET vrm_param = NULL, vrm_url = '', vrm_url_https = '' "
                "WHERE slug = ?",
                (PFP_ID,),
            )
            conn.execute(
                "UPDATE license_dimensions SET raw_external_urls = ? "
                "WHERE collection_id = ?",
                (LICENSE_EXTERNAL_URLS, PFP_ID),
            )

        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        foreign_key_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
        if integrity != "ok":
            raise RuntimeError(f"database integrity check failed: {integrity}")
        if foreign_key_errors:
            raise RuntimeError(f"foreign key check failed: {foreign_key_errors}")

        return {
            "database": str(db_path),
            "pfpCollection": PFP_ID,
            "mechsCollection": MECHS_ID,
            "integrity": integrity,
            "foreignKeyErrors": len(foreign_key_errors),
        }
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    args = parser.parse_args()
    print(json.dumps(reconcile(args.db), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
