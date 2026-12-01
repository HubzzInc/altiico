import json
import sqlite3
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.audit_curated_identity_bindings import (
    DEFAULT_BUILD_INFO,
    DEFAULT_DATA_DIR,
    DEFAULT_REGISTRY,
    audit_bindings,
    load_collections,
    parse_registry,
)
from scripts.verify_catalog_consistency import verify as verify_consistency


class CyberBrokersIdentitySplitTests(unittest.TestCase):
    def test_cyberbrokers_pfp_and_genesis_mechs_are_distinct_and_consistent(self):
        rows = parse_registry(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
        collections = load_collections(DEFAULT_BUILD_INFO, DEFAULT_DATA_DIR)
        audit = audit_bindings(rows, collections)
        cb_findings = [
            f for f in audit["findings"]
            if "cyberbrokers" in str(f.get("catalogId") or "").lower()
            or "cyberbrokers" in str(f.get("registryName") or "").lower()
            or str(f.get("registryContract") or "").lower() == "0xb286ac8eff9f44e2c377c6770cad5fc78bff9ed6"
        ]
        self.assertEqual(cb_findings, [], f"Expected 0 CyberBrokers identity findings, got {cb_findings}")

        by_id = {c["id"]: c for c in collections}
        self.assertIn("cyberbrokers", by_id)
        self.assertIn("cyberbrokers-genesis-mechs", by_id)

        pfp = by_id["cyberbrokers"]
        self.assertEqual(pfp["contract"].lower(), "0x892848074ddea461a15f337250da3ce55580ca85")
        self.assertNotIn("m.cyberbrokers.com/eth/mech/1", str(pfp.get("sample_metadata_url") or ""))
        self.assertNotIn("mech_1k", str(pfp.get("vrm_url_https") or ""))
        self.assertFalse(bool(pfp.get("ready")))

        mechs = by_id["cyberbrokers-genesis-mechs"]
        self.assertEqual(mechs["contract"].lower(), "0xb286ac8eff9f44e2c377c6770cad5fc78bff9ed6")
        self.assertEqual(mechs.get("sample_metadata_url"), "https://m.cyberbrokers.com/eth/mech/1")
        self.assertEqual(mechs.get("avatar_delivery_status"), "holder_vrm_confirmed")
        self.assertFalse(bool(mechs.get("ready")))
        self.assertEqual(str(mechs.get("vrm_url_https") or ""), "")

        errors = verify_consistency(ROOT / "data/vrm_index.db", ROOT / "static/data", ROOT / "static")
        self.assertEqual(errors, [])

        con = sqlite3.connect(f"file:{ROOT / 'data/vrm_index.db'}?mode=ro", uri=True)
        try:
            ic = con.execute("PRAGMA integrity_check").fetchone()[0]
            self.assertEqual(ic, "ok")
            fk = con.execute("PRAGMA foreign_key_check").fetchall()
            self.assertEqual(fk, [])
        finally:
            con.close()

        vr = subprocess.run(
            [sys.executable, str(ROOT / "scripts/verify_repository.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(vr.returncode, 0, vr.stdout + "\n" + vr.stderr)


if __name__ == "__main__":
    unittest.main()
