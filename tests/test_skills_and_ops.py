"""Tests for the 200-skill library, exporter, init, doctor, atomic store backups, and read-only MCP."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ombh import cli
from ombh.ai.prompts import (
    REQUIRED_SKILL_SECTIONS,
    SUPPORTED_EXPORT_TARGETS,
    export_skills,
    generate_catalog_markdown,
    get_skill,
    list_skills,
    route_skills,
    validate_skills,
)
from ombh.mcp import ALLOWED_TOOL_NAMES, dispatch_tool, handle_rpc_request
from ombh.models import Finding
from ombh.store import FindingsStore


class SkillCatalogTests(unittest.TestCase):
    def test_200_skills_valid_and_unique(self):
        result = validate_skills()
        self.assertTrue(result["ok"], f"Skill validation errors: {result['errors'][:10]}")
        self.assertEqual(result["count"], 200)
        self.assertEqual(len(result["domains"]), 20)
        for dom, count in result["domains"].items():
            self.assertEqual(count, 10, f"Domain {dom} expected 10 skills, got {count}")

    def test_list_get_and_route_skills(self):
        web_skills = list_skills(domain="web")
        self.assertEqual(len(web_skills), 10)
        skill = get_skill("web-sql-query-safety")
        self.assertEqual(skill.domain, "web")
        for section in REQUIRED_SKILL_SECTIONS:
            self.assertIn(section, skill.body)
        matches = route_skills("sql query safety parameterization", limit=3)
        self.assertTrue(any(m.name == "web-sql-query-safety" for m in matches))

    def test_export_skills_all_targets_and_catalog(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "exported"
            res = export_skills(out, target="all")
            self.assertTrue(res["ok"])
            self.assertEqual(res["skills"], 200)
            self.assertEqual(res["files_written"], 200 * len(SUPPORTED_EXPORT_TARGETS))
            sample = out / "claude" / "skills" / "ombh-scope-design" / "SKILL.md"
            self.assertTrue(sample.exists())
            md = generate_catalog_markdown()
            self.assertIn("Total structured defensive AppSec skills: **200**", md)


class OpsAndReliabilityTests(unittest.TestCase):
    def test_init_safe_defaults_and_overwrite_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "eng1"
            self.assertEqual(cli.main(["init", str(dest)]), 0)
            scope = json.loads((dest / "scope.json").read_text(encoding="utf-8"))
            self.assertFalse(scope["authorized"])
            self.assertEqual(scope["authorization_note"], "")
            self.assertEqual(cli.main(["init", str(dest)]), 2)
            self.assertEqual(cli.main(["init", str(dest), "--force"]), 0)

    def test_doctor_passes_locally(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(cli.main(["doctor", "--out-dir", tmp]), 0)

    def test_store_atomic_backup_and_clusters(self):
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "findings.json"
            store = FindingsStore(store_path)
            store.add(Finding(bug_class="headers.csp", severity="low", title="Missing CSP", url="https://example.com/a", method="GET", cwe="CWE-693"))
            store.add(Finding(bug_class="headers.csp", severity="low", title="Missing CSP 2", url="https://example.com/a?x=1", method="GET", cwe="CWE-693"))
            store.save()
            store.save(create_backup=True)
            backups = list((Path(tmp) / "backups").glob("findings-*.json"))
            self.assertEqual(len(backups), 1)
            clusters = store.cluster_duplicates()
            self.assertEqual(len(clusters), 1)


class ReadOnlyMcpTests(unittest.TestCase):
    def test_mcp_rpc_and_allowlist(self):
        init_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "omnibughunter-readonly-mcp")
        tools_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertEqual(names, set(ALLOWED_TOOL_NAMES))
        with self.assertRaises(ValueError):
            dispatch_tool("exec_shell", {"cmd": "ls"})
        res = dispatch_tool("list_skills", {"domain": "ai"})
        self.assertEqual(res["count"], 10)


if __name__ == "__main__":
    unittest.main()
