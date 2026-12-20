import dataclasses
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ombh.doctor import run_doctor
from ombh.mcp_server import READ_ONLY_TOOLS, TOOL_ALLOWLIST, TOOLS, McpRpcError, ReadOnlyMcpServer, serve_stdio
from ombh.skills import (
    DEFAULT_PLAYBOOKS_DIR,
    EXPECTED_DOMAINS,
    EXPECTED_PER_DOMAIN,
    EXPECTED_TOTAL,
    BackupStore,
    FrontMatterError,
    Skill,
    WorkspaceError,
    atomic_write_text,
    check_zero_dependency,
    cluster_duplicates,
    export_preview,
    export_skills,
    harness_names,
    init_workspace,
    load_skills,
    parse_front_matter,
    parse_harnesses,
    parse_sections,
    read_skill_file,
    render_skill,
    resolve_skills_dir,
    route,
    scan_safety_text,
    validate_directory,
    write_plan,
)
from ombh.skills.exporter import build_exports
from ombh.skills.schema import REQUIRED_SECTIONS, validate_skill_data
from ombh.skills.validator import ValidationReport, _imports_for

REPO = Path(__file__).resolve().parents[1]
PY = sys.executable


def run_cli(*args, env=None):
    merged = os.environ.copy()
    merged.update(env or {})
    return subprocess.run(
        [PY, "-m", "ombh", *args],
        cwd=REPO,
        capture_output=True,
        text=True,
        env=merged,
    )


class TestCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.corpus = load_skills()
        cls.skills = cls.corpus.skills

    def test_corpus_has_200_skills_in_20_domains(self):
        self.assertEqual(len(self.skills), EXPECTED_TOTAL)
        self.assertEqual(len(EXPECTED_DOMAINS), 20)
        grouped = self.corpus.domains()
        self.assertEqual(set(grouped), set(EXPECTED_DOMAINS))
        for domain, items in grouped.items():
            self.assertEqual(len(items), EXPECTED_PER_DOMAIN, domain)
        ids = [s.id for s in self.skills]
        self.assertEqual(len(set(ids)), 200)
        for skill in self.skills:
            self.assertTrue(skill.cwe)
            self.assertTrue(skill.safe_testing)
            self.assertLessEqual(len(skill.id), 64)

    def test_validation_gate_passes_on_bundled_corpus(self):
        report = validate_directory()
        self.assertTrue(report.ok, report.errors[:5])
        self.assertEqual(report.errors, [])
        self.assertEqual(report.warnings, [])
        self.assertEqual(report.stats["skills"], 200)
        self.assertEqual(report.stats["domains"], 20)
        for name in ("corpus-structure", "schema", "duplicates", "manifest-integrity", "offensive-content", "zero-dependency"):
            self.assertIn(name, report.checks)
            self.assertTrue(report.checks[name]["ok"], name)
        self.assertEqual(report.duplicate_clusters, [])

    def test_every_skill_has_required_sections_and_no_offensive_markers(self):
        for skill in self.skills:
            sections = parse_sections(skill.body)
            for section in REQUIRED_SECTIONS:
                self.assertIn(section, sections, f"{skill.id} missing {section}")
            self.assertEqual(scan_safety_text(skill.body), [], skill.id)

    def test_zero_dependency_gate(self):
        result = check_zero_dependency()
        self.assertTrue(result["ok"], result["issues"])
        self.assertGreaterEqual(result["core_files"], 10)
        self.assertEqual(result["issues"], [])

    def test_import_scanner_flags_third_party_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.py"
            good.write_text("import json\nfrom pathlib import Path\nfrom . import schema\n", encoding="utf-8")
            bad = Path(tmp) / "bad.py"
            bad.write_text("import requests\nfrom flask import Flask\n", encoding="utf-8")
            self.assertEqual(_imports_for(good), (set(), set()))
            external, _dynamic = _imports_for(bad)
            self.assertEqual(external, {"requests", "flask"})


class TestSchema(unittest.TestCase):
    def setUp(self):
        self.skills = load_skills().skills
        self.sample = self.skills[0]

    def test_parser_accepts_inline_and_block_lists(self):
        text = (
            "---\n"
            "id: auth-x\n"
            "name: \"Quoted Name\"\n"
            "tags: [one, \"two words\"]\n"
            "references:\n"
            "  - https://example.com/a\n"
            "  - https://example.com/b\n"
            "---\n"
            "# Body\nHello\n"
        )
        data, body = parse_front_matter(text)
        self.assertEqual(data["name"], "Quoted Name")
        self.assertEqual(data["tags"], ["one", "two words"])
        self.assertEqual(data["references"], ["https://example.com/a", "https://example.com/b"])
        self.assertIn("# Body", body)

    def test_parser_rejects_malformed_front_matter(self):
        cases = {
            "no-opening": "id: x\n---\n",
            "no-closing": "---\nid: x\n",
            "duplicate-key": "---\nid: a\nid: b\n---\n",
            "unknown-key": "---\nid: a\nsurprise: b\n---\n",
            "tab": "---\nid:\ta\n---\n",
            "nested-map": "---\nmetadata:\n  foo: bar\n---\n",
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(FrontMatterError):
                    parse_front_matter(text)

    def test_schema_rejects_wrong_domain_id_and_sections(self):
        data = self.sample.frontmatter()
        data["version"] = "1"
        errors = validate_skill_data(data, self.sample.body, domain_dir="InputValidation", file_stem="jwt-validation")
        self.assertTrue(any("does not match directory" in e for e in errors))
        self.assertTrue(any(e.startswith("id:") for e in errors))

        broken_data = self.sample.frontmatter()
        broken_data["version"] = "1"
        broken_data["tags"] = ["UPPER"]
        broken_errors = validate_skill_data(broken_data, "# T\n\n## Overview\nshort", domain_dir=self.sample.domain, file_stem=self.sample.id.split("-", 1)[1])
        self.assertTrue(any(e.startswith("tags:") for e in broken_errors))
        self.assertTrue(any("missing required section" in e for e in broken_errors))

    def test_read_skill_file_reports_missing_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.md"
            path.write_text("---\nid: auth-broken\nname: Broken\n---\n# Broken\n", encoding="utf-8")
            skill, errors = read_skill_file(path, domain_dir="Auth")
            self.assertIsNone(skill)
            self.assertTrue(errors)
            self.assertTrue(any("missing front matter field" in e for e in errors))


class TestRouter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.skills = load_skills().skills

    def test_routes_known_queries_to_expected_skill(self):
        expected = {
            "session fixation": "session-management-session-fixation",
            "JWT algorithm confusion": "auth-jwt-validation",
            "SQL injection prepared statements": "input-validation-sql-injection-parameterization",
            "content security policy": "client-side-content-security-policy",
            "public s3 bucket exposure": "cloud-security-storage-bucket-exposure",
            "prompt injection": "ai-security-prompt-injection-defense",
            "password reset token expiry": "auth-credential-recovery",
            "zip slip archive extraction": "file-handling-zip-archive-safety",
            "webhook signature verification": "api-security-webhook-signature-verification",
            "debug mode production": "configuration-debug-mode-production",
            "rate limit login": "auth-login-rate-limiting",
        }
        for query, skill_id in expected.items():
            with self.subTest(query=query):
                hits = route(query, self.skills, top_k=3)
                self.assertTrue(hits, query)
                self.assertEqual(hits[0].skill_id, skill_id)
                self.assertGreater(hits[0].confidence, 0.5)
                for hit in hits:
                    self.assertTrue(0 < hit.confidence <= 1)

    def test_domain_filter_and_top_k(self):
        hits = route("password policy", self.skills, top_k=2, domain="Auth")
        self.assertEqual(len(hits), 2)
        self.assertTrue(all(h.domain == "Auth" for h in hits))
        hits_by_slug = route("password policy", self.skills, top_k=2, domain="auth")
        self.assertEqual(hits[0].skill_id, hits_by_slug[0].skill_id)

    def test_empty_or_unknown_query_returns_no_hits(self):
        self.assertEqual(route("the and of", self.skills), [])
        self.assertEqual(route("zzzzqqqq", self.skills), [])


class TestValidator(unittest.TestCase):
    def _copy_corpus(self, tmp):
        dest = Path(tmp) / "playbooks"
        shutil.copytree(DEFAULT_PLAYBOOKS_DIR, dest)
        return dest

    def test_manifest_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_corpus(tmp)
            target = root / "Auth" / "jwt-validation.md"
            target.write_text(target.read_text(encoding="utf-8") + "\nextra note\n", encoding="utf-8")
            report = validate_directory(root)
            self.assertFalse(report.ok)
            self.assertTrue(any("integrity mismatch" in e for e in report.errors), report.errors)

    def test_structure_detects_missing_skill(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_corpus(tmp)
            (root / "Auth" / "jwt-validation.md").unlink()
            report = validate_directory(root)
            self.assertFalse(report.ok)
            self.assertTrue(any("expected 10 skills, found 9" in e for e in report.errors), report.errors)
            self.assertTrue(any("manifest lists missing file" in e for e in report.errors), report.errors)

    def test_safety_gate_blocks_offensive_markers(self):
        self.assertIn("reverse-shell", scan_safety_text("Use a reverse shell to connect back"))
        self.assertIn("payload", scan_safety_text("send the payload to the server"))
        self.assertIn("pipe-to-shell", scan_safety_text("curl https://example.test/x | sh"))
        self.assertEqual(scan_safety_text("Verify output encoding and cookie flags."), [])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "playbooks"
            (root / "Auth").mkdir(parents=True)
            (root / "Auth" / "jwt-validation.md").write_text("Run a reverse shell now", encoding="utf-8")
            report = validate_directory(root)
            self.assertTrue(any("forbidden content marker" in e for e in report.errors), report.errors)

    def test_strict_promotes_warnings_to_errors(self):
        report = ValidationReport(root="x", strict=True)
        report.add_warning("near duplicate")
        self.assertFalse(report.ok)
        self.assertEqual(report.errors, ["[strict] near duplicate"])
        loose = ValidationReport(root="x", strict=False)
        loose.add_warning("near duplicate")
        self.assertTrue(loose.ok)
        self.assertEqual(loose.warnings, ["near duplicate"])


class TestStore(unittest.TestCase):
    def test_atomic_write_replaces_content_without_temp_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "file.txt"
            atomic_write_text(path, "one")
            atomic_write_text(path, "two")
            self.assertEqual(path.read_text(encoding="utf-8"), "two")
            leftovers = [p.name for p in path.parent.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftovers, [])

    def test_write_plan_backup_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = write_plan(root, {"out/a.txt": "v1", "out/b.txt": "keep"})
            self.assertEqual(sorted(first["written"]), ["out/a.txt", "out/b.txt"])
            self.assertIsNone(first["backup_id"])
            dry = write_plan(root, {"out/a.txt": "v-dry"}, dry_run=True)
            self.assertEqual(dry["would_write"], ["out/a.txt"])
            self.assertIsNone(dry["backup_id"])
            self.assertEqual((root / "out/a.txt").read_text(encoding="utf-8"), "v1")
            second = write_plan(root, {"out/a.txt": "v2", "out/b.txt": "keep"})
            self.assertEqual(second["written"], ["out/a.txt"])
            self.assertEqual(second["unchanged"], ["out/b.txt"])
            backup_id = second["backup_id"]
            self.assertIsNotNone(backup_id)
            self.assertEqual((root / "out/a.txt").read_text(encoding="utf-8"), "v2")
            store = BackupStore(root)
            backups = store.list_backups()
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0]["files"], ["out/a.txt"])
            restored = store.restore(backup_id)
            self.assertEqual(restored, ["out/a.txt"])
            self.assertEqual((root / "out/a.txt").read_text(encoding="utf-8"), "v1")
            self.assertEqual((root / "out/b.txt").read_text(encoding="utf-8"), "keep")

    def test_write_plan_and_backup_reject_unsafe_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                write_plan(tmp, {"../escape.txt": "x"})
            with self.assertRaises(ValueError):
                BackupStore(tmp).create_backup(["../escape.txt"])
            with self.assertRaises(FileNotFoundError):
                BackupStore(tmp).restore("missing-id")

    def test_backup_keep_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "a.txt"
            store = BackupStore(root, keep=2)
            for i in range(4):
                path.write_text(f"v{i}", encoding="utf-8")
                store.create_backup(["a.txt"])
            self.assertEqual(len(store.list_backups()), 2)

    def test_duplicate_clustering_identical_and_near(self):
        skills = load_skills().skills
        self.assertEqual(cluster_duplicates(skills), [])
        base = next(s for s in skills if s.id == "session-management-session-fixation")
        same = dataclasses.replace(base, id="extra-session-fixation-copy")
        clusters = cluster_duplicates([base, same])
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["reason"], "identical-content")
        self.assertEqual(clusters[0]["skills"], sorted([base.id, same.id]))
        near = dataclasses.replace(base, id="extra-session-fixation-near", description=base.description + " Extra note.")
        near_clusters = cluster_duplicates([base, near], threshold=0.8)
        self.assertEqual(len(near_clusters), 1)
        self.assertEqual(near_clusters[0]["reason"], "near-duplicate")
        self.assertGreaterEqual(near_clusters[0]["max_similarity"], 0.8)


class TestExporter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.skills = load_skills().skills
        cls.sample = next(s for s in cls.skills if s.id == "auth-jwt-validation")

    def test_target_paths_and_rendered_frontmatter(self):
        expected_paths = {
            "claude": ".claude/skills/auth-jwt-validation/SKILL.md",
            "codex": ".agents/skills/auth-jwt-validation/SKILL.md",
            "opencode": ".opencode/skills/auth-jwt-validation/SKILL.md",
            "hermes": ".hermes/skills/auth/auth-jwt-validation/SKILL.md",
            "antigravity": ".agents/skills/auth-jwt-validation/SKILL.md",
        }
        files, entries = build_exports([self.sample], harness_names(), "/tmp/out")
        self.assertEqual(set(files), set(expected_paths.values()))
        rendered = files[".claude/skills/auth-jwt-validation/SKILL.md"]
        self.assertTrue(rendered.startswith("---\n"))
        self.assertIn('name: "auth-jwt-validation"', rendered)
        self.assertIn("license: MIT", rendered)
        self.assertIn('severity: "high"', rendered)
        self.assertIn("## Detection Checklist", rendered)
        self.assertIn("Defensive guidance only", rendered)
        hermes = files[".hermes/skills/auth/auth-jwt-validation/SKILL.md"]
        self.assertIn("  hermes:", hermes)
        self.assertIn('    category: "Auth"', hermes)
        self.assertIn("    tags: [", hermes)
        self.assertIn("    related_skills: [", hermes)
        description_line = next(line for line in rendered.splitlines() if line.startswith("description: "))
        self.assertLessEqual(len(json.loads(description_line.split(": ", 1)[1])), 1024)
        from ombh.skills import content_hash

        for entry in entries:
            self.assertEqual(entry["skill_id"], "auth-jwt-validation")
            self.assertEqual(entry["sha256"], content_hash(files[entry["path"]]))
        self.assertEqual(len(entries), 5)

    def test_export_all_harnesses_dry_run_and_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "project"
            preview = export_preview(self.skills, harness_names(), out)
            self.assertEqual(len(preview), 1000)
            self.assertTrue(all(e["status"] == "new" for e in preview))
            self.assertFalse(out.exists())

            dry = export_skills(self.skills, harness_names(), out, dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertEqual(len(dry["would_write"]), 800)
            self.assertFalse(out.exists())

            result = export_skills(self.skills, harness_names(), out)
            self.assertEqual(result["skill_count"], 200)
            self.assertEqual(len(result["written"]), 800)
            self.assertEqual(len(list(out.rglob("SKILL.md"))), 800)
            self.assertEqual(len(list((out / ".agents" / "skills").glob("*/SKILL.md"))), 200)
            self.assertEqual(len(list((out / ".claude" / "skills").glob("*/SKILL.md"))), 200)
            self.assertEqual(len(list((out / ".opencode" / "skills").glob("*/SKILL.md"))), 200)
            self.assertEqual(len(list((out / ".hermes" / "skills").glob("*/*/SKILL.md"))), 200)

            again = export_preview(self.skills, harness_names(), out)
            self.assertTrue(all(e["status"] == "unchanged" for e in again))
            rerun = export_skills(self.skills, harness_names(), out)
            self.assertEqual(rerun["written"], [])
            self.assertIsNone(rerun["backup_id"])

    def test_export_backup_rollback_and_domain_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "proj"
            result = export_skills(self.skills, ["claude"], out, domain="Auth")
            self.assertEqual(result["skill_count"], 10)
            self.assertEqual(len(result["written"]), 10)
            target = out / ".claude" / "skills" / "auth-jwt-validation" / "SKILL.md"
            original = target.read_text(encoding="utf-8")
            target.write_text(original + "\n# tampered\n", encoding="utf-8")
            preview = export_preview(self.skills, ["claude"], out, domain="Auth", ids=["auth-jwt-validation"])
            self.assertEqual(preview[0]["status"], "update")
            fixed = export_skills(self.skills, ["claude"], out, domain="Auth", ids=["auth-jwt-validation"])
            self.assertEqual(fixed["written"], [".claude/skills/auth-jwt-validation/SKILL.md"])
            self.assertIsNotNone(fixed["backup_id"])
            self.assertEqual(target.read_text(encoding="utf-8"), original)
            restored = BackupStore(out).restore(fixed["backup_id"])
            self.assertEqual(restored, [".claude/skills/auth-jwt-validation/SKILL.md"])
            self.assertIn("# tampered", target.read_text(encoding="utf-8"))
            with self.assertRaises(ValueError):
                export_skills(self.skills, ["claude"], out, ids=["no-such-skill"])

    def test_parse_harnesses(self):
        self.assertEqual(parse_harnesses("all"), ["claude", "codex", "opencode", "hermes", "antigravity"])
        self.assertEqual(parse_harnesses("claude, hermes,claude"), ["claude", "hermes"])
        with self.assertRaises(ValueError):
            parse_harnesses("unknown")
        with self.assertRaises(ValueError):
            parse_harnesses(" , ")


class TestWorkspace(unittest.TestCase):
    def test_init_workspace_and_reinit_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "ws"
            dry = init_workspace(dest, dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertEqual(dry["skill_count"], 200)
            self.assertFalse(dest.exists())
            result = init_workspace(dest)
            self.assertEqual(result["skill_count"], 200)
            playbooks = dest / "playbooks"
            self.assertEqual(len(list(playbooks.glob("*/*.md"))), 200)
            report = validate_directory(playbooks)
            self.assertTrue(report.ok, report.errors[:5])
            meta = json.loads((dest / "skills-workspace.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["skill_count"], 200)
            self.assertEqual(len(meta["domains"]), 20)
            with self.assertRaises(WorkspaceError):
                init_workspace(dest)
            target = playbooks / "Auth" / "jwt-validation.md"
            target.write_text("# edited\n", encoding="utf-8")
            forced = init_workspace(dest, force=True, dry_run=True)
            self.assertEqual(forced["would_write_count"], 1)
            self.assertEqual(target.read_text(encoding="utf-8"), "# edited\n")
            forced = init_workspace(dest, force=True)
            self.assertIsNotNone(forced["backup_id"])
            self.assertIn("## Detection Checklist", target.read_text(encoding="utf-8"))
            self.assertEqual(BackupStore(dest).restore(forced["backup_id"]), ["playbooks/Auth/jwt-validation.md"])
            self.assertEqual(target.read_text(encoding="utf-8"), "# edited\n")

    def test_init_empty_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "empty-ws"
            result = init_workspace(dest, empty=True)
            self.assertEqual(result["skill_count"], 0)
            playbooks = dest / "playbooks"
            self.assertEqual(sorted(p.name for p in playbooks.iterdir() if p.is_dir()), sorted(EXPECTED_DOMAINS))
            self.assertEqual(list(playbooks.rglob("*.md")), [])
            meta = json.loads((playbooks / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["counts"]["total"], 0)
            report = validate_directory(playbooks)
            self.assertFalse(report.ok)


class TestResolutionAndDoctor(unittest.TestCase):
    def test_skills_dir_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            explicit = Path(tmp) / "explicit"
            self.assertEqual(resolve_skills_dir(explicit), explicit)
            env_dir = Path(tmp) / "env"
            old_env = os.environ.get("OMBH_SKILLS_DIR")
            os.environ["OMBH_SKILLS_DIR"] = str(env_dir)
            try:
                self.assertEqual(resolve_skills_dir(None), env_dir)
                self.assertEqual(resolve_skills_dir(explicit), explicit)
            finally:
                if old_env is None:
                    os.environ.pop("OMBH_SKILLS_DIR", None)
                else:
                    os.environ["OMBH_SKILLS_DIR"] = old_env

    def test_doctor_healthy(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run_doctor(skills_dir=None, cwd=tmp)
            self.assertTrue(report["ok"], report["checks"])
            names = {c["name"] for c in report["checks"]}
            for expected in ("python", "bundled_corpus", "validation_gate", "zero_dependency", "mcp_server", "workspace"):
                self.assertIn(expected, names)
            self.assertEqual(report["summary"]["fail"], 0)
            self.assertEqual(json.loads(json.dumps(report))["summary"], report["summary"])

    def test_doctor_flags_invalid_skills_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run_doctor(skills_dir=tmp, cwd=tmp)
            self.assertFalse(report["ok"])
            failing = {c["name"] for c in report["checks"] if c["status"] == "fail"}
            self.assertIn("validation_gate", failing)


class TestCLI(unittest.TestCase):
    def test_skills_list_and_show_json(self):
        listed = run_cli("skills", "list", "--domain", "Auth", "--json")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        data = json.loads(listed.stdout)
        self.assertEqual(data["count"], 10)
        self.assertEqual(data["total"], 200)
        self.assertTrue(all(s["domain"] == "Auth" for s in data["skills"]))
        searched = run_cli("skills", "list", "--search", "jwt", "--json")
        self.assertEqual(searched.returncode, 0)
        self.assertIn("auth-jwt-validation", [s["id"] for s in json.loads(searched.stdout)["skills"]])
        shown = run_cli("skills", "show", "auth-jwt-validation", "--json")
        self.assertEqual(shown.returncode, 0, shown.stderr)
        skill = json.loads(shown.stdout)
        self.assertEqual(skill["id"], "auth-jwt-validation")
        self.assertIn("## Detection Checklist", skill["body"])
        missing = run_cli("skills", "show", "nope-nope")
        self.assertEqual(missing.returncode, 1)
        self.assertIn("skill not found", missing.stderr)

    def test_skills_route_cli(self):
        routed = run_cli("skills", "route", "session", "fixation", "--json")
        self.assertEqual(routed.returncode, 0, routed.stderr)
        hits = json.loads(routed.stdout)["hits"]
        self.assertEqual(hits[0]["skill_id"], "session-management-session-fixation")
        none = run_cli("skills", "route", "zzzzqqqq")
        self.assertEqual(none.returncode, 1)

    def test_skills_validate_cli(self):
        valid = run_cli("skills", "validate", "--json")
        self.assertEqual(valid.returncode, 0, valid.stderr)
        data = json.loads(valid.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["stats"]["skills"], 200)
        with tempfile.TemporaryDirectory() as tmp:
            bad = run_cli("skills", "validate", "--skills-dir", tmp)
            self.assertEqual(bad.returncode, 1)

    def test_skills_export_check_dry_run_and_rollback_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "proj"
            dry = run_cli("skills", "export", "--harness", "claude,hermes", "--out", str(out), "--domain", "Auth", "--dry-run", "--json")
            self.assertEqual(dry.returncode, 0, dry.stderr)
            dry_data = json.loads(dry.stdout)
            self.assertEqual(dry_data["written"], [])
            self.assertEqual(len(dry_data["would_write"]), 20)
            self.assertFalse(out.exists())

            exported = run_cli("skills", "export", "--harness", "claude,hermes", "--out", str(out), "--domain", "Auth")
            self.assertEqual(exported.returncode, 0, exported.stderr)
            self.assertEqual(len(list(out.rglob("SKILL.md"))), 20)
            check_ok = run_cli("skills", "export", "--harness", "claude,hermes", "--out", str(out), "--domain", "Auth", "--check")
            self.assertEqual(check_ok.returncode, 0, check_ok.stdout + check_ok.stderr)

            target = out / ".claude" / "skills" / "auth-jwt-validation" / "SKILL.md"
            original = target.read_text(encoding="utf-8")
            target.write_text(original + "\nchanged\n", encoding="utf-8")
            check_bad = run_cli("skills", "export", "--harness", "claude", "--out", str(out), "--domain", "Auth", "--check")
            self.assertEqual(check_bad.returncode, 1)
            self.assertIn("stale:", check_bad.stdout)

            reexport = run_cli("skills", "export", "--harness", "claude", "--out", str(out), "--domain", "Auth", "--json")
            self.assertEqual(reexport.returncode, 0, reexport.stderr)
            backup_id = json.loads(reexport.stdout)["backup_id"]
            self.assertIsNotNone(backup_id)
            self.assertEqual(target.read_text(encoding="utf-8"), original)

            listed = run_cli("skills", "rollback", "--out", str(out), "--list", "--json")
            self.assertEqual(listed.returncode, 0)
            self.assertEqual(json.loads(listed.stdout)["backups"][0]["backup_id"], backup_id)
            restored = run_cli("skills", "rollback", "--out", str(out), "--json")
            self.assertEqual(restored.returncode, 0, restored.stderr)
            self.assertEqual(json.loads(restored.stdout)["restored"], [".claude/skills/auth-jwt-validation/SKILL.md"])
            self.assertIn("changed", target.read_text(encoding="utf-8"))
            missing = run_cli("skills", "rollback", "--out", str(out), "--backup", "does-not-exist")
            self.assertEqual(missing.returncode, 1)

    def test_skills_export_unknown_harness_and_usage_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = run_cli("skills", "export", "--harness", "bogus", "--out", tmp)
            self.assertEqual(bad.returncode, 2)
            self.assertIn("unknown harness", bad.stderr)
        self.assertEqual(run_cli("skills").returncode, 2)
        self.assertEqual(run_cli("skills", "route").returncode, 2)

    def test_skills_init_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "ws"
            init = run_cli("skills", "init", "--dir", str(dest), "--json")
            self.assertEqual(init.returncode, 0, init.stderr)
            self.assertEqual(json.loads(init.stdout)["skill_count"], 200)
            self.assertEqual(len(list((dest / "playbooks").glob("*/*.md"))), 200)
            again = run_cli("skills", "init", "--dir", str(dest))
            self.assertEqual(again.returncode, 1)
            self.assertIn("--force", again.stderr)
            forced = run_cli("skills", "init", "--dir", str(dest), "--force")
            self.assertEqual(forced.returncode, 0, forced.stderr)

    def test_skills_duplicates_cli(self):
        result = run_cli("skills", "duplicates", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["clusters"], [])
        strict = run_cli("skills", "duplicates", "--strict")
        self.assertEqual(strict.returncode, 0)

    def test_doctor_cli_and_help_examples(self):
        doc = run_cli("doctor", "--json")
        self.assertEqual(doc.returncode, 0, doc.stderr)
        data = json.loads(doc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["summary"]["fail"], 0)
        for args in (("doctor", "--help"), ("skills", "--help"), ("skills", "route", "--help"), ("skills", "export", "--help")):
            with self.subTest(args=args):
                res = run_cli(*args)
                self.assertEqual(res.returncode, 0)
                self.assertIn("examples:", res.stdout)
        unknown = run_cli("no-such-command")
        self.assertEqual(unknown.returncode, 2)


class TestMCPSkills(unittest.TestCase):
    def test_tools_are_allowlisted_read_only(self):
        names = [tool["name"] for tool in TOOLS]
        self.assertEqual(set(names), set(READ_ONLY_TOOLS))
        self.assertEqual(set(READ_ONLY_TOOLS), set(TOOL_ALLOWLIST))
        for required in ("list_skills", "show_skill", "route_skills", "validate_skills", "export_preview"):
            self.assertIn(required, names)
        for forbidden in ("export_skills", "write_file", "init_workspace", "rollback"):
            self.assertNotIn(forbidden, names)

    def test_skill_tools_return_data_and_wrap_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            server = ReadOnlyMcpServer(
                findings_path=Path(tmp) / "findings.json",
                log_path=Path(tmp) / "mcp.log",
                skills_dir=None,
            )
            listed = server.call_tool("list_skills", {"domain": "Auth", "limit": 5}, 1)
            self.assertFalse(listed["isError"])
            payload = listed["structuredContent"]
            self.assertEqual(payload["total"], 200)
            self.assertEqual(payload["matched"], 10)
            self.assertEqual(payload["count"], 5)

            shown = server.call_tool("show_skill", {"id": "auth-jwt-validation"}, 2)
            self.assertFalse(shown["isError"])
            self.assertIn("## Detection Checklist", shown["structuredContent"]["body"])
            self.assertIn("CWE-347", shown["structuredContent"]["cwe"])

            missing = server.call_tool("show_skill", {"id": "nope-nope"}, 3)
            self.assertTrue(missing["isError"])

            routed = server.call_tool("route_skills", {"query": "jwt algorithm confusion", "top_k": 2}, 4)
            self.assertFalse(routed["isError"])
            hits = routed["structuredContent"]["hits"]
            self.assertEqual(hits[0]["skill_id"], "auth-jwt-validation")

            validated = server.call_tool("validate_skills", {}, 5)
            self.assertFalse(validated["isError"])
            self.assertTrue(validated["structuredContent"]["ok"])
            self.assertEqual(validated["structuredContent"]["stats"]["skills"], 200)

            out = Path(tmp) / "never-written"
            preview = server.call_tool(
                "export_preview",
                {"harness": "claude,hermes", "out": str(out), "domain": "Auth", "ids": "auth-jwt-validation"},
                6,
            )
            self.assertFalse(preview["isError"])
            self.assertEqual(preview["structuredContent"]["count"], 2)
            self.assertFalse(preview["structuredContent"]["writes"])
            self.assertTrue(all(e["status"] == "new" for e in preview["structuredContent"]["entries"]))
            self.assertFalse(out.exists())

            with self.assertRaises(McpRpcError):
                server.call_tool("list_skills", {"bogus": True}, 7)
            with self.assertRaises(McpRpcError):
                server.call_tool("export_skills", {}, 8)

    def test_serve_stdio_handshake_and_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "route_skills", "arguments": {"query": "session fixation", "top_k": 1}}},
            ]
            inp = io.StringIO("".join(json.dumps(r) + "\n" for r in requests))
            out = io.StringIO()
            rc = serve_stdio(
                findings_path=Path(tmp) / "findings.json",
                log_path=Path(tmp) / "mcp.log",
                inp=inp,
                out=out,
            )
            self.assertEqual(rc, 0)
            responses = [json.loads(line) for line in out.getvalue().splitlines()]
            self.assertEqual([r["id"] for r in responses], [1, 2, 3])
            tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
            self.assertEqual(set(tool_names), set(READ_ONLY_TOOLS))
            routed = responses[2]["result"]["structuredContent"]
            self.assertEqual(routed["hits"][0]["skill_id"], "session-management-session-fixation")


if __name__ == "__main__":
    unittest.main()
