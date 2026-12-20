"""Zero-dependency defensive skills framework (loader, router, validator, store, exporter)."""

from .exporter import (
    HARNESSES,
    HARNESS_ORDER,
    export_preview,
    export_skills,
    harness_names,
    parse_harnesses,
    render_skill,
)
from .loader import (
    DEFAULT_PLAYBOOKS_DIR,
    LoadedCorpus,
    SkillLoadError,
    find_skill,
    load_skills,
    resolve_skills_dir,
)
from .router import RouteHit, route
from .schema import (
    FrontMatterError,
    Skill,
    domain_slug,
    parse_front_matter,
    parse_sections,
    read_skill_file,
)
from .store import BackupStore, atomic_write_bytes, atomic_write_text, cluster_duplicates, content_hash, write_plan
from .validator import (
    EXPECTED_DOMAINS,
    EXPECTED_PER_DOMAIN,
    EXPECTED_TOTAL,
    ValidationReport,
    check_zero_dependency,
    scan_safety_text,
    validate_directory,
)
from .workspace import WorkspaceError, init_workspace

__all__ = [
    "BackupStore",
    "DEFAULT_PLAYBOOKS_DIR",
    "EXPECTED_DOMAINS",
    "EXPECTED_PER_DOMAIN",
    "EXPECTED_TOTAL",
    "FrontMatterError",
    "HARNESSES",
    "HARNESS_ORDER",
    "LoadedCorpus",
    "RouteHit",
    "Skill",
    "SkillLoadError",
    "ValidationReport",
    "WorkspaceError",
    "atomic_write_bytes",
    "atomic_write_text",
    "check_zero_dependency",
    "cluster_duplicates",
    "content_hash",
    "domain_slug",
    "export_preview",
    "export_skills",
    "find_skill",
    "harness_names",
    "init_workspace",
    "load_skills",
    "parse_front_matter",
    "parse_harnesses",
    "parse_sections",
    "read_skill_file",
    "render_skill",
    "resolve_skills_dir",
    "route",
    "scan_safety_text",
    "validate_directory",
    "write_plan",
]
