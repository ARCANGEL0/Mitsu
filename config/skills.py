"""Skill catalog and local skill state."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .storage import _atomic_json, _config_root, _data_root


@dataclass(frozen=True)
class SkillSpec:
    id: str
    name: str
    description: str
    kind: str = "built-in"


@dataclass(frozen=True)
class MarketplaceSpec:
    id: str
    name: str
    url: str
    skills_path: str
    description: str


SKILLS = (
    SkillSpec("browser", "Browser automation and traffic capture", "Browser control, console logs, network traffic, and HAR capture."),
    SkillSpec("desktop", "Desktop control", "Authorized workstation inspection and interactive desktop control."),
    SkillSpec("obsidian", "Obsidian session export", "Save session reports, evidence, maps, and artifacts to an Obsidian vault."),
    SkillSpec("notion", "Notion workspace sync", "Create and update a Notion page for the current assessment."),
    SkillSpec("wireshark", "Wireshark / tshark analysis", "Inspect packet captures and summarize network evidence."),
    SkillSpec("burp", "Burp Suite bridge", "Use Burp Suite projects and proxy evidence during an assessment."),
    SkillSpec("zap", "OWASP ZAP bridge", "Use ZAP scans, alerts, and session evidence."),
    SkillSpec("siem", "SIEM connectors", "Send selected findings and evidence to supported SIEM systems."),
)
SKILL_BY_ID = {skill.id: skill for skill in SKILLS}
MARKETPLACES = (
    MarketplaceSpec(
        "anthropic",
        "Anthropic Skills",
        "https://github.com/anthropics/skills.git",
        "skills",
        "Anthropic's public collection of Claude-compatible Skills.",
    ),
    MarketplaceSpec(
        "security",
        "Security Skills",
        "https://github.com/trilwu/secskills.git",
        "secskills-core/skills",
        "Community security assessment Skills for authorized work.",
    ),
)
MARKETPLACE_BY_ID = {marketplace.id: marketplace for marketplace in MARKETPLACES}


def _slug(value: str) -> str:
    normalized = re.sub(r"[^a-z0-9]+", "-", value.casefold()).strip("-")
    return normalized[:64] or "imported-skill"


class SkillStore:
    def __init__(self) -> None:
        self.path = _config_root() / "skills.json"
        self.install_root = _data_root() / "skills"

    def load(self) -> dict[str, Any]:
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            value = {}
        if not isinstance(value, dict):
            value = {}
        skills = value.get("skills")
        value["skills"] = skills if isinstance(skills, dict) else {}
        return value

    def save(self, value: dict[str, Any]) -> None:
        _atomic_json(self.path, value, private=True)

    def state_for(self, skill_id: str) -> dict[str, Any]:
        state = self.load()["skills"].get(skill_id, {})
        return dict(state) if isinstance(state, dict) else {}

    def is_enabled(self, skill_id: str) -> bool:
        return bool(self.state_for(skill_id).get("enabled", False))

    def set_enabled(self, skill_id: str, enabled: bool) -> None:
        if skill_id not in SKILL_BY_ID and skill_id not in self.load()["skills"]:
            raise KeyError(skill_id)
        data = self.load()
        state = dict(data["skills"].get(skill_id, {}))
        state["enabled"] = bool(enabled)
        data["skills"][skill_id] = state
        self.save(data)

    def toggle(self, skill_id: str) -> bool:
        enabled = not self.is_enabled(skill_id)
        self.set_enabled(skill_id, enabled)
        return enabled

    def imported_skill_ids(self) -> list[str]:
        return [
            skill_id
            for skill_id, state in self.load()["skills"].items()
            if skill_id not in SKILL_BY_ID and isinstance(state, dict)
        ]

    def enabled_instructions(self, limit: int = 120_000) -> list[tuple[str, str]]:
        instructions: list[tuple[str, str]] = []
        remaining = limit
        for skill_id in self.imported_skill_ids():
            state = self.state_for(skill_id)
            if not state.get("enabled") or not state.get("path"):
                continue
            path = Path(str(state["path"])) / "SKILL.md"
            try:
                content = path.read_text(encoding="utf-8")
            except OSError:
                continue
            if not content.strip() or remaining <= 0:
                continue
            content = content[:remaining]
            instructions.append((str(state.get("name") or skill_id), content))
            remaining -= len(content)
        return instructions

    def import_skill(self, source: str | Path) -> dict[str, Any]:
        source_path = Path(source).expanduser().resolve()
        skill_file = source_path / "SKILL.md" if source_path.is_dir() else source_path
        if skill_file.name.casefold() != "skill.md" or not skill_file.is_file():
            raise ValueError("A skill must be a directory containing SKILL.md or a SKILL.md file.")
        content = skill_file.read_text(encoding="utf-8")
        if not content.strip():
            raise ValueError("SKILL.md is empty.")
        if len(content.encode("utf-8")) > 2_000_000:
            raise ValueError("SKILL.md is larger than the supported 2 MB limit.")
        metadata = _frontmatter(content)
        name = str(metadata.get("name") or source_path.stem).strip()
        skill_id = _slug(str(metadata.get("id") or name))
        target = self.install_root / skill_id
        if source_path.is_dir():
            if target.exists():
                shutil.rmtree(target)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source_path, target)
        else:
            target.mkdir(parents=True, exist_ok=True)
            shutil.copy2(skill_file, target / "SKILL.md")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        data = self.load()
        data["skills"][skill_id] = {
            "name": name,
            "description": str(metadata.get("description") or "Imported Claude-style skill."),
            "source": str(source_path),
            "path": str(target),
            "hash": digest,
            "installed": True,
            "enabled": False,
            "permissions": [],
            "compatibility": "pending review",
        }
        self.save(data)
        return {"id": skill_id, **data["skills"][skill_id]}

    def import_source(self, source: str | Path) -> list[dict[str, Any]]:
        source_path = Path(source).expanduser().resolve()
        if source_path.is_file():
            return [self.import_skill(source_path)]
        if not source_path.is_dir():
            raise ValueError("Skill source does not exist.")
        candidates = [source_path] if (source_path / "SKILL.md").is_file() else sorted(
            path.parent
            for path in source_path.rglob("SKILL.md")
            if ".git" not in path.parts and not any(part.startswith(".") for part in path.relative_to(source_path).parts)
        )
        if not candidates:
            raise ValueError("No SKILL.md files were found in the selected source.")
        if len(candidates) > 100:
            raise ValueError("Skill source contains more than 100 skills.")
        return [self.import_skill(candidate) for candidate in candidates]

    def install_marketplace(self, marketplace_id: str) -> list[dict[str, Any]]:
        marketplace = MARKETPLACE_BY_ID.get(marketplace_id)
        if marketplace is None:
            raise ValueError("Unknown Skill marketplace.")
        with tempfile.TemporaryDirectory(prefix="mitsu-skills-") as temporary:
            checkout = Path(temporary) / "source"
            try:
                subprocess.run(
                    ["git", "clone", "--depth", "1", marketplace.url, str(checkout)],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
            except FileNotFoundError as error:
                raise ValueError("Git is required to install marketplace Skills.") from error
            except subprocess.CalledProcessError as error:
                detail = (error.stderr or error.stdout or "git clone failed").strip().splitlines()[-1]
                raise ValueError(detail[:240]) from error
            except subprocess.TimeoutExpired as error:
                raise ValueError("Marketplace download timed out.") from error
            source = checkout / marketplace.skills_path
            sources = [source]
            marketplace_file = checkout / ".claude-plugin" / "marketplace.json"
            try:
                catalog = json.loads(marketplace_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                catalog = None
            if isinstance(catalog, dict) and isinstance(catalog.get("plugins"), list):
                sources = []
                for plugin in catalog["plugins"]:
                    if not isinstance(plugin, dict) or not isinstance(plugin.get("source"), str):
                        continue
                    plugin_root = (checkout / plugin["source"]).resolve()
                    if plugin_root == checkout or checkout not in plugin_root.parents:
                        continue
                    sources.append(plugin_root / "skills")
            imported = []
            for skill_source in sources:
                if skill_source.exists():
                    imported.extend(self.import_source(skill_source))
        data = self.load()
        for item in imported:
            state = data["skills"].setdefault(item["id"], {})
            state["marketplace"] = marketplace.id
            state["enabled"] = False
        self.save(data)
        return imported


def _frontmatter(content: str) -> dict[str, str]:
    if not content.startswith("---"):
        return {}
    lines = content.splitlines()[1:]
    values: dict[str, str] = {}
    for line in lines:
        if line.strip() == "---":
            break
        key, separator, value = line.partition(":")
        if separator and key.strip() in {"id", "name", "description"}:
            values[key.strip()] = value.strip().strip("'\"")
    return values
