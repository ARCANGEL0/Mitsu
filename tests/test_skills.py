from pathlib import Path

from mitsu.config.skills import SKILLS, SkillStore


def test_builtin_skills_are_disabled_by_default(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    store = SkillStore()
    assert len(SKILLS) >= 8
    assert all(not store.is_enabled(skill.id) for skill in SKILLS)


def test_import_claude_skill_and_load_enabled_instructions(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    source = tmp_path / "claude-skill"
    source.mkdir()
    (source / "SKILL.md").write_text(
        "---\nid: web-recon\nname: Web Recon\ndescription: Inspect approved targets.\n---\n\nUse Mitsu browser tools.\n",
        encoding="utf-8",
    )
    store = SkillStore()
    record = store.import_skill(source)
    assert record["id"] == "web-recon"
    assert Path(record["path"], "SKILL.md").is_file()
    assert store.enabled_instructions() == []
    store.set_enabled("web-recon", True)
    loaded = store.enabled_instructions()
    assert loaded and loaded[0][0] == "Web Recon"
    assert "Use Mitsu browser tools." in loaded[0][1]


def test_toggle_builtin_skill_persists(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    store = SkillStore()
    assert store.toggle("browser") is True
    assert SkillStore().is_enabled("browser") is True
    assert SkillStore().toggle("browser") is False


def test_import_skill_collection(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    collection = tmp_path / "skills"
    for skill_id in ("one", "two"):
        directory = collection / skill_id
        directory.mkdir(parents=True)
        (directory / "SKILL.md").write_text(
            f"---\nid: {skill_id}\nname: Skill {skill_id}\n---\nDo {skill_id}.\n",
            encoding="utf-8",
        )
    imported = SkillStore().import_source(collection)
    assert [item["id"] for item in imported] == ["one", "two"]
