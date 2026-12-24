"""Tests for preserving user frontmatter during an ATT&CK update."""

from __future__ import annotations

import json
from datetime import date
from typing import TYPE_CHECKING, Never

import pytest
import yaml

from obsidian_mitre_attack import main
from obsidian_mitre_attack.models import MITRETechnique
from obsidian_mitre_attack.user_data import USER_DEFAULTS, UserDataManager

if TYPE_CHECKING:
    from pathlib import Path


def _write_note(path: Path, header: str) -> None:
    path.write_text(f"---\n{header}\n---\n\nOld body\n", encoding="utf-8")


@pytest.mark.unit
def test_collect_legacy_notes(tmp_path: Path) -> None:
    """Identify legacy groups by URL and tolerate malformed generated aliases."""
    _write_note(
        tmp_path / "Group.md",
        "aliases:\n  - Group Name\nurl: https://attack.mitre.org/groups/G0001/\nowner: Analyst",
    )
    _write_note(
        tmp_path / "Technique.md",
        "aliases:\n  - T1566\n  - [Old Name\nnotes: |\n  line one\n  line two",
    )
    _write_note(tmp_path / "Default.md", "aliases: [T1234]\ncoverage: none\nowner:")
    notes = UserDataManager.collect_notes(tmp_path)
    assert notes["G0001"].user_data == {"owner": "Analyst"}
    assert notes["T1566"].user_data == {"notes": "line one\nline two\n"}
    assert notes["T1234"].user_data == {}


class _Parser:
    def __init__(self, *, repo_url: str, version: str) -> None:
        self.techniques: list[MITRETechnique] = []
        self.tactics: list[Never] = []
        self.mitigations: list[Never] = []
        self.groups: list[Never] = []
        self.software: list[Never] = []
        self.campaigns: list[Never] = []
        self.assets: list[Never] = []
        self.data_sources: list[Never] = []
        self.data_components: list[Never] = []
        self.detection_strategies: list[Never] = []
        self.analytics: list[Never] = []
        self.references: dict[str, str] = {}
        self.unknown_citations: set[str] = set()
        self.replacements: dict[str, str] = {}
        releases = {
            "16.1": [("T1234", "Old Name"), ("T1235", "Removed")],
            "17.0": [("T1234", "Renamed"), ("T1236", "Added")],
        }
        for attack_id, name in releases[version]:
            technique = MITRETechnique(name)
            technique.id = attack_id
            technique.domain = "enterprise-attack"
            technique.tactic_name = "Execution"
            technique.url = f"https://attack.mitre.org/techniques/{attack_id}/"
            technique.description = f"{name} description"
            self.techniques.append(technique)

    def get_domain_data(self, domain: str) -> None:
        pass

    def get_cti_data(self) -> None:
        pass


def _config(path: Path, version: str) -> None:
    (path / "config.toml").write_text(
        f'repository_url = "unused"\noutput_dir = "mitre"\nversion = "{version}"\n'
        'verbose = false\nuser_data_dir = "annotations"\n',
        encoding="utf-8",
    )


@pytest.mark.integration
def test_update_preserves_fields_by_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Generate an old release and update it using the CLI and real note writer."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("obsidian_mitre_attack.StixParser", _Parser)
    _config(tmp_path, "16.1")
    main([])
    output = tmp_path / "mitre"
    tech_dir = output / "Techniques" / "Enterprise attack" / "Execution"
    old = tech_dir / "Old Name" / "Old Name - T1234.md"
    fields = {
        "coverage": "implemented",
        "priority": "high",
        "owner": ["[[Analyst: A]]", "yes"],
        "reviewed": date(2026, 8, 1),
        "notes": "MITRE_URL: # Keep this text\n---\n[[Analyst]]",
    }
    assert UserDataManager.collect_notes(output)["T1234"].user_data == {}
    assert not (tmp_path / "annotations").exists()
    _write_note(old, "aliases: [T1234]\nextra: discard\n" + yaml.safe_dump(fields))
    removed = tech_dir / "Removed" / "Removed - T1235.md"
    _write_note(removed, "aliases: [T1235]\ncoverage: partial")

    _config(tmp_path, "17.0")
    main(["--update"])

    assert not old.exists()
    assert not removed.exists()
    renamed = (tech_dir / "Renamed" / "Renamed - T1234.md").read_text(encoding="utf-8")
    properties = yaml.safe_load(renamed.split("\n---\n", 1)[0][4:])
    assert {key: properties[key] for key in fields} == fields
    assert "extra" not in properties
    assert "Old body" not in renamed
    assert "Renamed description" in renamed
    added = (tech_dir / "Added" / "Added - T1236.md").read_text(encoding="utf-8")
    properties = yaml.safe_load(added.split("\n---\n", 1)[0][4:])
    assert {key: properties[key] for key in USER_DEFAULTS} == USER_DEFAULTS
    backup = tmp_path / "annotations"
    exported = json.loads((backup / "user_data.json").read_text(encoding="utf-8"))
    assert exported["T1234"] == fields | {"reviewed": "2026-08-01"}
    archive = json.loads((backup / "orphaned_v17.0.json").read_text(encoding="utf-8"))
    assert archive == {"T1235": {"coverage": "partial"}}
    report = capsys.readouterr().out
    assert "v16.1 → v17.0" in report
    assert "T1236  Added  [Execution]" in report
    assert "T1235  Removed" in report
    assert "User data restored for 1 ATT&CK IDs." in report

    main(["-u"])
    assert (
        json.loads((backup / "orphaned_v17.0.json").read_text(encoding="utf-8"))
        == archive
    )


@pytest.mark.integration
def test_update_keeps_old_tree_when_generation_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Leave the current notes in place when generation raises."""
    monkeypatch.chdir(tmp_path)
    _config(tmp_path, "17.0")
    output = tmp_path / "mitre"
    output.mkdir()
    old = output / "Old.md"
    _write_note(old, "aliases: [T1234]\ncoverage: partial")

    def fail_generation(*args: object) -> None:
        raise RuntimeError("Generation failed")

    monkeypatch.setattr("obsidian_mitre_attack._generate_notes", fail_generation)
    with pytest.raises(RuntimeError, match="Generation failed"):
        main(["--update"])
    assert old.exists()
    assert not (tmp_path / ".mitre.update").exists()
