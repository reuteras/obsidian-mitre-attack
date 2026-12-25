"""Unit and integration tests for AtlasMarkdownGenerator."""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from obsidian_mitre_attack.atlas_markdown_generator import (
    AtlasMarkdownGenerator,
    convert_atlas_local_links,
)
from obsidian_mitre_attack.atlas_parser import ATLAS_CITATION_PATTERN, AtlasParser


@pytest.mark.unit
class TestConvertAtlasLocalLinks:
    """Test the ATLAS-specific local link conversion helper."""

    def test_converts_technique_link(self):
        """Test converting a relative technique link to a wikilink."""
        text = "[Create Proxy AI Model](/techniques/AML.T0005)"
        result = convert_atlas_local_links(text)
        assert result == "[[Create Proxy AI Model - AML.T0005]]"

    def test_converts_tactic_link(self):
        """Test converting a relative tactic link to a wikilink."""
        text = "[Reconnaissance](/tactics/AML.TA0002)"
        result = convert_atlas_local_links(text)
        assert result == "[[Reconnaissance - AML.TA0002]]"

    def test_converts_mitigation_link(self):
        """Test converting a relative mitigation link to a wikilink."""
        text = "[Limit Model Artifact Release](/mitigations/AML.M0001)"
        result = convert_atlas_local_links(text)
        assert result == "[[Limit Model Artifact Release - AML.M0001]]"

    def test_uses_note_name_and_keeps_text(self):
        """Test links whose text differs from the name of the note."""
        notes = {"AML.T0051.001": "Indirect - AML.T0051.001"}
        link = "[LLM Prompt Injection: Indirect](/techniques/AML.T0051.001)"
        expected = "[[Indirect - AML.T0051.001{}LLM Prompt Injection: Indirect]]"

        assert convert_atlas_local_links(link, notes) == expected.format("|")
        assert convert_atlas_local_links(f"| {link} |", notes) == (
            f"| {expected.format(chr(92) + '|')} |"
        )

    def test_object_without_note_links_to_atlas(self):
        """Test that a link to an unknown object goes to the ATLAS site."""
        result = convert_atlas_local_links("[Old](/tactics/AML.TA9999)", {})
        assert result == "[Old](https://atlas.mitre.org/tactics/AML.TA9999)"

    @pytest.mark.parametrize(
        ("link", "expected"),
        [
            ("[Valid]( /techniques/AML.T0012)", "[[Valid - AML.T0012]]"),
            ("[Jack](/studies/AML.CS0030)", "[[LLMjacking - AML.CS0030|Jack]]"),
            (
                "[TAG-217](/entities/AML.E0047)",
                "[TAG-217](https://atlas.mitre.org/entities/AML.E0047)",
            ),
            (
                "[ARTEX](/software/AML.S0038)",
                "[ARTEX](https://atlas.mitre.org/software/AML.S0038)",
            ),
        ],
    )
    def test_all_sections(self, link: str, expected: str):
        """Test a stray space, case studies and objects without notes."""
        notes = {
            "AML.T0012": "Valid - AML.T0012",
            "AML.CS0030": "LLMjacking - AML.CS0030",
        }
        assert convert_atlas_local_links(link, notes) == expected

    def test_leaves_external_links_untouched(self):
        """Test that non-ATLAS links are left alone."""
        text = "[URLNet](https://arxiv.org/abs/1802.03162)"
        result = convert_atlas_local_links(text)
        assert result == text

    def test_normalizes_slash_and_colon_in_name(self):
        """Test that slashes and colons in link text are normalized."""
        text = "[OS/2: Test](/techniques/AML.T0000)"
        result = convert_atlas_local_links(text)
        assert "/" not in result
        assert ":" not in result
        assert "／" in result  # Full-width slash  # noqa: RUF001


@pytest.mark.unit
def test_entity_and_software_notes(atlas_entity_data: dict[str, Any], tmp_path: Path):
    """Test notes for entities and software, and the tables in other notes."""
    parser = AtlasParser(repo_url="https://example.test/atlas")
    parser.data = atlas_entity_data
    parser.parse()
    generator = AtlasMarkdownGenerator(
        output_dir=str(tmp_path),
        atlas_data=parser,
        arguments=argparse.Namespace(tags="test/"),
    )
    generator.create_tactic_notes()
    generator.create_technique_notes()
    generator.create_case_study_notes()
    generator.create_entity_notes()
    generator.create_software_notes()

    notes = {
        note.stem: note.read_text(encoding="utf-8")
        for note in (tmp_path / "ATLAS").rglob("*.md")
    }
    for name, note in notes.items():
        for link in re.findall(r"\[\[([^\]|]+)", note):
            assert link.rstrip("\\ ") in notes, name

    entity = notes["Example Group - AML.E0001"]
    metadata = yaml.safe_load(entity.split("---\n")[1])
    assert "Other; Name" in metadata["aliases"]
    assert metadata["tags"] == ["test/atlas", "test/atlas_entity"]
    assert "> ATT&CK: [G0001](https://attack.mitre.org/groups/G0001/)" in entity
    assert "- Other: Name: Same group.[^AML-E0001-report]\n" in entity
    assert "- Cited[^AML-E0001-report]\n- Plain\n" in entity
    assert "| ID | Name | Role | Purpose |\n" in entity
    assert (
        r"| Used [[Example Tool - AML.S0001\|it]] a\|b.[^AML-E0001-report] |" in entity
    )
    assert entity.count("[^AML-E0001-report]: [Report](https://example.com/r)") == 1

    software = notes["Example Tool - AML.S0001"]
    assert "> Categories: program, library\n> Aliases: ET\n" in software
    assert "### Techniques Implemented" in software
    assert "### Used by Entities" in software
    assert "### Used in Case Studies" in software
    technique = notes["Scan／Probe - AML.T0001"]  # noqa: RUF001
    assert "## Scan/Probe\n" in technique
    assert (
        r"> Tactic: [[First - AML.TA0001 \| First]], [[Second - AML.TA0002 \| Second]]"
        in technique
    )
    for tactic in ("First - AML.TA0001", "Second - AML.TA0002"):
        assert "AML.T0001" in notes[tactic]
    assert "| A scan. |" in entity
    assert "### Entities" in technique
    assert "### Software" in technique
    assert "Reported by" in notes["Incident - AML.CS0001"]


@pytest.mark.integration
@pytest.mark.slow
def test_no_folders_without_entities_and_software(
    atlas_markdown_generator: AtlasMarkdownGenerator,
):
    """Test a release from before entities and software were added."""
    atlas_markdown_generator.create_entity_notes()
    atlas_markdown_generator.create_software_notes()
    assert not atlas_markdown_generator.output_dir.exists()


@pytest.mark.integration
@pytest.mark.slow
def test_atlas_footnotes_are_defined(
    atlas_markdown_generator: AtlasMarkdownGenerator,
):
    """Test that notes have no raw citations and define each footnote once."""
    atlas_markdown_generator.create_tactic_notes()
    atlas_markdown_generator.create_technique_notes()
    atlas_markdown_generator.create_mitigation_notes()
    atlas_markdown_generator.create_case_study_notes()

    footnotes = 0
    for note in Path(atlas_markdown_generator.output_dir).rglob("*.md"):
        content = note.read_text(encoding="utf-8")
        assert not ATLAS_CITATION_PATTERN.search(content), note.name
        definition = re.compile(r"^\[\^(AML-[^\]]+)\]: \[.+\]\(.+\)$", re.M)
        defined = definition.findall(content)
        used = set(re.findall(r"\[\^(AML-[^\]]+)\]", definition.sub("", content)))
        assert sorted(used) == sorted(defined), note.name
        footnotes += len(defined)
    assert footnotes > 0


@pytest.mark.integration
@pytest.mark.slow
class TestAtlasMarkdownGeneratorTactics:
    """Test ATLAS tactic markdown generation."""

    def test_create_tactic_notes(
        self, atlas_markdown_generator: AtlasMarkdownGenerator
    ):
        """Test creating tactic notes."""
        atlas_markdown_generator.create_tactic_notes()

        tactics_dir = Path(atlas_markdown_generator.output_dir) / "Tactics"
        assert tactics_dir.exists()
        assert len(list(tactics_dir.glob("*.md"))) > 0

    def test_tactic_markdown_structure(
        self, atlas_markdown_generator: AtlasMarkdownGenerator
    ):
        """Test structure of generated tactic markdown."""
        atlas_markdown_generator.create_tactic_notes()

        tactics_dir = Path(atlas_markdown_generator.output_dir) / "Tactics"
        tactic_file = next(iter(tactics_dir.glob("*.md")))
        content = tactic_file.read_text(encoding="utf-8")

        assert content.startswith("---")
        assert "aliases:" in content
        assert "tags:" in content
        assert "test/atlas" in content
        assert "test/atlas_tactic" in content
        assert "> [!info]" in content
        assert "ATLAS_URL" not in content


@pytest.mark.integration
@pytest.mark.slow
class TestAtlasMarkdownGeneratorTechniques:
    """Test ATLAS technique markdown generation."""

    def test_create_technique_notes(
        self, atlas_markdown_generator: AtlasMarkdownGenerator
    ):
        """Test creating technique notes."""
        atlas_markdown_generator.create_technique_notes()

        techniques_dir = Path(atlas_markdown_generator.output_dir) / "Techniques"
        assert techniques_dir.exists()
        assert len(list(techniques_dir.glob("*.md"))) > 0

    def test_technique_markdown_structure(
        self, atlas_markdown_generator: AtlasMarkdownGenerator
    ):
        """Test structure of generated technique markdown."""
        atlas_markdown_generator.create_technique_notes()

        techniques_dir = Path(atlas_markdown_generator.output_dir) / "Techniques"
        technique_file = next(iter(techniques_dir.glob("*.md")))
        content = technique_file.read_text(encoding="utf-8")

        assert content.startswith("---")
        assert "test/atlas_technique" in content
        assert "> [!info]" in content
        assert "### Mitigations" in content
        assert "ATLAS_URL" not in content

    def test_subtechnique_references_parent(
        self, atlas_markdown_generator: AtlasMarkdownGenerator
    ):
        """Test that a subtechnique file references its parent technique."""
        atlas_markdown_generator.create_technique_notes()

        techniques_dir = Path(atlas_markdown_generator.output_dir) / "Techniques"
        # Subtechnique IDs look like "AML.T0000.000" (two dots), unlike top-level
        # technique IDs such as "AML.T0000" (one dot).
        subtechnique_files = [
            f
            for f in techniques_dir.glob("*.md")
            if f.stem.split(" - ")[-1].count(".") > 1
        ]
        assert len(subtechnique_files) > 0

        content = subtechnique_files[0].read_text(encoding="utf-8")
        assert "Sub-technique of:" in content


@pytest.mark.integration
@pytest.mark.slow
class TestAtlasMarkdownGeneratorMitigations:
    """Test ATLAS mitigation markdown generation."""

    def test_create_mitigation_notes(
        self, atlas_markdown_generator: AtlasMarkdownGenerator
    ):
        """Test creating mitigation notes."""
        atlas_markdown_generator.create_mitigation_notes()

        mitigations_dir = (
            Path(atlas_markdown_generator.output_dir) / "Defenses" / "Mitigations"
        )
        assert mitigations_dir.exists()
        assert len(list(mitigations_dir.glob("*.md"))) > 0


@pytest.mark.integration
@pytest.mark.slow
class TestAtlasMarkdownGeneratorCaseStudies:
    """Test ATLAS case study markdown generation."""

    def test_create_case_study_notes(
        self, atlas_markdown_generator: AtlasMarkdownGenerator
    ):
        """Test creating case study notes."""
        atlas_markdown_generator.create_case_study_notes()

        case_studies_dir = Path(atlas_markdown_generator.output_dir) / "Case Studies"
        assert case_studies_dir.exists()
        assert len(list(case_studies_dir.glob("*.md"))) > 0

    def test_case_study_markdown_structure(
        self, atlas_markdown_generator: AtlasMarkdownGenerator
    ):
        """Test structure of generated case study markdown, including procedure table."""
        atlas_markdown_generator.create_case_study_notes()

        case_studies_dir = Path(atlas_markdown_generator.output_dir) / "Case Studies"
        case_study_file = next(iter(case_studies_dir.glob("*.md")))
        content = case_study_file.read_text(encoding="utf-8")

        assert content.startswith("---")
        assert "test/atlas_case_study" in content
        assert "> [!info]" in content
        assert "### Procedure" in content
        assert "| Step | Tactic | Technique | Description |" in content
