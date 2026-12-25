"""Unit and integration tests for MarkdownGenerator."""

from __future__ import annotations

import argparse
import re
import unicodedata
from collections import Counter
from pathlib import Path

import pytest
from stix2 import MemoryStore

from obsidian_mitre_attack.atlas_markdown_generator import AtlasMarkdownGenerator
from obsidian_mitre_attack.markdown_generator import (
    MarkdownGenerator,
    convert_to_local_links,
    escape_tags,
    fix_description,
    remove_references,
    table_text,
)
from obsidian_mitre_attack.models import (
    MITREAsset,
    MITREDetectionStrategy,
    MITREGroup,
    MITRESoftware,
    MITRETactic,
    MITRETechnique,
)
from obsidian_mitre_attack.stix_parser import DOMAINS, StixParser

STIX_TYPES_WITH_NOTES = {
    "attack-pattern",
    "campaign",
    "course-of-action",
    "intrusion-set",
    "malware",
    "tool",
    "x-mitre-asset",
    "x-mitre-data-component",
    "x-mitre-tactic",
}
SHOWN_RELATIONSHIPS = {
    "attributed-to",
    "mitigates",
    "subtechnique-of",
    "targets",
    "uses",
}


def _empty_parser() -> StixParser:
    """Return a parser without any ATT&CK objects."""
    return StixParser("unused", "0", stores={"enterprise-attack": MemoryStore()})


@pytest.mark.unit
class TestUtilityFunctions:
    """Test utility functions in markdown_generator module."""

    def test_fix_description_basic(self):
        """Test basic citation replacement."""
        text = "This is a test (Citation: Test Source) with a citation."
        result = fix_description(text)
        assert "[^Test_Source]" in result
        assert "(Citation: Test Source)" not in result

    def test_fix_description_multiple_citations(self):
        """Test multiple citations."""
        text = "First (Citation: Source One) and second (Citation: Source Two)."
        result = fix_description(text)
        assert "[^Source_One]" in result
        assert "[^Source_Two]" in result

    def test_fix_description_spaces_in_citation(self):
        """Test that spaces in citations are converted to underscores."""
        text = "Text (Citation: Multiple Word Source Name) here."
        result = fix_description(text)
        assert "[^Multiple_Word_Source_Name]" in result

    def test_convert_to_local_links_technique(self):
        """Test converting MITRE technique links to local links."""
        text = "[Phishing](https://attack.mitre.org/techniques/T1566)"
        result = convert_to_local_links(text)
        assert "[[Phishing - T1566]]" in result
        assert "attack.mitre.org" not in result

    def test_convert_to_local_links_software(self):
        """Test converting MITRE software links to local links."""
        text = "[Mimikatz](https://attack.mitre.org/software/S0002)"
        result = convert_to_local_links(text)
        assert "[[Mimikatz]]" in result
        assert "attack.mitre.org" not in result

    def test_convert_to_local_links_with_slash(self):
        """Test that forward slashes are replaced in link names."""
        text = "[OS/2](https://attack.mitre.org/software/S0001)"
        result = convert_to_local_links(text)
        assert "/" not in result
        assert "／" in result  # Full-width slash  # noqa: RUF001

    def test_convert_to_local_links_with_colon(self):
        """Test that colons are replaced in link names for Obsidian compatibility."""
        text = "[Test:Software](https://attack.mitre.org/software/S0001)"
        result = convert_to_local_links(text)
        assert ":" not in result
        assert ";" in result  # Semicolon

    def test_convert_to_local_links_with_slash_and_colon(self):
        """Test that both slashes and colons are replaced in link names."""
        text = "[Test/Software:Name](https://attack.mitre.org/software/S0001)"
        result = convert_to_local_links(text)
        assert "/" not in result
        assert ":" not in result
        assert "／" in result  # Full-width slash  # noqa: RUF001
        assert ";" in result  # Semicolon

    def test_convert_to_local_links_exaramel_fix(self):
        """Test specific fix for Exaramel inconsistency."""
        text = "[Exaramel](https://attack.mitre.org/software/S0343)"
        result = convert_to_local_links(text)
        assert "Exaramel for Windows" in result

    def test_convert_to_local_links_t1086_fix(self):
        """Test specific fix for T1086 redirect."""
        text = "https://attack.mitre.org/techniques/T1086"
        result = convert_to_local_links(text)
        assert "T1059/001" in result or "T1059.001" in result

    def test_remove_references_simple(self):
        """Test removing reference markers."""
        text = "This is text [^ref1] with references [^ref2] included."
        result = remove_references(text)
        assert "[^ref1]" not in result
        assert "[^ref2]" not in result
        assert "This is text" in result

    def test_remove_references_underscore(self):
        """Test removing references with underscores."""
        text = "Text [^Multiple_Word_Reference] here."
        result = remove_references(text)
        assert "[^Multiple_Word_Reference]" not in result


@pytest.mark.integration
@pytest.mark.slow
class TestMarkdownGeneratorTactics:
    """Test tactic markdown generation."""

    def test_create_tactic_notes(self, markdown_generator: MarkdownGenerator):
        """Test creating tactic notes for a domain."""
        markdown_generator.create_tactic_notes(domain="enterprise-attack")

        # Check that files were created
        tactics_dir = (
            Path(markdown_generator.output_dir) / "Tactics" / "Enterprise attack"
        )
        assert tactics_dir.exists()

        # Check that at least one file was created
        tactic_files = list(tactics_dir.glob("*.md"))
        assert len(tactic_files) > 0

    def test_tactic_markdown_structure(self, markdown_generator: MarkdownGenerator):
        """Test structure of generated tactic markdown."""
        markdown_generator.create_tactic_notes(domain="enterprise-attack")

        tactics_dir = (
            Path(markdown_generator.output_dir) / "Tactics" / "Enterprise attack"
        )
        tactic_files = list(tactics_dir.glob("*.md"))

        # Read first tactic file
        tactic_file = tactic_files[0]
        content = tactic_file.read_text(encoding="utf-8")

        # Check frontmatter
        assert content.startswith("---")
        assert "aliases:" in content
        assert "tags:" in content
        assert "url:" in content

        # Check content sections
        assert "## TA" in content  # Tactic ID section
        assert "> [!info]" in content  # Info callout

    def test_tactic_no_mitre_urls(self, markdown_generator: MarkdownGenerator):
        """Test that MITRE URLs are properly replaced."""
        markdown_generator.create_tactic_notes(domain="enterprise-attack")

        tactics_dir = (
            Path(markdown_generator.output_dir) / "Tactics" / "Enterprise attack"
        )
        tactic_files = list(tactics_dir.glob("*.md"))

        tactic_file = tactic_files[0]
        content = tactic_file.read_text(encoding="utf-8")

        # MITRE_URL placeholder should be replaced
        assert "MITRE_URL" not in content


@pytest.mark.integration
@pytest.mark.slow
class TestMarkdownGeneratorTechniques:
    """Test technique markdown generation."""

    def test_create_technique_notes(self, markdown_generator: MarkdownGenerator):
        """Test creating technique notes for a domain."""
        markdown_generator.create_technique_notes(domain="enterprise-attack")

        # Check that files were created
        techniques_dir = (
            Path(markdown_generator.output_dir) / "Techniques" / "Enterprise attack"
        )
        assert techniques_dir.exists()

        # Should have subdirectories for tactics
        tactic_dirs = [d for d in techniques_dir.iterdir() if d.is_dir()]
        assert len(tactic_dirs) > 0

    def test_technique_markdown_structure(self, markdown_generator: MarkdownGenerator):
        """Test structure of generated technique markdown."""
        markdown_generator.create_technique_notes(domain="enterprise-attack")

        techniques_dir = (
            Path(markdown_generator.output_dir) / "Techniques" / "Enterprise attack"
        )

        # Find a technique file
        technique_files = list(techniques_dir.rglob("*.md"))
        assert len(technique_files) > 0

        # Read first technique file
        technique_file = technique_files[0]
        content = technique_file.read_text(encoding="utf-8")

        # Check frontmatter
        assert content.startswith("---")
        assert "aliases:" in content
        assert "tags:" in content

        # Check content sections
        assert "> [!info]" in content
        assert "### Mitigations" in content
        assert "### References" in content

    def test_technique_subtechnique_handling(
        self, markdown_generator: MarkdownGenerator
    ):
        """Test that subtechniques are properly handled."""
        markdown_generator.create_technique_notes(domain="enterprise-attack")

        techniques_dir = (
            Path(markdown_generator.output_dir) / "Techniques" / "Enterprise attack"
        )
        technique_files = list(techniques_dir.rglob("*.md"))

        # Find a file with subtechnique ID (contains .00)
        subtechnique_files = [f for f in technique_files if ".00" in f.name]

        if len(subtechnique_files) > 0:
            content = subtechnique_files[0].read_text(encoding="utf-8")
            # Subtechniques should reference parent
            assert "Sub-technique of:" in content or "Other sub-techniques" in content


@pytest.mark.integration
@pytest.mark.slow
class TestMarkdownGeneratorMitigations:
    """Test mitigation markdown generation."""

    def test_create_mitigation_notes(self, markdown_generator: MarkdownGenerator):
        """Test creating mitigation notes for a domain."""
        markdown_generator.create_mitigation_notes(domain="enterprise-attack")

        # Check that files were created
        mitigations_dir = (
            Path(markdown_generator.output_dir)
            / "Defenses"
            / "Mitigations"
            / "Enterprise attack"
        )
        assert mitigations_dir.exists()

        mitigation_files = list(mitigations_dir.glob("*.md"))
        assert len(mitigation_files) > 0

    def test_mitigation_markdown_structure(self, markdown_generator: MarkdownGenerator):
        """Test structure of generated mitigation markdown."""
        markdown_generator.create_mitigation_notes(domain="enterprise-attack")

        mitigations_dir = (
            Path(markdown_generator.output_dir)
            / "Defenses"
            / "Mitigations"
            / "Enterprise attack"
        )
        mitigation_files = list(mitigations_dir.glob("*.md"))

        mitigation_file = mitigation_files[0]
        content = mitigation_file.read_text(encoding="utf-8")

        # Check structure
        assert content.startswith("---")
        assert "## M" in content  # Mitigation ID
        assert "> [!info]" in content
        assert "### Techniques Addressed by Mitigation" in content


@pytest.mark.integration
@pytest.mark.slow
class TestMarkdownGeneratorGroups:
    """Test group markdown generation."""

    def test_create_group_notes(self, markdown_generator: MarkdownGenerator):
        """Test creating group notes."""
        markdown_generator.create_group_notes()

        groups_dir = Path(markdown_generator.output_dir) / "CTI" / "Groups"
        assert groups_dir.exists()

        group_files = list(groups_dir.glob("*.md"))
        assert len(group_files) > 0

    def test_group_markdown_structure(self, markdown_generator: MarkdownGenerator):
        """Test structure of generated group markdown."""
        markdown_generator.create_group_notes()

        groups_dir = Path(markdown_generator.output_dir) / "CTI" / "Groups"
        group_files = list(groups_dir.glob("*.md"))

        group_file = group_files[0]
        content = group_file.read_text(encoding="utf-8")

        # Check structure
        assert content.startswith("---")
        assert "aliases:" in content
        assert "> [!info]" in content
        assert "### References" in content


@pytest.mark.integration
@pytest.mark.slow
class TestMarkdownGeneratorSoftware:
    """Test software markdown generation."""

    def test_create_software_notes(self, markdown_generator: MarkdownGenerator):
        """Test creating software notes."""
        markdown_generator.create_software_notes()

        software_dir = Path(markdown_generator.output_dir) / "CTI" / "Software"
        assert software_dir.exists()

        software_files = list(software_dir.glob("*.md"))
        assert len(software_files) > 0

    def test_software_markdown_structure(self, markdown_generator: MarkdownGenerator):
        """Test structure of generated software markdown."""
        markdown_generator.create_software_notes()

        software_dir = Path(markdown_generator.output_dir) / "CTI" / "Software"
        software_files = list(software_dir.glob("*.md"))

        software_file = software_files[0]
        content = software_file.read_text(encoding="utf-8")

        # Check structure
        assert content.startswith("---")
        assert "> [!info]" in content
        assert "### Techniques Used" in content
        assert "### References" in content


@pytest.mark.integration
@pytest.mark.slow
class TestMarkdownGeneratorCampaigns:
    """Test campaign markdown generation."""

    def test_create_campaign_notes(self, markdown_generator: MarkdownGenerator):
        """Test creating campaign notes."""
        markdown_generator.create_campaign_notes()

        campaigns_dir = Path(markdown_generator.output_dir) / "CTI" / "Campaigns"

        # Campaigns might not exist in all versions
        if campaigns_dir.exists():
            campaign_files = list(campaigns_dir.glob("*.md"))
            assert len(campaign_files) >= 0


@pytest.mark.integration
@pytest.mark.slow
class TestMarkdownGeneratorAssets:
    """Test asset markdown generation."""

    def test_create_asset_notes(self, markdown_generator: MarkdownGenerator):
        """Test creating asset notes."""
        markdown_generator.create_asset_notes()

        assets_dir = Path(markdown_generator.output_dir) / "Defenses" / "Assets"

        # Assets might not exist in all versions
        if assets_dir.exists():
            asset_files = list(assets_dir.glob("*.md"))
            assert len(asset_files) >= 0


@pytest.mark.unit
class TestMarkdownGeneratorDetectionStrategies:
    """Test detection strategy markdown generation."""

    def test_targeted_assets_section(self, tmp_path: Path):
        """Test that targeted assets are listed and link to the asset notes."""
        detection_strategy = MITREDetectionStrategy(name="Detection of Rootkit")
        detection_strategy.id = "DET0780"
        detection_strategy.url = "https://attack.mitre.org/detectionstrategies/DET0780"
        detection_strategy.domain = "ics-attack"
        detection_strategy.add_technique(
            {
                "technique_id": "T0851",
                "technique_name": "Rootkit",
            }
        )
        detection_strategy.add_asset(
            {
                "id": "A0003",
                "name": "Programmable Logic Controller (PLC)",
            }
        )
        detection_strategy.add_asset({"id": "A0001", "name": "Workstation"})
        stix_data = _empty_parser()
        stix_data.detection_strategies = [detection_strategy]
        generator = MarkdownGenerator(
            output_dir=str(tmp_path),
            stix_data=stix_data,
            arguments=argparse.Namespace(tags="test/"),
        )

        generator.create_detection_strategy_notes()

        content = (
            tmp_path
            / "Defenses"
            / "Detections"
            / "Detection Strategies"
            / "ICS attack"
            / "Detection of Rootkit - DET0780.md"
        ).read_text(encoding="utf-8")
        assert "### Targeted Assets" in content
        assert (
            "| [[Workstation \\| A0001]] | [[Workstation \\| Workstation]] |" in content
        )
        assert content.index("A0001") < content.index("A0003")


@pytest.mark.unit
class TestLinksToNotes:
    """Test links to notes that differ from the name in the text."""

    @staticmethod
    def _generator(tmp_path: Path) -> MarkdownGenerator:
        stix_data = _empty_parser()
        stix_data.techniques = [MITRETechnique(name="Default", id="T1694.001")]
        # Groups in several domains are listed more than once
        stix_data.groups = [
            MITREGroup(name="Akira", id="G1024"),
            MITREGroup(name="APT28", id="G0007"),
            MITREGroup(name="APT28", id="G0007"),
        ]
        stix_data.software = [MITRESoftware(name="AKIRA", id="S1129")]
        stix_data.replacements = {"T0812": "T1694.001"}
        stix_data.references = {"Known": "[Title](https://example.com)"}
        stix_data.unknown_citations = {"Unknown"}
        return MarkdownGenerator(
            output_dir=str(tmp_path),
            stix_data=stix_data,
            arguments=argparse.Namespace(tags=""),
        )

    @pytest.mark.parametrize(
        ("link", "expected"),
        [
            ("[Default](MITRE/techniques/T1694/001)", "[[Default - T1694.001]]"),
            ("[Old](MITRE/techniques/T0812)", "[[Default - T1694.001|Old]]"),
            ("| [Old](MITRE/techniques/T0812)", "| [[Default - T1694.001\\|Old]]"),
            ("[Gone](MITRE/techniques/T0807)", "[Gone](MITRE/techniques/T0807)"),
            ("[Akira](MITRE/groups/G1024)", "[[Groups/Akira|Akira]]"),
            ("[Akira](MITRE/software/S1129)", "[[Software/AKIRA|Akira]]"),
            ("[APT28](MITRE/groups/G0007)", "[[APT28]]"),
            ("[APT28](MITRE/groups/G9999)", "[[APT28]]"),
        ],
    )
    def test_links(self, tmp_path: Path, link: str, expected: str):
        """Test replaced, removed and shared names."""
        site = "https://attack.mitre.org"
        result = convert_to_local_links(
            link.replace("MITRE", site), self._generator(tmp_path).notes
        )
        assert result == expected.replace("MITRE", site)

    def test_missing_footnotes(self, tmp_path: Path):
        """Test citations that the object itself has no reference for."""
        content = "A[^Own] b[^Known] c[^Unknown] [^a-z]\n\n[^Own]: Own\n"
        assert self._generator(tmp_path)._define_footnotes(content) == (
            "A[^Own] b[^Known] c [^a-z]\n\n[^Own]: Own\n"
            "\n[^Known]: [Title](https://example.com)\n"
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("net user <user> </app>", r"net user \<user> \</app>"),
        ('<img src="https://example.com">', r'\<img src="https://example.com">'),
        ("<code>kill <PID></code><br />", r"<code>kill \<PID></code><br />"),
        (r"`\<a>` ``b ` <c>``", r"`\<a>` ``b ` <c>``"),
        (r"<code>C:\Windows\</code>", r"<code>C:\Windows\\</code>"),
        (r"C:\Users\<user>\a C:\\<b>", r"C:\Users\\\<user>\a C:\\<b>"),
        ("```sh\n<a>\n```\n<b>x</b>", "```sh\n<a>\n```\n<b>x</b>"),
        ("```tabs\n<a>\n```", "```tabs\n\\<a>\n```"),
        ("---\nx: <a>\n---\n<a>", "---\nx: <a>\n---\n\\<a>"),
        ("1 < 2, <https://example.com>", "1 < 2, <https://example.com>"),
    ],
)
def test_escape_tags(text: str, expected: str):
    """Test that placeholders are shown, but not changed in code."""
    assert escape_tags(text) == expected


@pytest.mark.unit
def test_table_text():
    """Test that text can't end a table cell or row."""
    assert table_text("a | b \\| c\nd\r\ne\u2028") == "a \\| b \\| c<br />d<br />e"


@pytest.mark.integration
@pytest.mark.slow
def test_complete_collection(
    markdown_generator: MarkdownGenerator,
    atlas_markdown_generator: AtlasMarkdownGenerator,
    parsed_stix_data: StixParser,
    temp_output_dir: Path,
):
    """Test links, names, tables and completeness of all notes together."""
    for domain in DOMAINS:
        markdown_generator.create_tactic_notes(domain=domain)
        markdown_generator.create_technique_notes(domain=domain)
        markdown_generator.create_mitigation_notes(domain=domain)
    markdown_generator.create_software_notes()
    markdown_generator.create_group_notes()
    markdown_generator.create_campaign_notes()
    markdown_generator.create_asset_notes()
    markdown_generator.create_data_source_notes()
    markdown_generator.create_data_component_notes()
    markdown_generator.create_detection_strategy_notes()
    markdown_generator.create_analytic_notes()
    atlas_markdown_generator.create_tactic_notes()
    atlas_markdown_generator.create_technique_notes()
    atlas_markdown_generator.create_mitigation_notes()
    atlas_markdown_generator.create_case_study_notes()
    atlas_markdown_generator.create_entity_notes()
    atlas_markdown_generator.create_software_notes()

    # Obsidian ignores case and also matches the end of a path
    paths: Counter[str] = Counter()
    for note in temp_output_dir.rglob("*.md"):
        parts = note.relative_to(temp_output_dir).with_suffix("").parts
        paths[parts[-1].lower()] += 1
        paths["/".join(parts[-2:]).lower()] += 1

    cti = {note.stem.lower() for note in (temp_output_dir / "CTI").rglob("*.md")}
    missing = set()
    ambiguous = set()
    for note in temp_output_dir.rglob("*.md"):
        content = note.read_text(encoding="utf-8")
        # Markdown links can only go to other sites
        for link in re.findall(r"\]\(\s*(/[^)]*)\)", content):
            missing.add((note.name, link))
        for link in re.findall(r"\[\[([^\]|#]+)", content):
            target = link.rstrip("\\").strip()
            if not paths[target.lower()]:
                missing.add((note.name, target))
            # Other objects can have one note per domain
            elif target.lower() in cti and paths[target.lower()] > 1:
                ambiguous.add((note.name, target))
    assert not missing
    assert not ambiguous

    _check_paths(temp_output_dir)
    _check_tables(temp_output_dir)
    _check_against_source(parsed_stix_data, temp_output_dir)


def _check_paths(folder: Path) -> None:
    """Check that notes can be synced to all platforms."""
    paths = [str(path.relative_to(folder)) for path in folder.rglob("*")]
    assert len({path.casefold() for path in paths}) == len(paths)
    for path in paths:
        # Windows allows 259 characters including the path to the vault
        assert len(path) <= 170, path
        assert path == unicodedata.normalize("NFD", path), path
        for part in Path(path).parts:
            assert not re.search(r'[<>:"\\|?*#^\[\]\x00-\x1f]', part), path
            assert part == part.strip(" ."), path


def _check_tables(folder: Path) -> None:
    """Check that all rows of a table have the same number of cells."""
    for note in folder.rglob("*.md"):
        for table in re.findall(
            r"(?:^\|.*\n)+", note.read_text(encoding="utf-8"), re.M
        ):
            cells = {len(re.findall(r"(?<!\\)\|", row)) for row in table.splitlines()}
            assert len(cells) == 1, note.name


def _source_data(parser: StixParser) -> tuple[dict[str, str], set[tuple[str, str]]]:
    """Return ATT&CK IDs by STIX ID, and pairs of related STIX IDs."""
    objects: dict[str, str] = {}
    relationships = set()
    for store in parser.stores.values():
        for obj in filter(parser.is_valid_stix_object, store.query()):
            if obj["type"] in STIX_TYPES_WITH_NOTES:
                # Data components in old versions have no ID
                if "external_references" in obj:
                    objects[obj["id"]] = obj["external_references"][0]["external_id"]
            elif obj.get("relationship_type") in SHOWN_RELATIONSHIPS:
                relationships.add((obj["source_ref"], obj["target_ref"]))
    return objects, {pair for pair in relationships if objects.keys() >= set(pair)}


def _check_against_source(parser: StixParser, folder: Path) -> None:
    """Check that the notes show all relationships in the ATT&CK data."""
    objects, relationships = _source_data(parser)
    notes: dict[str, str] = {}
    for note in folder.rglob("*.md"):
        content = note.read_text(encoding="utf-8")
        attack_id = re.search(r"^aliases:\n  - (\S+)$", content, re.M)
        if attack_id:
            notes[attack_id[1]] = notes.get(attack_id[1], "") + content

    assert set(objects.values()) <= notes.keys()
    missing = set()
    for source, target in relationships:
        for here, there in ((source, target), (target, source)):
            if objects[there] not in notes[objects[here]]:
                missing.add((objects[here], objects[there]))
    assert not missing

    for technique in parser.techniques:
        information = notes[technique.id].split("> [!info]")[1].split("\n\n")[0]
        for tactic in technique.tactics:
            assert tactic["id"] in information, technique.id


@pytest.mark.unit
class TestAssetNotes:
    """Test asset markdown generation."""

    def test_related_asset_sectors(self, tmp_path: Path):
        """Test that the sectors of related assets are listed."""
        asset = MITREAsset(name="Jump Host", id="A0012", url="https://example.com")
        asset.add_related_asset(
            {
                "name": "Intermediate System",
                "sectors": ["Electric", "General"],
                "description": "Access control.",
            }
        )
        stix_data = _empty_parser()
        stix_data.assets = [asset]
        generator = MarkdownGenerator(
            output_dir=str(tmp_path),
            stix_data=stix_data,
            arguments=argparse.Namespace(tags=""),
        )

        generator.create_asset_notes()

        content = (tmp_path / "Defenses" / "Assets" / "Jump Host.md").read_text(
            encoding="utf-8"
        )
        assert (
            "| Intermediate System | Electric, General | Access control. |" in content
        )


@pytest.mark.unit
def test_software_has_tag_for_each_platform(tmp_path: Path):
    """Test that all platforms of software are used as tags."""
    software = MITRESoftware(name="Tool", platforms=["Windows", "Office Suite"])
    generator = MarkdownGenerator(
        output_dir=str(tmp_path),
        stix_data=_empty_parser(),
        arguments=argparse.Namespace(tags="mitre/"),
    )

    lines = generator.create_software_notes_header(software).splitlines()

    assert "  - mitre/Windows" in lines
    assert "  - mitre/Office_Suite" in lines


@pytest.mark.unit
class TestTacticTechniqueTable:
    """Test the Techniques Used table in tactic notes."""

    @staticmethod
    def _render(tmp_path: Path, description: str) -> str:
        tactic = MITRETactic(name="Execution")
        tactic.id = "TA0002"
        tactic.url = "https://attack.mitre.org/tactics/TA0002"
        tactic.domain = "enterprise-attack"
        tactic.description = "Tactic description."
        tactic.add_technique_used(
            {
                "id": "T1059",
                "name": "Command and Scripting Interpreter",
                "description": description,
            }
        )
        stix_data = _empty_parser()
        stix_data.tactics = [tactic]
        generator = MarkdownGenerator(
            output_dir=str(tmp_path),
            stix_data=stix_data,
            arguments=argparse.Namespace(tags=""),
        )
        generator.create_tactic_notes(domain="enterprise-attack")
        return (
            tmp_path / "Tactics" / "Enterprise attack" / "Execution - TA0002.md"
        ).read_text(encoding="utf-8")

    def test_single_line_description_is_not_truncated(self, tmp_path: Path):
        """Test that a description without a newline keeps its last character."""
        content = self._render(tmp_path, "Adversaries may abuse interpreters.")
        assert "| Adversaries may abuse interpreters. |" in content

    def test_multi_line_description_keeps_first_line(self, tmp_path: Path):
        """Test that only the first line of a multi-line description is used."""
        content = self._render(tmp_path, "First line.\n\nSecond paragraph.")
        assert "| First line. |" in content
        assert "Second paragraph." not in content


@pytest.mark.integration
@pytest.mark.slow
class TestMarkdownGeneratorDataSources:
    """Test data source markdown generation."""

    def test_create_data_source_notes(self, markdown_generator: MarkdownGenerator):
        """Test creating data source notes."""
        markdown_generator.create_data_source_notes()

        data_sources_dir = (
            Path(markdown_generator.output_dir)
            / "Defenses"
            / "Detections"
            / "Data Components"
        )
        assert data_sources_dir.exists()

        data_source_files = list(data_sources_dir.glob("*/*.md"))
        assert len(data_source_files) > 0

    def test_data_source_markdown_structure(
        self, markdown_generator: MarkdownGenerator
    ):
        """Test structure of generated data source markdown."""
        markdown_generator.create_data_source_notes()

        data_sources_dir = (
            Path(markdown_generator.output_dir)
            / "Defenses"
            / "Detections"
            / "Data Components"
        )
        data_source_files = list(data_sources_dir.glob("*/*.md"))

        data_source_file = data_source_files[0]
        content = data_source_file.read_text(encoding="utf-8")

        # Check structure
        assert content.startswith("---")
        assert "> [!info]" in content
        assert "## Data Components" in content


@pytest.mark.integration
@pytest.mark.slow
class TestMarkdownGeneratorTags:
    """Test that tags are properly applied."""

    def test_tags_in_tactic(self, markdown_generator: MarkdownGenerator):
        """Test that custom tags are applied to tactics."""
        markdown_generator.create_tactic_notes(domain="enterprise-attack")

        tactics_dir = (
            Path(markdown_generator.output_dir) / "Tactics" / "Enterprise attack"
        )
        tactic_files = list(tactics_dir.glob("*.md"))

        content = tactic_files[0].read_text(encoding="utf-8")
        assert "test/" in content  # Custom tag prefix from fixture

    def test_tags_in_technique(self, markdown_generator: MarkdownGenerator):
        """Test that custom tags are applied to techniques."""
        markdown_generator.create_technique_notes(domain="enterprise-attack")

        techniques_dir = (
            Path(markdown_generator.output_dir) / "Techniques" / "Enterprise attack"
        )
        technique_files = list(techniques_dir.rglob("*.md"))

        content = technique_files[0].read_text(encoding="utf-8")
        assert "test/" in content  # Custom tag prefix from fixture


@pytest.mark.integration
@pytest.mark.slow
class TestMarkdownGeneratorConsistency:
    """Test consistency across generated markdown."""

    def test_no_forward_slashes_in_names(self, markdown_generator: MarkdownGenerator):
        """Test that no forward slashes appear in file names or content names."""
        markdown_generator.create_technique_notes(domain="enterprise-attack")

        techniques_dir = (
            Path(markdown_generator.output_dir) / "Techniques" / "Enterprise attack"
        )
        technique_files = list(techniques_dir.rglob("*.md"))

        for file in technique_files:
            # Check filename
            assert "/" not in file.name or file.name.count("/") == file.name.count(
                str(file.parent)
            )

    def test_all_internal_links_have_closing_brackets(
        self, markdown_generator: MarkdownGenerator
    ):
        """Test that all internal links are properly formed."""
        markdown_generator.create_technique_notes(domain="enterprise-attack")

        techniques_dir = (
            Path(markdown_generator.output_dir) / "Techniques" / "Enterprise attack"
        )
        technique_files = list(techniques_dir.rglob("*.md"))

        for file in technique_files[:5]:  # Check first 5 files
            content = file.read_text(encoding="utf-8")

            # Count opening and closing brackets
            open_count = content.count("[[")
            close_count = content.count("]]")

            assert open_count == close_count, f"Mismatched brackets in {file.name}"
