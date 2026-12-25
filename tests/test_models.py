"""Unit tests for MITRE ATT&CK model classes."""

from __future__ import annotations

import pytest
import yaml

from obsidian_mitre_attack.models import (
    MITREAsset,
    MITRECampaign,
    MITREDataSource,
    MITREDetectionStrategy,
    MITREGroup,
    MITREMitigation,
    MITREObject,
    MITRESoftware,
    MITRETactic,
    MITRETechnique,
    sanitize_name,
    title_alias,
)


@pytest.mark.unit
def test_sanitize_name():
    """Test that characters not allowed in links and file names are replaced."""
    assert sanitize_name("A/B: C") == "A／B; C"  # noqa: RUF001


@pytest.mark.unit
class TestMITREObject:
    """Test the base MITREObject class."""

    def test_initialization(self):
        """Test basic object initialization."""
        obj = MITREObject(name="Test Object")
        assert obj.name == "Test Object"
        assert obj.references == {}
        assert obj.internal_id == ""
        assert obj.domain == ""
        assert obj.url == ""

    def test_forward_slash_replacement(self):
        """Test that forward slashes are replaced with full-width slashes."""
        obj = MITREObject(name="Test/Object")
        assert obj.name == "Test／Object"  # noqa: RUF001
        assert "/" not in obj.name

    def test_colon_replacement(self):
        """Test that colons are replaced with semicolons for Obsidian compatibility."""
        obj = MITREObject(name="Test:Object")
        assert obj.name == "Test;Object"
        assert ":" not in obj.name

    def test_combined_slash_and_colon_replacement(self):
        """Test that both slashes and colons are replaced."""
        obj = MITREObject(name="Test/Object:Name")
        assert obj.name == "Test／Object;Name"  # noqa: RUF001
        assert "/" not in obj.name
        assert ":" not in obj.name

    def test_description_property(self):
        """Test description property getter and setter."""
        obj = MITREObject(name="Test")
        obj.description = "Test description"
        assert obj.description == "Test description"

    def test_id_property(self):
        """Test ID property getter and setter."""
        obj = MITREObject(name="Test")
        obj.id = "TEST-001"
        assert obj.id == "TEST-001"

    def test_references_property(self):
        """Test references property."""
        obj = MITREObject(name="Test")
        obj.add_reference(name="Test/Reference", url="https://example.com")
        assert "Test／Reference" in obj.references  # noqa: RUF001
        assert obj.references["Test／Reference"] == "https://example.com"  # noqa: RUF001

        obj.add_reference(name="Test:Reference", url="https://example.com")
        assert "Test;Reference" in obj.references

    def test_lists_are_not_shared_between_objects(self):
        """Test that each object gets its own collections."""
        first = MITREObject(name="First")
        first.add_reference(name="ref", url="https://example.com")
        first.add_external_references([{"name": "ref", "url": "https://example.com"}])
        second = MITREObject(name="Second")
        assert second.references == {}
        assert second.external_references == []

    def test_internal_id_property(self):
        """Test internal ID property."""
        obj = MITREObject(name="Test")
        obj.internal_id = "internal-test-001"
        assert obj.internal_id == "internal-test-001"

    def test_domain_property(self):
        """Test domain property."""
        obj = MITREObject(name="Test")
        obj.domain = "enterprise-attack"
        assert obj.domain == "enterprise-attack"

    def test_url_property(self):
        """Test URL property."""
        obj = MITREObject(name="Test")
        obj.url = "https://attack.mitre.org/test"
        assert obj.url == "https://attack.mitre.org/test"


@pytest.mark.unit
class TestMITRETactic:
    """Test the MITRETactic class."""

    def test_initialization(self):
        """Test tactic initialization."""
        tactic = MITRETactic(name="Initial Access")
        assert tactic.name == "Initial Access"
        assert tactic.version == ""
        assert tactic.created == ""
        assert tactic.modified == ""
        assert tactic.shortname == ""
        assert tactic.external_references == []
        assert tactic.techniques_used == []

    def test_version_property(self):
        """Test version property."""
        tactic = MITRETactic(name="Test")
        tactic.version = "1.0"
        assert tactic.version == "1.0"

    def test_created_property(self):
        """Test created date property."""
        tactic = MITRETactic(name="Test")
        tactic.created = "2023-01-01"
        assert tactic.created == "2023-01-01"

    def test_modified_property(self):
        """Test modified date property."""
        tactic = MITRETactic(name="Test")
        tactic.modified = "2023-06-01"
        assert tactic.modified == "2023-06-01"

    def test_shortname_property(self):
        """Test shortname property."""
        tactic = MITRETactic(name="Test")
        tactic.shortname = "initial-access"
        assert tactic.shortname == "initial-access"

    def test_external_references_skip_duplicate_names(self):
        """Test that external references are added once per name."""
        tactic = MITRETactic(name="Test")
        ref1 = {"name": "ref1", "url": "https://example.com/1"}
        ref2 = {"name": "ref2", "url": "https://example.com/2"}
        tactic.add_external_references([ref1, ref1])
        tactic.add_external_references([ref1, ref2])
        assert tactic.external_references == [ref1, ref2]

    def test_techniques_used_append(self):
        """Test that techniques used are appended."""
        tactic = MITRETactic(name="Test")
        tech1 = {"id": "T001", "name": "Technique 1"}
        tech2 = {"id": "T002", "name": "Technique 2"}
        tactic.add_technique_used(tech1)
        tactic.add_technique_used(tech2)
        assert len(tactic.techniques_used) == 2


@pytest.mark.unit
class TestMITRETechnique:
    """Test the MITRETechnique class."""

    def test_initialization(self):
        """Test technique initialization."""
        technique = MITRETechnique(name="Phishing")
        assert technique.name == "Phishing"
        assert technique.mitigations == []
        assert technique.is_subtechnique is False
        assert technique.subtechniques == []

    def test_is_subtechnique_property(self):
        """Test is_subtechnique property."""
        technique = MITRETechnique(name="Test")
        technique.is_subtechnique = True
        assert technique.is_subtechnique is True

    def test_platforms_property(self):
        """Test platforms property."""
        technique = MITRETechnique(name="Test")
        platforms = ["Windows", "Linux", "macOS"]
        technique.platforms = platforms
        assert technique.platforms == platforms

    def test_main_id_for_technique(self):
        """Test main_id for a main technique."""
        technique = MITRETechnique(name="Test")
        technique.id = "T1234"
        technique.is_subtechnique = False
        technique.main_id = "T1234"
        assert technique.main_id == "T1234"

    def test_main_id_for_subtechnique(self):
        """Test main_id for a subtechnique."""
        technique = MITRETechnique(name="Test")
        technique.id = "T1234.001"
        technique.is_subtechnique = True
        technique.main_id = "T1234"
        assert technique.main_id == "T1234"

    def test_mitigations_append(self):
        """Test that mitigations are appended."""
        technique = MITRETechnique(name="Test")
        mit1 = {"id": "M001", "name": "Mitigation 1"}
        mit2 = {"id": "M002", "name": "Mitigation 2"}
        technique.add_mitigation(mit1)
        technique.add_mitigation(mit2)
        assert len(technique.mitigations) == 2

    def test_subtechniques_append(self):
        """Test that subtechniques are appended."""
        technique = MITRETechnique(name="Test")
        sub1 = {"id": "T1234.001", "name": "Sub 1"}
        sub2 = {"id": "T1234.002", "name": "Sub 2"}
        technique.add_subtechnique(sub1)
        technique.add_subtechnique(sub2)
        assert len(technique.subtechniques) == 2


@pytest.mark.unit
class TestMITREMitigation:
    """Test the MITREMitigation class."""

    def test_initialization(self):
        """Test mitigation initialization."""
        mitigation = MITREMitigation(name="User Training")
        assert mitigation.name == "User Training"
        assert mitigation.mitigates == []

    def test_mitigates_append(self):
        """Test that mitigated techniques are appended."""
        mitigation = MITREMitigation(name="Test")
        tech1 = {"id": "T001", "name": "Technique 1"}
        tech2 = {"id": "T002", "name": "Technique 2"}
        mitigation.add_mitigated_technique(tech1)
        mitigation.add_mitigated_technique(tech2)
        assert len(mitigation.mitigates) == 2


@pytest.mark.unit
class TestMITREGroup:
    """Test the MITREGroup class."""

    def test_initialization(self):
        """Test group initialization."""
        group = MITREGroup(name="APT28")
        assert group.name == "APT28"
        assert group.aliases == []
        assert group.software_used == []
        assert group.techniques_used == []

    def test_aliases_property(self):
        """Test aliases property."""
        group = MITREGroup(name="Test")
        aliases = ["Alias1", "Alias2", "Alias3"]
        group.aliases = aliases
        assert group.aliases == aliases

    def test_software_used_append(self):
        """Test that software used is appended."""
        group = MITREGroup(name="Test")
        soft1 = {"id": "S001", "name": "Software 1"}
        soft2 = {"id": "S002", "name": "Software 2"}
        group.add_software_used(soft1)
        group.add_software_used(soft2)
        assert len(group.software_used) == 2


@pytest.mark.unit
class TestMITRESoftware:
    """Test the MITRESoftware class."""

    def test_initialization(self):
        """Test software initialization."""
        software = MITRESoftware(name="Mimikatz")
        assert software.name == "Mimikatz"
        assert software.platforms == []
        assert software.groups_using == []
        assert software.techniques_used == []

    def test_type_property(self):
        """Test type property."""
        software = MITRESoftware(name="Test")
        software.type = "malware"
        assert software.type == "malware"


@pytest.mark.unit
class TestMITRECampaign:
    """Test the MITRECampaign class."""

    def test_initialization(self):
        """Test campaign initialization."""
        campaign = MITRECampaign(name="Operation X")
        assert campaign.name == "Operation X"
        assert campaign.aliases == []
        assert campaign.groups == []
        assert campaign.software_used == []
        assert campaign.techniques_used == []

    def test_first_seen_property(self):
        """Test first_seen property."""
        campaign = MITRECampaign(name="Test")
        campaign.first_seen = "2023-01-01"
        assert campaign.first_seen == "2023-01-01"

    def test_last_seen_property(self):
        """Test last_seen property."""
        campaign = MITRECampaign(name="Test")
        campaign.last_seen = "2023-12-31"
        assert campaign.last_seen == "2023-12-31"


@pytest.mark.unit
class TestMITREAsset:
    """Test the MITREAsset class."""

    def test_initialization(self):
        """Test asset initialization."""
        asset = MITREAsset(name="Network")
        assert asset.name == "Network"
        assert asset.related_assets == []
        assert asset.techniques_used == []
        assert asset.platforms == []
        assert asset.sectors == []


@pytest.mark.unit
class TestMITREDataSource:
    """Test the MITREDataSource class."""

    def test_initialization(self):
        """Test data source initialization."""
        data_source = MITREDataSource(name="Process Monitoring")
        assert data_source.name == "Process Monitoring"
        assert data_source.data_components == []
        assert data_source.platforms == []

    def test_data_components_append(self):
        """Test that data components are appended."""
        data_source = MITREDataSource(name="Test")
        comp1 = {"name": "Component 1"}
        comp2 = {"name": "Component 2"}
        data_source.add_data_component(comp1)
        data_source.add_data_component(comp2)
        assert len(data_source.data_components) == 2


@pytest.mark.unit
class TestMITREDetectionStrategy:
    """Test the MITREDetectionStrategy class."""

    def test_assets_append(self):
        """Test that targeted assets are appended."""
        detection_strategy = MITREDetectionStrategy(name="Test")
        assert detection_strategy.assets == []
        detection_strategy.add_asset({"id": "A0001", "name": "Workstation"})
        detection_strategy.add_asset({"id": "A0003", "name": "PLC"})
        assert len(detection_strategy.assets) == 2


@pytest.mark.unit
class TestNames:
    """Test names that have to work as file names on all platforms."""

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("I/O: Image", "I／O; Image"),  # noqa: RUF001
            ('a<b>c"d|e\\f[g]', "a(b)c'd-e-f(g)"),
            ("What? *C#*^", "What C"),
            ("Process Doppelg\u00e4nging", "Process Doppelganging"),
            ("Process Doppelga\u0308nging", "Process Doppelganging"),
            ("  .hidden \t name\n", "hidden name"),
            ("CON", "_CON"),
            ("com1.x", "_com1.x"),
            ("Console", "Console"),
            ("S.O.V.A.", "S.O.V.A."),
            ("x" * 90, "x" * 80),
            ("word " * 16 + "(more words here)", ("word " * 16).strip()),
            (
                "word " * 10 + "(an open parenthesis that is cut)",
                ("word " * 10).strip(),
            ),
        ],
    )
    def test_sanitize_name(self, name: str, expected: str):
        """Test characters, accents, reserved names and length."""
        result = sanitize_name(name)
        assert result == expected
        assert sanitize_name(result) == result

    def test_title_keeps_full_name(self):
        """Test that the full name is an alias if the note has another name."""
        name = 'A "quoted": ' + "word " * 20
        obj = MITREObject(name=name)
        assert len(obj.name) <= 80
        assert yaml.safe_load("\n".join(title_alias(obj))) == [name.strip()]
        assert title_alias(MITREObject(name="Plain")) == []
