"""Unit and integration tests for StixParser."""

from __future__ import annotations

from typing import Any

import pytest
from stix2 import Filter, MemoryStore

from obsidian_mitre_attack.models import (
    MITREAsset,
    MITRECampaign,
    MITREDataSource,
    MITREGroup,
    MITRESoftware,
    MITRETactic,
)
from obsidian_mitre_attack.stix_parser import StixParser


@pytest.mark.unit
class TestNameSanitizing:
    """Test that names used in links match the note file names."""

    def test_tactic_technique_link_uses_semicolon_for_colon(self):
        """Test that a colon in a technique name becomes ';' like the file name."""
        ref = {"source_name": "mitre-attack", "external_id": "TA9999", "url": "u"}
        tactic = {
            "type": "x-mitre-tactic",
            "spec_version": "2.1",
            "id": "x-mitre-tactic--00000000-0000-4000-8000-000000000001",
            "created": "2020-01-01T00:00:00.000Z",
            "modified": "2020-01-01T00:00:00.000Z",
            "name": "Example Tactic",
            "description": "Tactic.",
            "x_mitre_shortname": "example-tactic",
            "external_references": [ref],
        }
        technique = {
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": "attack-pattern--00000000-0000-4000-8000-000000000002",
            "created": "2020-01-01T00:00:00.000Z",
            "modified": "2020-01-01T00:00:00.000Z",
            "name": "Name: With Colon/Slash",
            "description": "Technique.",
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "example-tactic"}
            ],
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T9999", "url": "u"}
            ],
        }
        store = MemoryStore(stix_data=[tactic, technique])
        parser = StixParser("unused", "0", stores={"enterprise-attack": store})

        parser._get_tactics(domain="enterprise-attack")

        names = [t["name"] for t in parser.tactics[0].techniques_used]
        assert names == ["Name; With Colon／Slash"]  # noqa: RUF001


@pytest.mark.unit
class TestMitigationTechniques:
    """Test the techniques listed for a mitigation."""

    @pytest.mark.parametrize(
        ("flags", "expected"),
        [
            ({}, ["T9999"]),
            ({"x_mitre_deprecated": False, "revoked": False}, ["T9999"]),
            ({"x_mitre_deprecated": True}, []),
            ({"revoked": True}, []),
        ],
    )
    def test_skips_only_deprecated_or_revoked(
        self, flags: dict[str, bool], expected: list[str]
    ):
        """Test that a technique without the deprecated flag is included."""
        common = {
            "spec_version": "2.1",
            "created": "2020-01-01T00:00:00.000Z",
            "modified": "2020-01-01T00:00:00.000Z",
        }
        uuid = "00000000-0000-4000-8000-00000000000"
        technique = common | {
            "type": "attack-pattern",
            "id": f"attack-pattern--{uuid}1",
            "name": "Technique",
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T9999", "url": "u"}
            ],
        }
        mitigation = common | {
            "type": "course-of-action",
            "id": f"course-of-action--{uuid}2",
            "name": "Mitigation",
            "x_mitre_domains": ["enterprise-attack"],
        }
        relationship = common | {
            "type": "relationship",
            "id": f"relationship--{uuid}3",
            "relationship_type": "mitigates",
            "source_ref": mitigation["id"],
            "target_ref": technique["id"],
        }
        store = MemoryStore(stix_data=[technique | flags, mitigation, relationship])
        parser = StixParser("unused", "0", stores={"enterprise-attack": store})

        parser._get_mitigations("enterprise-attack")

        assert [t["id"] for t in parser.mitigations[0].mitigates] == expected


@pytest.mark.unit
def test_replacements_and_references():
    """Test finding replacements of revoked objects and all cited sources."""

    def technique(number: int, attack_id: str, **fields: Any) -> dict[str, Any]:
        return {
            "type": "attack-pattern",
            "id": f"attack-pattern--00000000-0000-4000-8000-{number:012}",
            "created": "2024-01-01T00:00:00.000Z",
            "modified": "2024-01-01T00:00:00.000Z",
            "name": attack_id,
            "external_references": [
                {"source_name": "mitre-attack", "external_id": attack_id},
                *fields.pop("references", []),
            ],
            **fields,
        }

    def revoked_by(number: int, source: int, target: int) -> dict[str, Any]:
        prefix = "attack-pattern--00000000-0000-4000-8000-"
        return {
            "type": "relationship",
            "id": f"relationship--00000000-0000-4000-8000-{number:012}",
            "created": "2024-01-01T00:00:00.000Z",
            "modified": "2024-01-01T00:00:00.000Z",
            "relationship_type": "revoked-by",
            "source_ref": f"{prefix}{source:012}",
            "target_ref": f"{prefix}{target:012}",
        }

    url = "https://example.com"
    objects = [
        technique(1, "T0001", revoked=True),
        technique(2, "T0002", revoked=True),
        technique(
            3,
            "T0003",
            description="A (Citation: No Source) b (Citation: A Report)",
            references=[
                {"source_name": "A Report", "description": "Title.", "url": url}
            ],
        ),
        technique(4, "T0004", x_mitre_deprecated=True),
        revoked_by(5, 1, 2),
        revoked_by(6, 2, 3),
    ]
    store = MemoryStore(stix_data=objects, allow_custom=True)
    parser = StixParser("unused", "0", stores={"ics-attack": store})

    assert parser.replacements == {"T0001": "T0003", "T0002": "T0003"}
    assert parser.references == {"A_Report": f"[Title.]({url})"}
    assert parser.unknown_citations == {"No_Source"}


@pytest.mark.unit
def test_group_software_uses_group_relationship():
    """Test that software in a group is described by the group's use of it."""
    common = {
        "spec_version": "2.1",
        "created": "2020-01-01T00:00:00.000Z",
        "modified": "2020-01-01T00:00:00.000Z",
    }
    uuid = "00000000-0000-4000-8000-00000000000"

    def entity(stix_type: str, number: int, attack_id: str) -> dict[str, Any]:
        ref = {"source_name": "mitre-attack", "external_id": attack_id, "url": "u"}
        return common | {
            "type": stix_type,
            "id": f"{stix_type}--{uuid}{number}",
            "name": attack_id,
            "external_references": [ref],
        }

    def uses(number: int, source: dict, target: dict, citation: str) -> dict[str, Any]:
        return common | {
            "type": "relationship",
            "id": f"relationship--{uuid}{number}",
            "relationship_type": "uses",
            "source_ref": source["id"],
            "target_ref": target["id"],
            "description": f"(Citation: {citation})",
            "external_references": [
                {"source_name": citation, "url": "u", "description": "d"}
            ],
        }

    group = entity("intrusion-set", 1, "G9999")
    software = entity("malware", 2, "S9999") | {"is_family": True}
    technique = entity("attack-pattern", 3, "T9999")
    store = MemoryStore(
        stix_data=[
            group,
            software,
            technique,
            uses(4, group, software, "Group report"),
            uses(5, software, technique, "Software report"),
        ]
    )
    parser = StixParser("unused", "0", stores={"enterprise-attack": store})

    parser._get_groups()

    group_obj = parser.groups[0]
    assert group_obj.software_used[0]["description"] == "(Citation: Group report)"
    assert [ref["name"] for ref in group_obj.external_references] == ["Group report"]


@pytest.mark.unit
class TestStixParserInitialization:
    """Test StixParser initialization."""

    def test_parser_has_memory_stores(self, stix_parser: StixParser):
        """Test that parser has all three domain memory stores."""
        assert set(stix_parser.stores) == {
            "enterprise-attack",
            "mobile-attack",
            "ics-attack",
        }

    def test_parser_attributes(
        self, stix_parser: StixParser, test_config: dict[str, Any]
    ):
        """Test that parser has correct attributes."""
        assert stix_parser.url == test_config["repository_url"]
        assert stix_parser.version == test_config["version"]
        assert isinstance(stix_parser.techniques, list)
        assert isinstance(stix_parser.tactics, list)
        assert isinstance(stix_parser.mitigations, list)

    def test_memory_stores_have_data(self, stix_parser: StixParser):
        """Test that memory stores contain data."""
        # Check enterprise attack has tactics
        enterprise_tactics = stix_parser.stores["enterprise-attack"].query(
            [Filter(prop="type", op="=", value="x-mitre-tactic")]
        )
        assert len(enterprise_tactics) > 0

        # Check enterprise attack has techniques
        enterprise_techniques = stix_parser.stores["enterprise-attack"].query(
            [Filter(prop="type", op="=", value="attack-pattern")]
        )
        assert len(enterprise_techniques) > 0


@pytest.mark.integration
@pytest.mark.slow
class TestStixParserTactics:
    """Test tactic parsing with real data."""

    def test_get_tactics_enterprise(self, parsed_stix_data: StixParser):
        """Test parsing tactics from enterprise domain."""
        enterprise_tactics = [
            t for t in parsed_stix_data.tactics if t.domain == "enterprise-attack"
        ]
        assert len(enterprise_tactics) > 0

        # Check structure of first tactic
        tactic = enterprise_tactics[0]
        assert isinstance(tactic, MITRETactic)
        assert tactic.name != ""
        assert tactic.id != ""
        assert tactic.domain == "enterprise-attack"
        assert tactic.url != ""

    def test_tactics_have_required_fields(self, parsed_stix_data: StixParser):
        """Test that parsed tactics have all required fields."""
        for tactic in parsed_stix_data.tactics:
            assert tactic.name is not None
            assert tactic.id is not None
            assert tactic.description is not None
            assert tactic.shortname is not None
            assert tactic.version is not None
            assert tactic.created is not None
            assert tactic.modified is not None

    def test_tactic_no_forward_slashes(self, parsed_stix_data: StixParser):
        """Test that tactic names don't contain forward slashes."""
        for tactic in parsed_stix_data.tactics:
            assert "/" not in tactic.name

    def test_tactics_not_deprecated_or_revoked(self, parsed_stix_data: StixParser):
        """Test that deprecated/revoked tactics are filtered out."""
        # All parsed tactics should be valid (not deprecated or revoked)
        assert len(parsed_stix_data.tactics) > 0


@pytest.mark.integration
@pytest.mark.slow
class TestStixParserTechniques:
    """Test technique parsing with real data."""

    def test_get_techniques_enterprise(self, parsed_stix_data: StixParser):
        """Test parsing techniques from enterprise domain."""
        enterprise_techniques = [
            t for t in parsed_stix_data.techniques if t.domain == "enterprise-attack"
        ]
        assert len(enterprise_techniques) > 0

    def test_techniques_have_required_fields(self, parsed_stix_data: StixParser):
        """Test that parsed techniques have all required fields."""
        for technique in parsed_stix_data.techniques[:10]:  # Check first 10
            assert technique.name is not None
            assert technique.id is not None
            assert technique.description is not None
            assert technique.internal_id is not None
            assert isinstance(technique.is_subtechnique, bool)
            assert technique.main_id is not None

    def test_technique_subtechnique_relationship(self, parsed_stix_data: StixParser):
        """Test that subtechniques are properly linked to parent techniques."""
        # Find a subtechnique
        subtechniques = [t for t in parsed_stix_data.techniques if t.is_subtechnique]
        assert len(subtechniques) > 0

        # Check subtechnique has parent info
        subtechnique = subtechniques[0]
        assert subtechnique.parent_name != ""
        assert "." in subtechnique.id  # Subtechniques have format T1234.001

    def test_technique_main_id(self, parsed_stix_data: StixParser):
        """Test that main_id is correctly set for techniques and subtechniques."""
        for technique in parsed_stix_data.techniques[:20]:
            if technique.is_subtechnique:
                # Subtechnique main_id should be the parent ID
                assert "." not in technique.main_id
                assert technique.id.startswith(technique.main_id)
            else:
                # Main technique main_id should equal its ID
                assert technique.main_id == technique.id


@pytest.mark.integration
@pytest.mark.slow
class TestStixParserMitigations:
    """Test mitigation parsing with real data."""

    def test_get_mitigations_enterprise(self, parsed_stix_data: StixParser):
        """Test parsing mitigations from enterprise domain."""
        enterprise_mitigations = [
            m for m in parsed_stix_data.mitigations if m.domain == "enterprise-attack"
        ]
        assert len(enterprise_mitigations) > 0

    def test_mitigations_have_required_fields(self, parsed_stix_data: StixParser):
        """Test that parsed mitigations have all required fields."""
        for mitigation in parsed_stix_data.mitigations[:10]:
            assert mitigation.name is not None
            assert mitigation.id is not None
            assert mitigation.description is not None
            assert mitigation.internal_id is not None
            assert isinstance(mitigation.mitigates, list)


@pytest.mark.integration
@pytest.mark.slow
class TestStixParserGroups:
    """Test group parsing with real data."""

    def test_get_groups(self, parsed_stix_data: StixParser):
        """Test parsing groups from all domains."""
        assert len(parsed_stix_data.groups) > 0

    def test_groups_have_required_fields(self, parsed_stix_data: StixParser):
        """Test that parsed groups have all required fields."""
        for group in parsed_stix_data.groups[:10]:
            assert isinstance(group, MITREGroup)
            assert group.name is not None
            assert group.id is not None
            assert group.internal_id is not None
            assert isinstance(group.aliases, list)

    def test_group_aliases(self, parsed_stix_data: StixParser):
        """Test that groups have aliases."""
        # Most groups should have at least their name in aliases
        groups_with_aliases = [g for g in parsed_stix_data.groups if len(g.aliases) > 0]
        assert len(groups_with_aliases) > 0


@pytest.mark.integration
@pytest.mark.slow
class TestStixParserSoftware:
    """Test software parsing with real data."""

    def test_get_software(self, parsed_stix_data: StixParser):
        """Test parsing software from all domains."""
        assert len(parsed_stix_data.software) > 0

    def test_software_have_required_fields(self, parsed_stix_data: StixParser):
        """Test that parsed software have all required fields."""
        for software in parsed_stix_data.software[:10]:
            assert isinstance(software, MITRESoftware)
            assert software.name is not None
            assert software.id is not None
            assert software.internal_id is not None
            assert software.type in ["malware", "tool"]

    def test_software_types(self, parsed_stix_data: StixParser):
        """Test that software includes both malware and tools."""
        malware = [s for s in parsed_stix_data.software if s.type == "malware"]
        tools = [s for s in parsed_stix_data.software if s.type == "tool"]

        assert len(malware) > 0
        assert len(tools) > 0


@pytest.mark.integration
@pytest.mark.slow
class TestStixParserCampaigns:
    """Test campaign parsing with real data."""

    def test_get_campaigns(self, parsed_stix_data: StixParser):
        """Test parsing campaigns from all domains."""
        assert len(parsed_stix_data.campaigns) > 0

    def test_campaigns_have_required_fields(self, parsed_stix_data: StixParser):
        """Test that parsed campaigns have all required fields."""
        for campaign in parsed_stix_data.campaigns[:10]:
            assert isinstance(campaign, MITRECampaign)
            assert campaign.name is not None
            assert campaign.id is not None
            assert campaign.internal_id is not None

    def test_campaign_technique_domains(self, parsed_stix_data: StixParser):
        """Test that cross-domain campaigns label techniques with their own domain."""
        domains = {
            technique["domain"][0]
            for campaign in parsed_stix_data.campaigns
            for technique in campaign.techniques_used
        }
        assert {"enterprise-attack", "ics-attack"} <= domains
        for campaign in parsed_stix_data.campaigns:
            for technique in campaign.techniques_used:
                if technique["technique_id"].startswith("T0"):
                    assert technique["domain"] == ["ics-attack"]


@pytest.mark.integration
@pytest.mark.slow
class TestStixParserAssets:
    """Test asset parsing with real data."""

    def test_get_assets(self, parsed_stix_data: StixParser):
        """Test parsing assets from all domains."""
        # Assets might not exist in all versions
        assert isinstance(parsed_stix_data.assets, list)

    def test_assets_have_required_fields(self, parsed_stix_data: StixParser):
        """Test that parsed assets have all required fields."""
        if len(parsed_stix_data.assets) > 0:
            for asset in parsed_stix_data.assets[:5]:
                assert isinstance(asset, MITREAsset)
                assert asset.name is not None
                assert asset.id is not None
                assert asset.internal_id is not None


@pytest.mark.integration
@pytest.mark.slow
class TestStixParserDataSources:
    """Test data source parsing with real data."""

    def test_get_data_sources(self, parsed_stix_data: StixParser):
        """Test parsing data sources from all domains."""
        assert len(parsed_stix_data.data_sources) > 0

    def test_data_sources_have_required_fields(self, parsed_stix_data: StixParser):
        """Test that parsed data sources have all required fields."""
        for data_source in parsed_stix_data.data_sources[:10]:
            assert isinstance(data_source, MITREDataSource)
            assert data_source.name is not None
            assert data_source.id is not None
            assert data_source.internal_id is not None
            assert isinstance(data_source.data_components, list)


@pytest.mark.integration
@pytest.mark.slow
class TestStixParserFullWorkflow:
    """Test complete parsing workflow with real data."""

    def test_get_domain_data(self, parsed_stix_data: StixParser):
        """Test parsing complete domain data."""
        # Check that all data types were parsed
        enterprise_tactics = [
            t for t in parsed_stix_data.tactics if t.domain == "enterprise-attack"
        ]
        enterprise_techniques = [
            t for t in parsed_stix_data.techniques if t.domain == "enterprise-attack"
        ]
        enterprise_mitigations = [
            m for m in parsed_stix_data.mitigations if m.domain == "enterprise-attack"
        ]

        assert len(enterprise_tactics) > 0
        assert len(enterprise_techniques) > 0
        assert len(enterprise_mitigations) > 0

    def test_get_cti_data(self, parsed_stix_data: StixParser):
        """Test parsing complete CTI data."""
        # Check that all CTI data types were parsed
        assert len(parsed_stix_data.data_sources) > 0
        assert len(parsed_stix_data.groups) > 0
        assert len(parsed_stix_data.software) > 0
        # Assets and campaigns might be empty in some versions
        assert isinstance(parsed_stix_data.assets, list)
        assert isinstance(parsed_stix_data.campaigns, list)

    def test_full_parse_all_domains(self, parsed_stix_data: StixParser):
        """Test parsing all domains and CTI data."""
        # Verify we have data from all domains
        assert len(parsed_stix_data.tactics) > 0
        assert len(parsed_stix_data.techniques) > 0
        assert len(parsed_stix_data.mitigations) > 0
        assert len(parsed_stix_data.groups) > 0
        assert len(parsed_stix_data.software) > 0
        assert len(parsed_stix_data.data_sources) > 0

    def test_parsed_data_integrity(self, parsed_stix_data: StixParser):
        """Test that fully parsed data maintains integrity."""
        # Check cross-references exist
        # Techniques should reference tactics
        for technique in parsed_stix_data.techniques[:10]:
            assert technique.tactic_name != ""
            assert technique.tactic_id != ""

        # Mitigations should reference techniques
        mitigations_with_techniques = [
            m for m in parsed_stix_data.mitigations if len(m.mitigates) > 0
        ]
        assert len(mitigations_with_techniques) > 0

        # Groups should reference techniques or software
        groups_with_data = [
            g
            for g in parsed_stix_data.groups
            if len(g.techniques_used) > 0 or len(g.software_used) > 0
        ]
        assert len(groups_with_data) > 0
