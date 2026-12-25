"""StixParser class to get and parse STIX data."""

from __future__ import annotations

import json
import logging
import re
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from stix2 import MemoryStore

from .fetch import fetch_text
from .models import (
    MITREAnalytic,
    MITREAsset,
    MITRECampaign,
    MITREDataComponent,
    MITREDataSource,
    MITREDetectionStrategy,
    MITREGroup,
    MITREMitigation,
    MITREObject,
    MITRESoftware,
    MITRETactic,
    MITRETechnique,
    sanitize_name,
)

logger = logging.getLogger(__name__)

DOMAINS = ("enterprise-attack", "mobile-attack", "ics-attack")


def _attack_ref(obj: Any) -> tuple[str, str]:
    """Return the ATT&CK ID and URL of a STIX object, or empty strings."""
    for ref in obj.get("external_references", []):
        if ref["source_name"] == "mitre-attack":
            return ref["external_id"], ref.get("url", "")
    return "", ""


def _external_refs(obj: Any) -> list[dict[str, str]]:
    """Return the citable references of a STIX object, without its ATT&CK link."""
    return [
        {
            "name": ref["source_name"],
            "url": ref["url"],
            "description": ref["description"],
        }
        for ref in obj.get("external_references", [])
        if ref["source_name"] != "mitre-attack" and "url" in ref
        if "description" in ref
    ]


CITATION_PATTERN = re.compile(r"\(Citation: ([^)]+?)\)")


class DomainIndex:
    """Lookup tables for the STIX objects of one ATT&CK domain.

    A MemoryStore query scans every object in the store, so read the objects
    once and look them up by type, ID and relationship instead.
    """

    def __init__(self, store: MemoryStore) -> None:
        """Index all objects in the store."""
        self.by_id: dict[str, Any] = {}
        self._by_type: defaultdict[str, list[Any]] = defaultdict(list)
        self._from: defaultdict[tuple[str, str], list[Any]] = defaultdict(list)
        self._to: defaultdict[tuple[str, str], list[Any]] = defaultdict(list)
        for obj in store.query():
            self.by_id[obj["id"]] = obj
            self._by_type[obj["type"]].append(obj)
            if obj["type"] == "relationship":
                relationship_type = obj["relationship_type"]
                self._from[relationship_type, obj["source_ref"]].append(obj)
                self._to[relationship_type, obj["target_ref"]].append(obj)

    def objects(self, stix_type: str) -> list[Any]:
        """Return all objects of a STIX type."""
        return self._by_type.get(stix_type, [])

    def relationships_from(self, relationship_type: str, source_ref: str) -> list[Any]:
        """Return the relationships of a type that start at an object."""
        return self._from.get((relationship_type, source_ref), [])

    def relationships_to(self, relationship_type: str, target_ref: str) -> list[Any]:
        """Return the relationships of a type that point to an object."""
        return self._to.get((relationship_type, target_ref), [])


class StixParser:
    """Get and parse STIX data creating Tactics and Techniques objects.

    Get the ATT&CK STIX data from MITRE/CTI GitHub repository.
    Domain should be 'enterprise-attack', 'mobile-attack', or 'ics-attack'.
    """

    def __init__(
        self,
        repo_url: str,
        version: str,
        stores: dict[str, MemoryStore] | None = None,
    ) -> None:
        """Initialize the StixParser object.

        Args:
            repo_url: Base URL of the ATT&CK STIX data repository.
            version: ATT&CK version to download.
            stores: Already loaded STIX data per domain. Downloaded if omitted.
        """
        self.url: str = repo_url
        self.version: str = version

        self.techniques: list[MITRETechnique] = []
        self.tactics: list[MITRETactic] = []
        self.mitigations: list[MITREMitigation] = []
        self.groups: list[MITREGroup] = []
        self.software: list[MITRESoftware] = []
        self.campaigns: list[MITRECampaign] = []
        self.assets: list[MITREAsset] = []
        self.data_sources: list[MITREDataSource] = []
        self.data_components: list[MITREDataComponent] = []
        self.detection_strategies: list[MITREDetectionStrategy] = []
        self.analytics: list[MITREAnalytic] = []

        self.stores: dict[str, MemoryStore] = stores or self._download_stores()

        start = time.time()
        self._indexes = {
            domain: DomainIndex(store) for domain, store in self.stores.items()
        }
        # Definitions of all cited sources by footnote label, and citations that
        # no object has a source for
        self.references: dict[str, str] = {}
        self.unknown_citations: set[str] = set()
        self._index_references()
        # ATT&CK ID of revoked objects -> ID of the object that replaced them
        self.replacements: dict[str, str] = self._get_replacements()
        logger.debug("STIX data indexed in %.2fs", time.time() - start)

    def _index_references(self) -> None:
        """Index the sources of all objects, since some cite those of others."""
        for index in self._indexes.values():
            for obj in index.by_id.values():
                for ref in obj.get("external_references", []):
                    text = " ".join(ref.get("description", "").split())
                    if text:
                        label = ref["source_name"].replace(" ", "_")
                        definition = f"[{text}]({ref['url']})" if "url" in ref else text
                        self.references.setdefault(label, definition)
                self.unknown_citations.update(
                    name.replace(" ", "_")
                    for name in CITATION_PATTERN.findall(obj.get("description", ""))
                )
        self.unknown_citations -= self.references.keys()

    def _get_replacements(self) -> dict[str, str]:
        """Return the ID of the current object for each revoked ATT&CK ID."""
        replacements = {}
        for index in self._indexes.values():
            for obj in index.by_id.values():
                current = obj
                seen = set()
                while current.get("revoked") and current["id"] not in seen:
                    seen.add(current["id"])
                    revoked_by = index.relationships_from("revoked-by", current["id"])
                    if not revoked_by or revoked_by[0]["target_ref"] not in index.by_id:
                        break
                    current = index.by_id[revoked_by[0]["target_ref"]]
                old_id, new_id = _attack_ref(obj)[0], _attack_ref(current)[0]
                if old_id != new_id and self.is_valid_stix_object(current):
                    replacements[old_id] = new_id
        return replacements

    def _download_stores(self) -> dict[str, MemoryStore]:
        """Download the STIX data for all domains in parallel."""
        logger.debug("Getting STIX data from %s for version %s", self.url, self.version)

        def download(domain: str) -> dict[str, Any]:
            url = f"{self.url}/{domain}/{domain}-{self.version}.json"
            return json.loads(fetch_text(url))

        with ThreadPoolExecutor(max_workers=len(DOMAINS)) as executor:
            bundles = list(executor.map(download, DOMAINS))

        stores = {
            domain: MemoryStore(stix_data=bundle["objects"])
            for domain, bundle in zip(DOMAINS, bundles, strict=True)
        }
        logger.debug("STIX data loaded successfully")
        return stores

    @staticmethod
    def is_valid_stix_object(obj: Any) -> bool:
        """Check if STIX object is not deprecated or revoked.

        Args:
            obj: STIX object dictionary

        Returns:
            True if object is valid (not deprecated and not revoked), False otherwise
        """
        return not obj.get("x_mitre_deprecated") and not obj.get("revoked")

    def get_domain_data(self, domain: str) -> None:
        """Get and parse tactics, techniques, and mitigations from STIX data."""
        logger.debug("Getting tactics data for %s domain", domain)
        self._get_tactics(domain)
        logger.debug("Getting techniques data for %s domain", domain)
        self._get_techniques(domain)
        logger.debug("Getting mitigations data for %s domain", domain)
        self._get_mitigations(domain)

    def get_cti_data(self) -> None:
        """Get and parse from STIX data.

        Get and parse the following data from STIX data:
        - Groups
        - Campaigns
        - Software
        - Data sources
        - Assets
        - Detection Strategies
        - Analytics
        """
        logger.debug("Getting data sources data")
        self._get_data_sources()
        logger.debug("Getting data components data")
        self._get_data_components()
        logger.debug("Getting assets data")
        self._get_assets()
        logger.debug("Getting groups data")
        self._get_groups()
        logger.debug("Getting campaigns data")
        self._get_campaigns()
        logger.debug("Getting software data")
        self._get_software()
        logger.debug("Getting detection strategies data")
        self._get_detection_strategies()
        logger.debug("Getting analytics data")
        self._get_analytics()
        logger.debug("Linking detection strategies to techniques")
        self._link_detection_strategies_to_techniques()
        logger.debug("CTI data loaded successfully")

    # Lookups across all domains

    def _valid_objects(self, *stix_types: str) -> list[tuple[Any, str]]:
        """Return valid objects of the given types with their domain."""
        return [
            (obj, domain)
            for domain, index in self._indexes.items()
            for stix_type in stix_types
            for obj in index.objects(stix_type)
            if self.is_valid_stix_object(obj)
        ]

    def _find(self, stix_id: str) -> tuple[Any, str] | None:
        """Return an object and its domain. The last domain that has it wins."""
        for domain, index in reversed(self._indexes.items()):
            if stix_id in index.by_id:
                return index.by_id[stix_id], domain
        return None

    def _relationships_from(self, relationship_type: str, source_ref: str) -> list[Any]:
        return [
            relationship
            for index in self._indexes.values()
            for relationship in index.relationships_from(relationship_type, source_ref)
        ]

    def _relationships_to(self, relationship_type: str, target_ref: str) -> list[Any]:
        return [
            relationship
            for index in self._indexes.values()
            for relationship in index.relationships_to(relationship_type, target_ref)
        ]

    @staticmethod
    def _common_fields(obj: Any, domain: str = "") -> dict[str, Any]:
        """Return the model fields that all ATT&CK objects share."""
        attack_id, url = _attack_ref(obj)
        return {
            "name": obj["name"],
            "id": attack_id,
            "internal_id": obj["id"],
            "description": obj.get("description", ""),
            "domain": domain,
            "url": url,
            "version": obj.get("x_mitre_version", ""),
            "created": obj.get("created", ""),
            "modified": obj.get("modified", ""),
        }

    # Tactics, techniques and mitigations

    def _get_tactics(self, domain: str) -> None:
        """Get and parse tactics from STIX data."""
        index = self._indexes[domain]
        techniques_by_phase: defaultdict[str, list[Any]] = defaultdict(list)
        for technique in index.objects("attack-pattern"):
            if self.is_valid_stix_object(technique):
                for phase in technique.get("kill_chain_phases", []):
                    techniques_by_phase[phase["phase_name"]].append(technique)

        for tactic in index.objects("x-mitre-tactic"):
            if not self.is_valid_stix_object(tactic):
                continue
            tactic_obj = MITRETactic(
                **self._common_fields(tactic, domain),
                shortname=tactic.get("x_mitre_shortname", ""),
            )
            tactic_obj.add_external_references(_external_refs(tactic))
            for technique in techniques_by_phase.get(tactic_obj.shortname, []):
                tactic_obj.add_technique_used(
                    {
                        "id": _attack_ref(technique)[0],
                        "name": sanitize_name(technique["name"]),
                        "description": technique["description"],
                    }
                )
            self.tactics.append(tactic_obj)

    def _get_techniques(self, domain: str) -> None:
        """Get and parse techniques from STIX data."""
        index = self._indexes[domain]
        tactics = {
            tactic["x_mitre_shortname"]: tactic
            for tactic in index.objects("x-mitre-tactic")
        }
        parent_names: dict[str, str] = {}
        subtechniques: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
        for tech in index.objects("attack-pattern"):
            attack_id = _attack_ref(tech)[0]
            if not tech.get("x_mitre_is_subtechnique"):
                parent_names.setdefault(attack_id, tech["name"])
            elif self.is_valid_stix_object(tech):
                subtechniques[attack_id.split(".")[0]].append(
                    {"id": attack_id, "name": sanitize_name(tech["name"])}
                )

        for tech in index.objects("attack-pattern"):
            if not self.is_valid_stix_object(tech):
                continue
            technique_tactics = [
                {"id": _attack_ref(tactic)[0], "name": sanitize_name(tactic["name"])}
                for phase in tech["kill_chain_phases"]
                if (tactic := tactics.get(phase["phase_name"]))
            ]
            technique_obj = MITRETechnique(
                **self._common_fields(tech, domain),
                is_subtechnique=tech["x_mitre_is_subtechnique"],
                tactic_id=technique_tactics[0]["id"],
                tactic_name=technique_tactics[0]["name"],
                tactics=technique_tactics,
                detection=tech.get("x_mitre_detection", ""),
                supports_remote=tech.get("x_mitre_remote_support", False),
                platforms=tech.get("x_mitre_platforms", []),
                permissions_required=tech.get("x_mitre_permissions_required", []),
                effective_permissions=tech.get("x_mitre_effective_permissions", []),
                defense_bypassed=tech.get("x_mitre_defense_bypassed", []),
                data_sources=tech.get("x_mitre_data_sources", []),
            )
            technique_obj.add_external_references(_external_refs(tech))
            technique_obj.main_id = technique_obj.id.split(".")[0]
            if technique_obj.is_subtechnique:
                technique_obj.parent_name = sanitize_name(
                    parent_names.get(technique_obj.main_id, "")
                )
            for subtechnique in subtechniques.get(technique_obj.main_id, []):
                technique_obj.add_subtechnique(subtechnique)

            self._add_procedure_examples(technique_obj, index)
            self._add_technique_mitigations(technique_obj, index)
            self._add_technique_detections(technique_obj, index)
            self._add_targeted_assets(technique_obj, index)
            self.techniques.append(technique_obj)

    def _add_procedure_examples(
        self, technique_obj: MITRETechnique, index: DomainIndex
    ) -> None:
        """Add the groups, software and campaigns that use a technique."""
        for relation in index.relationships_to("uses", technique_obj.internal_id):
            if not self.is_valid_stix_object(relation):
                continue
            technique_obj.add_external_references(_external_refs(relation))
            source = index.by_id.get(relation["source_ref"])
            if source and self.is_valid_stix_object(source):
                technique_obj.add_external_references(_external_refs(source))
                technique_obj.add_procedure_example(
                    {
                        "name": source["name"],
                        "id": _attack_ref(source)[0],
                        "description": relation.get("description", ""),
                    }
                )

    def _add_technique_mitigations(
        self, technique_obj: MITRETechnique, index: DomainIndex
    ) -> None:
        """Add the mitigations of a technique."""
        added: set[str] = set()
        for relation in index.relationships_to("mitigates", technique_obj.internal_id):
            technique_obj.add_external_references(_external_refs(relation))
            mitigation = index.by_id.get(relation["source_ref"])
            if not mitigation or not self.is_valid_stix_object(mitigation):
                continue
            mitigation_id = _attack_ref(mitigation)[0]
            if mitigation_id not in added:
                added.add(mitigation_id)
                technique_obj.add_mitigation(
                    {
                        "name": sanitize_name(mitigation["name"]),
                        "description": relation.get("description", ""),
                        "id": mitigation_id,
                    }
                )

    def _add_technique_detections(
        self, technique_obj: MITRETechnique, index: DomainIndex
    ) -> None:
        """Add the data components that detect a technique."""
        added: set[str] = set()
        for relation in index.relationships_to("detects", technique_obj.internal_id):
            component = index.by_id.get(relation["source_ref"], {})
            source = index.by_id.get(component.get("x_mitre_data_source_ref", ""), {})
            technique_obj.add_external_references(_external_refs(source))

            # Always add the detection, even if some lookups failed
            component_name = (
                component.get("name", "Unknown")
                if component.get("type") == "x-mitre-data-component"
                else "Unknown"
            )
            source_name = source.get("name", "Unknown")
            source_id = _attack_ref(source)[0]
            key = source_id or f"{source_name}:{component_name}"
            if key not in added:
                added.add(key)
                technique_obj.add_detection(
                    {
                        "name": component_name,
                        "data_source": source_name,
                        "id": source_id,
                        "description": relation.get("description", ""),
                    }
                )

    @staticmethod
    def _add_targeted_assets(technique_obj: MITRETechnique, index: DomainIndex) -> None:
        """Add the assets targeted by a technique."""
        added: set[str] = set()
        for relation in index.relationships_from("targets", technique_obj.internal_id):
            asset = index.by_id[relation["target_ref"]]
            technique_obj.add_external_references(_external_refs(asset))
            asset_id = _attack_ref(asset)[0]
            if asset_id not in added:
                added.add(asset_id)
                technique_obj.add_targeted_asset(
                    {
                        "name": sanitize_name(asset.get("name", "")),
                        "id": asset_id,
                        "description": asset.get("description", ""),
                    }
                )

    def _get_mitigations(self, domain: str) -> None:
        """Get and parse mitigations from STIX data."""
        index = self._indexes[domain]
        for mitigation in index.objects("course-of-action"):
            if (
                not self.is_valid_stix_object(mitigation)
                or domain not in mitigation["x_mitre_domains"]
            ):
                continue
            mitigation_obj = MITREMitigation(**self._common_fields(mitigation, domain))
            mitigation_obj.add_external_references(_external_refs(mitigation))

            for relationship in index.relationships_from("mitigates", mitigation["id"]):
                technique = index.by_id.get(relationship["target_ref"])
                if not technique or not self.is_valid_stix_object(technique):
                    continue
                mitigation_obj.add_external_references(_external_refs(relationship))
                mitigation_obj.add_mitigated_technique(
                    {
                        "id": _attack_ref(technique)[0],
                        "name": sanitize_name(technique["name"]),
                        "description": relationship.get("description", ""),
                        "domain": relationship.get("x_mitre_domains", domain),
                    }
                )
            self.mitigations.append(mitigation_obj)

    # Groups, software and campaigns

    def _get_groups(self) -> None:
        """Get and parse groups from STIX data."""
        technique_names = {
            _attack_ref(technique)[0]: technique["name"]
            for index in self._indexes.values()
            for technique in index.objects("attack-pattern")
        }

        self.groups = []
        for group, _ in self._valid_objects("intrusion-set"):
            group_obj = MITREGroup(
                **self._common_fields(group),
                aliases=group.get("aliases", []),
                contributors=group.get("x_mitre_contributors", []),
            )
            group_obj.add_external_references(_external_refs(group))
            # References without a URL describe the associated group names
            for ref in group.get("external_references", []):
                if "url" not in ref and ref["source_name"] != group_obj.name:
                    group_obj.add_alias_reference(
                        {
                            "name": ref["source_name"],
                            "description": ref["description"],
                        }
                    )

            relationships = [
                relationship
                for relationship in self._relationships_from("uses", group["id"])
                if self.is_valid_stix_object(relationship)
            ]
            self._add_group_techniques(group_obj, relationships)
            self._add_group_software(group_obj, relationships, technique_names)
            self._add_group_campaigns(group_obj)
            self.groups.append(group_obj)

    def _add_group_campaigns(self, group_obj: MITREGroup) -> None:
        """Add the campaigns attributed to a group."""
        campaigns: dict[str, dict[str, str]] = {}
        for relationship in self._relationships_to(
            "attributed-to", group_obj.internal_id
        ):
            found = self._find(relationship["source_ref"])
            if (
                not found
                or found[0]["type"] != "campaign"
                or not self.is_valid_stix_object(relationship)
                or not self.is_valid_stix_object(found[0])
            ):
                continue
            group_obj.add_external_references(_external_refs(relationship))
            campaign_id = _attack_ref(found[0])[0]
            campaigns[campaign_id] = {
                "id": campaign_id,
                "name": sanitize_name(found[0]["name"]),
                "description": relationship.get("description", ""),
            }
        group_obj.campaigns = list(campaigns.values())

    def _add_group_techniques(
        self, group_obj: MITREGroup, relationships: list[Any]
    ) -> None:
        """Add the techniques used by a group."""
        for relationship in relationships:
            found = self._find(relationship["target_ref"])
            if not found or found[0]["type"] != "attack-pattern":
                continue
            technique, domain = found
            technique_id = _attack_ref(technique)[0]
            if technique_id:
                group_obj.add_external_references(_external_refs(relationship))
                group_obj.add_technique_used(
                    {
                        "technique_name": sanitize_name(technique["name"]),
                        "technique_id": technique_id,
                        "description": relationship.get("description", ""),
                        "domain": domain,
                    }
                )

    def _add_group_software(
        self,
        group_obj: MITREGroup,
        relationships: list[Any],
        technique_names: dict[str, str],
    ) -> None:
        """Add the software used by a group."""
        added: set[str] = set()
        for relationship in relationships:
            found = self._find(relationship["target_ref"])
            if not found or found[0]["type"] not in ("malware", "tool"):
                continue
            software = found[0]
            software_id = _attack_ref(software)[0]
            if not software_id or software_id in added:
                continue
            added.add(software_id)
            group_obj.add_external_references(_external_refs(relationship))

            uses = [
                use
                for use in self._relationships_from("uses", software["id"])
                if use["target_ref"].startswith("attack-pattern--")
            ]
            group_obj.add_software_used(
                {
                    "name": software["name"],
                    "id": software_id,
                    "description": relationship.get("description", ""),
                    "software_techniques": self._technique_links(uses, technique_names),
                }
            )

    def _technique_links(self, uses: list[Any], technique_names: dict[str, str]) -> str:
        """Return Obsidian links to the techniques in a list of relationships."""
        links = []
        for use in uses:
            found = self._find(use["target_ref"])
            if not found or not self.is_valid_stix_object(found[0]):
                continue
            technique_id = _attack_ref(found[0])[0]
            if not technique_id:
                continue
            name = sanitize_name(found[0]["name"])
            link = f"[[{name} - {technique_id} \\| {name}]]"
            if found[0].get("x_mitre_is_subtechnique"):
                parent_id = technique_id.split(".")[0]
                parent_name = sanitize_name(technique_names.get(parent_id, ""))
                if parent_name:
                    link = f"[[{parent_name} - {parent_id} \\| {parent_name}]]: {link}"
            links.append(link)
        return ", ".join(links)

    def _get_software(self) -> None:
        """Get and parse software from STIX data."""
        self.software = []
        for software, _ in self._valid_objects("malware", "tool"):
            software_obj = MITRESoftware(
                **self._common_fields(software),
                type=software["type"],
                aliases=software.get("aliases", []),
                platforms=software.get("x_mitre_platforms", []),
                contributors=software.get("x_mitre_contributors", []),
            )
            software_obj.add_external_references(_external_refs(software))

            for relationship in self._relationships_from("uses", software["id"]):
                found = self._find(relationship["target_ref"])
                if (
                    found
                    and found[0]["type"] == "attack-pattern"
                    and self.is_valid_stix_object(found[0])
                ):
                    software_obj.add_technique_used(
                        {
                            "technique": found[0],
                            "description": relationship.get("description", ""),
                            "domain": found[0].get("x_mitre_domains", []),
                        }
                    )
                    software_obj.add_external_references(_external_refs(relationship))

            used_by = self._relationships_to("uses", software["id"])
            self._add_software_campaigns(software_obj, used_by)
            self._add_software_groups(software_obj, used_by)
            self.software.append(software_obj)

    def _add_software_campaigns(
        self, software_obj: MITRESoftware, relationships: list[Any]
    ) -> None:
        """Add the campaigns that software has been used in."""
        added: set[str] = set()
        for relationship in relationships:
            found = self._find(relationship["source_ref"])
            if (
                not found
                or found[0]["type"] != "campaign"
                or not self.is_valid_stix_object(found[0])
            ):
                continue
            campaign = found[0]
            software_obj.add_external_references(_external_refs(campaign))
            software_obj.add_external_references(_external_refs(relationship))
            if campaign["id"] not in added:
                added.add(campaign["id"])
                software_obj.add_campaign_using(
                    {
                        "campaign_id": _attack_ref(campaign)[0],
                        "campaign_name": campaign.get("name", ""),
                        "description": relationship.get("description", ""),
                        "campaign_internal_id": campaign["id"],
                    }
                )

    def _add_software_groups(
        self, software_obj: MITRESoftware, relationships: list[Any]
    ) -> None:
        """Add the groups that use software, directly or through a campaign."""
        for relationship in relationships:
            found = self._find(relationship["source_ref"])
            if (
                not found
                or found[0]["type"] != "intrusion-set"
                or not self.is_valid_stix_object(relationship)
            ):
                continue
            group = found[0]
            software_obj.add_external_references(_external_refs(group))
            software_obj.add_external_references(_external_refs(relationship))

            descriptions = ""
            for campaign in self._attributed_campaigns(software_obj, group["id"]):
                software_obj.add_external_references(_external_refs(campaign))
                if campaign.get("description", "") not in descriptions:
                    descriptions += campaign["description"]
            if relationship.get("description", "") not in descriptions:
                descriptions += relationship["description"]

            item = {
                "group_id": _attack_ref(group)[0],
                "group_name": group["name"],
                "description": descriptions,
            }
            if item not in software_obj.groups_using:
                software_obj.add_group_using(item)

    def _attributed_campaigns(
        self, software_obj: MITRESoftware, group_id: str
    ) -> list[Any]:
        """Return the campaigns using the software that are attributed to a group."""
        attributed = {
            relationship["source_ref"]
            for relationship in self._relationships_to("attributed-to", group_id)
        }
        campaigns = []
        for campaign_ref in software_obj.campaigns_using:
            campaign_id = campaign_ref["campaign_internal_id"]
            found = self._find(campaign_id)
            if found and campaign_id in attributed:
                campaigns.append(found[0])
        return campaigns

    def _get_campaigns(self) -> None:
        """Get and parse campaigns from STIX data."""
        groups: dict[str, MITREGroup] = {}
        for group in self.groups:
            groups.setdefault(group.internal_id, group)

        self.campaigns = []
        for campaign, domain in self._valid_objects("campaign"):
            campaign_obj = MITRECampaign(
                **self._common_fields(campaign),
                aliases=campaign.get("aliases", []),
                first_seen=campaign.get("first_seen", ""),
                last_seen=campaign.get("last_seen", ""),
            )
            campaign_obj.add_external_references(_external_refs(campaign))

            groups_added: set[str] = set()
            for relationship in self._relationships_from(
                "attributed-to", campaign["id"]
            ):
                campaign_obj.add_external_references(_external_refs(relationship))
                group_id = relationship["target_ref"]
                if group_id in groups and group_id not in groups_added:
                    groups_added.add(group_id)
                    campaign_obj.add_group(
                        {
                            "group": groups[group_id],
                            "description": relationship.get("description", ""),
                        }
                    )

            self._add_campaign_uses(campaign_obj, domain)
            self.campaigns.append(campaign_obj)

    def _add_campaign_uses(self, campaign_obj: MITRECampaign, domain: str) -> None:
        """Add the software and techniques used in a campaign."""
        software_added: set[tuple[str, str]] = set()
        for relationship in self._relationships_from("uses", campaign_obj.internal_id):
            campaign_obj.add_external_references(_external_refs(relationship))
            found = self._find(relationship["target_ref"])
            if not found:
                continue
            target = found[0]
            description = relationship.get("description", "")
            if target["type"] == "attack-pattern":
                campaign_obj.add_technique_used(
                    {
                        "technique_name": target["name"],
                        "technique_id": _attack_ref(target)[0],
                        "description": description,
                        "domain": target.get("x_mitre_domains", [domain]),
                    }
                )
            elif (target["id"], description) not in software_added:
                software_added.add((target["id"], description))
                campaign_obj.add_software_used(
                    {"software": target, "description": description}
                )

    # Assets, data sources, detection strategies and analytics

    def _get_assets(self) -> None:
        """Get and parse assets from STIX data."""
        self.assets = []
        for asset, _ in self._valid_objects("x-mitre-asset"):
            asset_obj = MITREAsset(
                **self._common_fields(asset),
                platforms=asset.get("x_mitre_platforms", []),
                sectors=asset.get("x_mitre_sectors", []),
            )
            asset_obj.add_external_references(_external_refs(asset))

            for related_asset in asset.get("x_mitre_related_assets", []):
                asset_obj.add_related_asset(
                    {
                        "name": related_asset["name"],
                        "sectors": related_asset.get("related_asset_sectors", []),
                        "description": related_asset["description"],
                    }
                )

            for relationship in self._relationships_to("targets", asset["id"]):
                if not self.is_valid_stix_object(relationship):
                    continue
                found = self._find(relationship["source_ref"])
                if not found:
                    sys.exit(f"Technique not found: {relationship['source_ref']}")
                technique, domain = found
                asset_obj.add_technique_used(
                    {
                        "technique_name": sanitize_name(technique["name"]),
                        "technique_id": _attack_ref(technique)[0],
                        "domain": domain,
                    }
                )
            self.assets.append(asset_obj)

    def _detected_techniques(
        self, component_id: str, parent: MITREObject
    ) -> list[dict[str, Any]]:
        """Return the techniques detected with a data component.

        The references of the relationships are added to the parent object.
        """
        techniques = []
        for relationship in self._relationships_from("detects", component_id):
            parent.add_external_references(_external_refs(relationship))
            found = self._find(relationship["target_ref"])
            if not found:
                sys.exit(
                    f"Technique not found: {relationship['target_ref']} ({parent.internal_id})"
                )
            technique, domain = found
            if not self.is_valid_stix_object(technique):
                continue
            techniques.append(
                {
                    "technique_name": sanitize_name(technique["name"]),
                    "technique_id": _attack_ref(technique)[0],
                    "description": relationship.get("description", ""),
                    "domain": domain,
                }
            )
        return techniques

    def _get_data_sources(self) -> None:
        """Get and parse data sources from STIX data."""
        components_by_source: defaultdict[str, list[Any]] = defaultdict(list)
        for component, _ in self._valid_objects("x-mitre-data-component"):
            source_ref = component.get("x_mitre_data_source_ref", "")
            components_by_source[source_ref].append(component)

        self.data_sources = []
        for data_source, domain in self._valid_objects("x-mitre-data-source"):
            data_source_obj = MITREDataSource(
                **self._common_fields(data_source, domain),
                platforms=data_source.get("x_mitre_platforms", []),
                collection_layers=data_source.get("x_mitre_collection_layers", []),
                contributors=data_source.get("x_mitre_contributors", []),
            )
            data_source_obj.add_external_references(_external_refs(data_source))

            for component in components_by_source.get(data_source["id"], []):
                data_source_obj.add_external_references(_external_refs(component))
                data_source_obj.add_data_component(
                    {
                        "data_component_name": component.get("name", ""),
                        "data_component_description": component.get("description", ""),
                        "data_component_parent": data_source_obj.name,
                        "techniques_used": self._detected_techniques(
                            component["id"], data_source_obj
                        ),
                    }
                )
            self.data_sources.append(data_source_obj)

    def _get_data_components(self) -> None:
        """Get and parse data components from STIX data as standalone entities."""
        self.data_components = []
        for component, domain in self._valid_objects("x-mitre-data-component"):
            component_obj = MITREDataComponent(**self._common_fields(component, domain))
            component_obj.add_external_references(_external_refs(component))

            # The parent data source can be deprecated
            found = self._find(component.get("x_mitre_data_source_ref", ""))
            if found:
                component_obj.data_source_name = found[0].get("name", "")
                component_obj.data_source_id = _attack_ref(found[0])[0]

            for technique in self._detected_techniques(component["id"], component_obj):
                component_obj.add_technique_used(technique)
            self.data_components.append(component_obj)

    def _get_detection_strategies(self) -> None:
        """Get and parse detection strategies from STIX data."""
        self.detection_strategies = []
        for strategy, _ in self._valid_objects("x-mitre-detection-strategy"):
            strategy_obj = MITREDetectionStrategy(
                **self._common_fields(
                    strategy, strategy.get("x_mitre_domains", [""])[0]
                ),
                analytic_refs=list(strategy.get("x_mitre_analytic_refs", [])),
            )
            strategy_obj.add_external_references(_external_refs(strategy))

            assets_added: set[str] = set()
            for relationship in self._relationships_from("detects", strategy["id"]):
                found = self._find(relationship["target_ref"])
                if not found:
                    continue
                technique = found[0]
                technique_id = _attack_ref(technique)[0]
                if technique_id:
                    strategy_obj.add_technique(
                        {
                            "technique_id": technique_id,
                            "technique_name": sanitize_name(technique["name"]),
                        }
                    )
                for asset in self._assets_targeted_by(technique["id"]):
                    asset_id = _attack_ref(asset)[0]
                    if asset_id and asset_id not in assets_added:
                        assets_added.add(asset_id)
                        strategy_obj.add_asset(
                            {"id": asset_id, "name": sanitize_name(asset["name"])}
                        )
            self.detection_strategies.append(strategy_obj)

    def _assets_targeted_by(self, technique_ref: str) -> list[Any]:
        """Return the valid assets targeted by a technique."""
        assets = []
        for relationship in self._relationships_from("targets", technique_ref):
            found = self._find(relationship["target_ref"])
            if (
                found
                and self.is_valid_stix_object(relationship)
                and self.is_valid_stix_object(found[0])
            ):
                assets.append(found[0])
        return assets

    def _get_analytics(self) -> None:
        """Get and parse analytics from STIX data."""
        self.analytics = []
        for analytic, _ in self._valid_objects("x-mitre-analytic"):
            analytic_obj = MITREAnalytic(
                **self._common_fields(
                    analytic, analytic.get("x_mitre_domains", [""])[0]
                ),
                platforms=analytic.get("x_mitre_platforms", []),
                mutable_elements=analytic.get("x_mitre_mutable_elements", []),
            )
            analytic_obj.add_external_references(_external_refs(analytic))

            for log_source in analytic.get("x_mitre_log_source_references", []):
                item = dict(log_source)
                found = self._find(log_source.get("x_mitre_data_component_ref", ""))
                if found:
                    item["data_component_name"] = found[0].get("name", "")
                analytic_obj.add_log_source_reference(item)
            self.analytics.append(analytic_obj)

    def _link_detection_strategies_to_techniques(self) -> None:
        """Link detection strategies to techniques.

        This method creates the reverse relationship from techniques to detection strategies
        by iterating through all detection strategies and their detected techniques.
        """
        techniques = {technique.id: technique for technique in self.techniques}
        analytics = {analytic.internal_id: analytic for analytic in self.analytics}

        for strategy in self.detection_strategies:
            strategy_analytics = [
                {
                    "id": analytics[ref].id,
                    "name": analytics[ref].name,
                    "description": analytics[ref].description,
                }
                for ref in strategy.analytic_refs
                if ref in analytics
            ]
            for technique_ref in strategy.techniques:
                technique = techniques.get(technique_ref["technique_id"])
                if technique:
                    technique.add_detection_strategy(
                        {
                            "id": strategy.id,
                            "name": strategy.name,
                            "title": strategy.title,
                            "analytics": strategy_analytics,
                        }
                    )
