"""AtlasParser class to get and parse MITRE ATLAS data."""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

import yaml

from .atlas_models import (
    ATLASCaseStudy,
    ATLASEntity,
    ATLASMitigation,
    ATLASObject,
    ATLASSoftware,
    ATLASTactic,
    ATLASTechnique,
)
from .fetch import fetch_text
from .models import sanitize_name

if TYPE_CHECKING:
    from collections.abc import Sequence

logger = logging.getLogger(__name__)

# Citations in ATLAS descriptions, e.g. "[[owasp-llm-top10]]". The key is the id
# of an entry in the "references" list of the same object.
ATLAS_CITATION_PATTERN = re.compile(r"\[\[([\w.-]+)\]\]")

# Marks the part of a procedure that shows a technique, e.g. in a quoted prompt
ATLAS_TAG_PATTERN = re.compile(r"</?atlas-technique\b[^>]*>")

# The ATLAS matrix's own id in the "relationships" section, used to look up
# tactic ordering via "sequences" relationships.
ATLAS_MATRIX_ID = "ATLAS-matrix"

# Relationships of entities and software, with the role of the target if the type
# of the target doesn't say it all.
ATLAS_RELATED_ROLES = {
    "uses": "",
    "implements": "",
    "attributed-to": "Attributed to",
    "reported-by": "Reported by",
}

# format-version used by this parser. The manifest.yaml lists one or more
# formats per release; we always pick this one.
ATLAS_FORMAT_VERSION_PREFIX = "6."


class AtlasParser:
    """Get and parse MITRE ATLAS data, creating Tactic, Technique, Mitigation and Case Study objects.

    Gets the ATLAS data (YAML) from the mitre-atlas/atlas-data GitHub repository.
    """

    def __init__(self, repo_url: str, version: str = "latest") -> None:
        """Initialize the AtlasParser object."""
        self.url: str = repo_url
        self.version: str = version

        self.tactics: list[ATLASTactic] = []
        self.techniques: list[ATLASTechnique] = []
        self.mitigations: list[ATLASMitigation] = []
        self.case_studies: list[ATLASCaseStudy] = []
        self.entities: list[ATLASEntity] = []
        self.software: list[ATLASSoftware] = []
        # Footnote label -> definition, for citations in descriptions
        self.footnotes: dict[str, str] = {}

        self.resolved_version: str = ""
        self.data: dict[str, Any] = {}

    def _resolve_source_url(self) -> str:
        """Resolve the requested version to a concrete, non-symlink YAML URL.

        dist/ATLAS-latest.yaml (and dist/v6/ATLAS-latest.yaml) are git symlinks;
        GitHub's raw server returns their literal target path as text rather than
        resolving them, so we resolve the actual file via dist/manifest.yaml
        instead, which lists concrete paths per release.
        """
        manifest_url = f"{self.url}/dist/manifest.yaml"
        logger.debug("Getting ATLAS manifest from %s", manifest_url)
        text = fetch_text(manifest_url)
        manifest: list[dict[str, Any]] = yaml.safe_load(text)

        if self.version == "latest":
            release = manifest[0]
        else:
            matches = [
                entry for entry in manifest if str(entry["release"]) == self.version
            ]
            if not matches:
                raise ValueError(
                    f"ATLAS release '{self.version}' not found in manifest.yaml"
                )
            release = matches[0]

        self.resolved_version = str(release["release"])
        format_matches = [
            entry
            for entry in release["versions"]
            if str(entry["format-version"]).startswith(ATLAS_FORMAT_VERSION_PREFIX)
        ]
        if not format_matches:
            raise ValueError(
                f"ATLAS release '{self.resolved_version}' has no format-version "
                f"{ATLAS_FORMAT_VERSION_PREFIX}x entry"
            )
        path = format_matches[0]["path"]
        return f"{self.url}/dist/{path}"

    def get_data(self) -> None:
        """Download and load the ATLAS YAML data."""
        source_url = self._resolve_source_url()
        logger.debug(
            "Getting ATLAS data (release %s) from %s", self.resolved_version, source_url
        )
        text = fetch_text(source_url)
        self.data = yaml.safe_load(text)
        logger.debug("ATLAS data loaded successfully")

    def parse(self) -> None:
        """Parse all types of objects and their relationships from ATLAS data."""
        relationships: dict[str, dict[str, list[dict[str, Any]]]] = self.data.get(
            "relationships", {}
        )

        logger.debug("Parsing ATLAS tactics")
        self._parse_tactics(relationships=relationships)
        logger.debug("Parsing ATLAS techniques")
        self._parse_techniques(relationships=relationships)
        logger.debug("Parsing ATLAS mitigations")
        self._parse_mitigations(relationships=relationships)
        logger.debug("Parsing ATLAS case studies")
        self._parse_case_studies(relationships=relationships)
        logger.debug("Parsing ATLAS entities and software")
        self._parse_entities()
        self._parse_software()
        self._link_entities_and_software(relationships=relationships)
        logger.debug("Linking ATLAS tactics to techniques")
        self._link_tactics_to_techniques()
        logger.debug("ATLAS data parsed successfully")

    def _convert_citations(
        self, text: str, object_id: str, references: list[dict[str, str]]
    ) -> str:
        """Convert ATLAS citations to footnotes and store their definitions.

        Labels include the object ID, since a note can quote descriptions from
        several objects that use the same key for different references.
        """
        text = ATLAS_TAG_PATTERN.sub("", text)
        references_by_id = {
            str(reference.get("id", "")): reference for reference in references
        }

        def match_citation(match: re.Match[str]) -> str:
            key = match.group(1)
            reference = references_by_id.get(key, {})
            url = reference.get("url", "")
            if not url:
                # Nothing to cite, but don't leave a link to a missing note
                return f"[{key}]"
            title = " ".join((reference.get("title") or url).split())
            title = title.replace("[", "\\[").replace("]", "\\]")
            label = f"{object_id}-{key}".replace(".", "-")
            self.footnotes[label] = f"[{title}]({url})"
            return f"[^{label}]"

        return ATLAS_CITATION_PATTERN.sub(match_citation, text)

    def _parse_tactics(
        self, relationships: dict[str, dict[str, list[dict[str, Any]]]]
    ) -> None:
        """Parse tactics and their position on the ATLAS matrix."""
        positions: dict[str, int] = {}
        for sequence in relationships.get(ATLAS_MATRIX_ID, {}).get("sequences", []):
            positions[sequence["target"]] = sequence.get("position", 0)

        for tactic_id, tactic in self.data.get("tactics", {}).items():
            tactic_obj = ATLASTactic(name=tactic["name"])
            tactic_obj.id = tactic_id
            tactic_obj.description = self._convert_citations(
                tactic.get("description", ""), tactic_id, tactic.get("references", [])
            )
            tactic_obj.created = tactic.get("created-date", "")
            tactic_obj.modified = tactic.get("modified-date", "")
            tactic_obj.url = f"https://atlas.mitre.org/tactics/{tactic_id}"
            tactic_obj.position = positions.get(tactic_id, 0)
            self.tactics.append(tactic_obj)

    def _parse_techniques(
        self, relationships: dict[str, dict[str, list[dict[str, Any]]]]
    ) -> None:
        """Parse techniques, resolving tactic and parent/subtechnique relationships."""
        techniques_data: dict[str, dict[str, Any]] = self.data.get("techniques", {})
        tactic_names: dict[str, str] = {
            tactic_id: sanitize_name(tactic["name"])
            for tactic_id, tactic in self.data.get("tactics", {}).items()
        }

        technique_by_id: dict[str, ATLASTechnique] = {}

        for technique_id, technique in techniques_data.items():
            technique_obj = ATLASTechnique(name=technique["name"])
            technique_obj.id = technique_id
            technique_obj.description = self._convert_citations(
                technique.get("description", ""),
                technique_id,
                technique.get("references", []),
            )
            technique_obj.created = technique.get("created-date", "")
            technique_obj.modified = technique.get("modified-date", "")
            technique_obj.platforms = technique.get("platforms", [])
            technique_obj.maturity = technique.get("maturity", "")
            technique_obj.url = f"https://atlas.mitre.org/techniques/{technique_id}"

            attack_reference = technique.get("attack-reference")
            if attack_reference:
                technique_obj.attack_reference = {
                    "id": attack_reference.get("id", ""),
                    "url": attack_reference.get("url", ""),
                }

            technique_relationships = relationships.get(technique_id, {})

            for achieves in technique_relationships.get("achieves", []):
                tactic_id = achieves["target"]
                technique_obj.tactic_id = tactic_id
                technique_obj.tactic_name = tactic_names.get(tactic_id, "")
                technique_obj.tactics.append(
                    {"id": tactic_id, "name": technique_obj.tactic_name}
                )

            for specializes in technique_relationships.get("specializes", []):
                technique_obj.is_subtechnique = True
                technique_obj.parent_id = specializes["target"]

            technique_obj.main_id = (
                technique_obj.parent_id
                if technique_obj.is_subtechnique
                else technique_id
            )

            technique_by_id[technique_id] = technique_obj
            self.techniques.append(technique_obj)

        # Resolve parent name and build the parent's subtechniques list.
        for technique_obj in self.techniques:
            if (
                technique_obj.is_subtechnique
                and technique_obj.parent_id in technique_by_id
            ):
                parent = technique_by_id[technique_obj.parent_id]
                technique_obj.parent_name = parent.name
                parent.subtechniques = {
                    "id": technique_obj.id,
                    "name": technique_obj.name,
                }

    def _parse_mitigations(
        self, relationships: dict[str, dict[str, list[dict[str, Any]]]]
    ) -> None:
        """Parse mitigations and their mitigated techniques, linking back to techniques."""
        technique_by_id: dict[str, ATLASTechnique] = {
            technique.id: technique for technique in self.techniques
        }
        technique_names: dict[str, str] = {
            technique_id: sanitize_name(technique["name"])
            for technique_id, technique in self.data.get("techniques", {}).items()
        }

        for mitigation_id, mitigation in self.data.get("mitigations", {}).items():
            mitigation_obj = ATLASMitigation(name=mitigation["name"])
            mitigation_obj.id = mitigation_id
            mitigation_obj.description = self._convert_citations(
                mitigation.get("description", ""),
                mitigation_id,
                mitigation.get("references", []),
            )
            mitigation_obj.created = mitigation.get("created-date", "")
            mitigation_obj.modified = mitigation.get("modified-date", "")
            mitigation_obj.lifecycle_phases = mitigation.get("lifecycle-phases", [])
            mitigation_obj.categories = mitigation.get("categories", [])
            mitigation_obj.url = f"https://atlas.mitre.org/mitigations/{mitigation_id}"

            for mitigates in relationships.get(mitigation_id, {}).get("mitigates", []):
                technique_id = mitigates["target"]
                description = self._convert_citations(
                    mitigates.get("description", ""),
                    mitigation_id,
                    mitigation.get("references", []),
                )
                item = {
                    "id": technique_id,
                    "name": technique_names.get(technique_id, ""),
                    "description": description,
                }
                mitigation_obj.techniques_mitigated = item

                technique_obj = technique_by_id.get(technique_id)
                if technique_obj is not None:
                    technique_obj.mitigations = {
                        "id": mitigation_id,
                        "name": mitigation_obj.name,
                        "description": description,
                    }

            self.mitigations.append(mitigation_obj)

    def _parse_case_studies(
        self, relationships: dict[str, dict[str, list[dict[str, Any]]]]
    ) -> None:
        """Parse case studies and their procedure steps, linking back to techniques."""
        technique_by_id: dict[str, ATLASTechnique] = {
            technique.id: technique for technique in self.techniques
        }
        technique_names: dict[str, str] = {
            technique_id: sanitize_name(technique["name"])
            for technique_id, technique in self.data.get("techniques", {}).items()
        }
        tactic_names: dict[str, str] = {
            tactic_id: sanitize_name(tactic["name"])
            for tactic_id, tactic in self.data.get("tactics", {}).items()
        }

        for case_study_id, case_study in self.data.get("case-studies", {}).items():
            case_study_obj = ATLASCaseStudy(name=case_study["name"])
            case_study_obj.id = case_study_id
            case_study_obj.description = self._convert_citations(
                case_study.get("description", ""),
                case_study_id,
                case_study.get("references", []),
            )
            case_study_obj.created = case_study.get("created-date", "")
            case_study_obj.modified = case_study.get("modified-date", "")
            case_study_obj.type = case_study.get("type", "")
            case_study_obj.actor = case_study.get("actor", "")
            case_study_obj.target = case_study.get("target", "")
            case_study_obj.date = case_study.get("date", "")
            case_study_obj.date_granularity = case_study.get("date-granularity", "")
            # atlas.mitre.org's URL path for case studies is not confirmed against
            # the live site (it renders client-side and direct fetches 404'd); this
            # is a best-effort guess following the site's other "/{plural}/{id}"
            # patterns.
            case_study_obj.url = f"https://atlas.mitre.org/studies/{case_study_id}"

            for reference in case_study.get("references", []):
                case_study_obj.references = {
                    "id": reference.get("id", ""),
                    "title": reference.get("title", ""),
                    "url": reference.get("url", ""),
                }

            steps = relationships.get(case_study_id, {}).get("employs", [])
            for step in sorted(steps, key=lambda s: s.get("step-id", "")):
                technique_id = step["target"]
                tactic_id = step.get("tactic", "")
                description = self._convert_citations(
                    step.get("description", ""),
                    case_study_id,
                    case_study.get("references", []),
                )
                step_item = {
                    "step_id": step.get("step-id", ""),
                    "tactic_id": tactic_id,
                    "tactic_name": tactic_names.get(tactic_id, ""),
                    "technique_id": technique_id,
                    "technique_name": technique_names.get(technique_id, ""),
                    "description": description,
                }
                case_study_obj.procedure = step_item

                technique_obj = technique_by_id.get(technique_id)
                if technique_obj is not None:
                    technique_obj.case_studies = {
                        "id": case_study_id,
                        "name": case_study_obj.name,
                        "description": description,
                    }

            self.case_studies.append(case_study_obj)

    def _set_common_fields(
        self, obj: ATLASObject, object_id: str, data: dict[str, Any]
    ) -> None:
        """Set the fields that entities and software share."""
        obj.id = object_id
        obj.description = self._convert_citations(
            data.get("description", ""), object_id, data.get("references", [])
        )
        obj.created = data.get("created-date", "")
        obj.modified = data.get("modified-date", "")
        obj.url = f"https://atlas.mitre.org/{obj.section}/{object_id}"

    def _parse_entities(self) -> None:
        """Parse entities. ATLAS releases before 2026.10 have none."""
        for entity_id, entity in self.data.get("entities", {}).items():
            entity_obj = ATLASEntity(name=entity["name"])
            self._set_common_fields(entity_obj, entity_id, entity)
            entity_obj.type = entity.get("entity-type", "")
            entity_obj.attack_reference = entity.get("attack-reference", {})
            entity_obj.associated_entities = [
                {
                    "name": associated["name"],
                    "description": self._convert_citations(
                        associated.get("description", ""),
                        entity_id,
                        entity.get("references", []),
                    ),
                }
                for associated in entity.get("associated-entities", [])
            ]
            self.entities.append(entity_obj)

    def _parse_software(self) -> None:
        """Parse software. ATLAS releases before 2026.10 have none."""
        for software_id, software in self.data.get("software", {}).items():
            software_obj = ATLASSoftware(name=software["name"])
            self._set_common_fields(software_obj, software_id, software)
            software_obj.type = software.get("software-type", "")
            software_obj.categories = software.get("software-categories", [])
            software_obj.aliases = software.get("aliases", [])
            software_obj.attack_reference = software.get("attack-reference", {})
            self.software.append(software_obj)

    def _link_entities_and_software(
        self, relationships: dict[str, dict[str, list[dict[str, Any]]]]
    ) -> None:
        """Link entities and software to each other, techniques and case studies."""
        groups: tuple[Sequence[ATLASObject], ...] = (
            self.techniques,
            self.case_studies,
            self.entities,
            self.software,
        )
        objects = {obj.id: obj for group in groups for obj in group}
        for source_id, source in objects.items():
            references = self.data[source.section][source_id].get("references", [])
            for relationship_type, role in ATLAS_RELATED_ROLES.items():
                for item in relationships.get(source_id, {}).get(relationship_type, []):
                    target = objects.get(item["target"])
                    if target is None:
                        continue
                    details = {
                        "role": role,
                        "purpose": item.get("activity-purpose", ""),
                        "description": self._convert_citations(
                            item.get("description", ""), source_id, references
                        ),
                    }
                    for obj, other in ((source, target), (target, source)):
                        obj.related[other.section].append(
                            {"id": other.id, "name": other.name, **details}
                        )

    def _link_tactics_to_techniques(self) -> None:
        """Populate each tactic's techniques_used list from parsed techniques."""
        tactics_by_id: dict[str, ATLASTactic] = {
            tactic.id: tactic for tactic in self.tactics
        }
        for technique in self.techniques:
            for tactic in technique.tactics:
                if tactic["id"] in tactics_by_id:
                    tactics_by_id[tactic["id"]].techniques_used = {
                        "id": technique.id,
                        "name": technique.name,
                        "description": technique.description,
                    }
