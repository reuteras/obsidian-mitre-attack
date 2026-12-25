"""MITRE ATT&CK Framework Models."""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from datetime import datetime


# Notes are in folders of up to 70 characters, and Windows limits the full path to
# 259 characters. This leaves about 95 characters for the location of the vault.
MAX_NAME_LENGTH = 80

# Characters that Windows and Android don't allow in file names, or that Obsidian
# doesn't allow in links
UNSAFE_CHARACTERS = str.maketrans(
    {
        "/": "／",  # noqa: RUF001
        ":": ";",
        "\\": "-",
        "|": "-",
        '"': "'",
        "<": "(",
        ">": ")",
        "[": "(",
        "]": ")",
        "?": None,
        "*": None,
        "#": None,
        "^": None,
    }
)
RESERVED_NAME_PATTERN = re.compile(r"(con|prn|aux|nul|com\d|lpt\d)(\.|$)", re.I)


def sanitize_name(name: str) -> str:
    """Return a name that is safe in Obsidian links and in files on all platforms."""
    # Sync tools and file systems store accented letters in different ways
    name = "".join(
        char
        for char in unicodedata.normalize("NFD", name.translate(UNSAFE_CHARACTERS))
        if not unicodedata.combining(char)
    )
    name = " ".join(name.split()).lstrip(". ")
    if len(name) > MAX_NAME_LENGTH:
        name = name[: MAX_NAME_LENGTH + 1].rsplit(" ", 1)[0][:MAX_NAME_LENGTH]
        start, parenthesis, end = name.rpartition("(")
        if parenthesis and ")" not in end:
            name = start
        name = name.rstrip(" -–—→;,.&+／")  # noqa: RUF001
    if RESERVED_NAME_PATTERN.match(name):
        name = f"_{name}"
    return name


def title_alias(obj: Any) -> list[str]:
    """Return a YAML list item with the full name if the note has another name."""
    if obj.title == obj.name:
        return []
    return [f"  - {json.dumps(obj.title, ensure_ascii=False)}"]


@dataclass
class MITREObject:
    """Attributes shared by all ATT&CK objects.

    The name is sanitized when the object is created, so it always matches the
    name of the generated note.
    """

    name: str
    id: str = ""  # ATT&CK ID, e.g. T1059
    internal_id: str = ""  # STIX ID
    description: str = ""
    domain: str = ""  # enterprise-attack, mobile-attack or ics-attack
    url: str = ""  # URL to page on MITRE
    version: str = ""
    created: datetime | str = ""
    modified: datetime | str = ""
    external_references: list[dict[str, str]] = field(default_factory=list)
    references: dict[str, str] = field(default_factory=dict)
    title: str = field(init=False, default="")  # The name before it was sanitized

    def __post_init__(self) -> None:
        """Sanitize the name."""
        self.title = " ".join(self.name.split())
        self.name = sanitize_name(self.name)

    def add_reference(self, name: str, url: str) -> None:
        """Add a reference, keyed by its sanitized name."""
        self.references[sanitize_name(name)] = url

    def add_external_references(self, references: list[dict[str, str]]) -> None:
        """Add external references, skipping names that are already present."""
        names = {reference["name"] for reference in self.external_references}
        for reference in references:
            if reference["name"] not in names:
                self.external_references.append(reference)
                names.add(reference["name"])


@dataclass
class MITRETactic(MITREObject):
    """Define a tactic (x-mitre-tactic)."""

    shortname: str = ""
    techniques_used: list[dict[str, Any]] = field(default_factory=list)

    def add_technique_used(self, technique: dict[str, Any]) -> None:
        """Add a technique that belongs to the tactic."""
        self.techniques_used.append(technique)


@dataclass
class MITRETechnique(MITREObject):
    """Define a technique (attack-pattern)."""

    is_subtechnique: bool = False
    main_id: str = ""  # Same as id for techniques, parent id for subtechniques
    parent_name: str = ""
    tactic_id: str = ""
    tactic_name: str = ""  # First tactic, which decides the folder of the note
    tactics: list[dict[str, str]] = field(default_factory=list)  # id, name
    detection: str = ""
    supports_remote: bool = False
    platforms: list[str] = field(default_factory=list)
    permissions_required: list[str] = field(default_factory=list)
    effective_permissions: list[str] = field(default_factory=list)
    defense_bypassed: list[str] = field(default_factory=list)
    data_sources: list[str] = field(default_factory=list)
    subtechniques: list[dict[str, Any]] = field(default_factory=list)
    procedure_examples: list[dict[str, Any]] = field(default_factory=list)
    mitigations: list[dict[str, Any]] = field(default_factory=list)
    detections: list[dict[str, Any]] = field(default_factory=list)
    targeted_assets: list[dict[str, Any]] = field(default_factory=list)
    detection_strategies: list[dict[str, Any]] = field(default_factory=list)

    def add_subtechnique(self, subtechnique: dict[str, Any]) -> None:
        """Add a subtechnique of the same main technique."""
        self.subtechniques.append(subtechnique)

    def add_procedure_example(self, procedure_example: dict[str, Any]) -> None:
        """Add a group, software or campaign that uses the technique."""
        self.procedure_examples.append(procedure_example)

    def add_mitigation(self, mitigation: dict[str, Any]) -> None:
        """Add a mitigation of the technique."""
        self.mitigations.append(mitigation)

    def add_detection(self, detection: dict[str, Any]) -> None:
        """Add a data component that detects the technique."""
        self.detections.append(detection)

    def add_targeted_asset(self, asset: dict[str, Any]) -> None:
        """Add an asset targeted by the technique."""
        self.targeted_assets.append(asset)

    def add_detection_strategy(self, detection_strategy: dict[str, Any]) -> None:
        """Add a detection strategy for the technique."""
        self.detection_strategies.append(detection_strategy)


@dataclass
class MITREMitigation(MITREObject):
    """Define a mitigation (course-of-action)."""

    mitigates: list[dict[str, Any]] = field(default_factory=list)

    def add_mitigated_technique(self, technique: dict[str, Any]) -> None:
        """Add a technique addressed by the mitigation."""
        self.mitigates.append(technique)


@dataclass
class MITREGroup(MITREObject):
    """Define a group (intrusion-set)."""

    aliases: list[str] = field(default_factory=list)
    aliases_references: list[dict[str, str]] = field(default_factory=list)
    contributors: list[str] = field(default_factory=list)
    software_used: list[dict[str, Any]] = field(default_factory=list)
    techniques_used: list[dict[str, Any]] = field(default_factory=list)
    campaigns: list[dict[str, str]] = field(default_factory=list)

    def add_alias_reference(self, reference: dict[str, str]) -> None:
        """Add the description of an associated group name."""
        self.aliases_references.append(reference)

    def add_software_used(self, software: dict[str, Any]) -> None:
        """Add software used by the group."""
        self.software_used.append(software)

    def add_technique_used(self, technique: dict[str, Any]) -> None:
        """Add a technique used by the group."""
        self.techniques_used.append(technique)


@dataclass
class MITRESoftware(MITREObject):
    """Define software (malware or tool)."""

    type: str = ""
    aliases: list[str] = field(default_factory=list)
    platforms: list[str] = field(default_factory=list)
    contributors: list[str] = field(default_factory=list)
    techniques_used: list[dict[str, Any]] = field(default_factory=list)
    groups_using: list[dict[str, Any]] = field(default_factory=list)
    campaigns_using: list[dict[str, Any]] = field(default_factory=list)

    def add_technique_used(self, technique: dict[str, Any]) -> None:
        """Add a technique used by the software."""
        self.techniques_used.append(technique)

    def add_group_using(self, group: dict[str, Any]) -> None:
        """Add a group that uses the software."""
        self.groups_using.append(group)

    def add_campaign_using(self, campaign: dict[str, Any]) -> None:
        """Add a campaign that uses the software."""
        self.campaigns_using.append(campaign)


@dataclass
class MITRECampaign(MITREObject):
    """Define a campaign (campaign)."""

    aliases: list[str] = field(default_factory=list)
    first_seen: datetime | str = ""
    last_seen: datetime | str = ""
    groups: list[dict[str, Any]] = field(default_factory=list)
    software_used: list[dict[str, Any]] = field(default_factory=list)
    techniques_used: list[dict[str, Any]] = field(default_factory=list)

    def add_group(self, group: dict[str, Any]) -> None:
        """Add a group the campaign is attributed to."""
        self.groups.append(group)

    def add_software_used(self, software: dict[str, Any]) -> None:
        """Add software used in the campaign."""
        self.software_used.append(software)

    def add_technique_used(self, technique: dict[str, Any]) -> None:
        """Add a technique used in the campaign."""
        self.techniques_used.append(technique)


@dataclass
class MITREAsset(MITREObject):
    """Define an asset (x-mitre-asset)."""

    platforms: list[str] = field(default_factory=list)
    sectors: list[str] = field(default_factory=list)
    related_assets: list[dict[str, Any]] = field(default_factory=list)
    techniques_used: list[dict[str, Any]] = field(default_factory=list)

    def add_related_asset(self, asset: dict[str, Any]) -> None:
        """Add a related asset."""
        self.related_assets.append(asset)

    def add_technique_used(self, technique: dict[str, Any]) -> None:
        """Add a technique that targets the asset."""
        self.techniques_used.append(technique)


@dataclass
class MITREDataSource(MITREObject):
    """Define a data source (x-mitre-data-source)."""

    platforms: list[str] = field(default_factory=list)
    collection_layers: list[str] = field(default_factory=list)
    contributors: list[str] = field(default_factory=list)
    data_components: list[dict[str, Any]] = field(default_factory=list)

    def add_data_component(self, data_component: dict[str, Any]) -> None:
        """Add a data component of the data source."""
        self.data_components.append(data_component)


@dataclass
class MITREDataComponent(MITREObject):
    """Define a data component (x-mitre-data-component)."""

    data_source_name: str = ""
    data_source_id: str = ""
    techniques_used: list[dict[str, Any]] = field(default_factory=list)

    def add_technique_used(self, technique: dict[str, Any]) -> None:
        """Add a technique detected with the data component."""
        self.techniques_used.append(technique)


@dataclass
class MITREDetectionStrategy(MITREObject):
    """Define a detection strategy (x-mitre-detection-strategy)."""

    analytic_refs: list[str] = field(default_factory=list)  # STIX IDs of analytics
    techniques: list[dict[str, Any]] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)

    def add_technique(self, technique: dict[str, Any]) -> None:
        """Add a technique detected by the strategy."""
        self.techniques.append(technique)

    def add_asset(self, asset: dict[str, Any]) -> None:
        """Add an asset targeted by the detected techniques."""
        self.assets.append(asset)


@dataclass
class MITREAnalytic(MITREObject):
    """Define an analytic (x-mitre-analytic)."""

    platforms: list[str] = field(default_factory=list)
    log_source_references: list[dict[str, Any]] = field(default_factory=list)
    mutable_elements: list[dict[str, Any]] = field(default_factory=list)

    def add_log_source_reference(self, log_source: dict[str, Any]) -> None:
        """Add a log source used by the analytic."""
        self.log_source_references.append(log_source)
