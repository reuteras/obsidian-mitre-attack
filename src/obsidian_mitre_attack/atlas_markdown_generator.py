"""Generate markdown notes for MITRE ATLAS data."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .markdown_generator import escape_tags, table_text, wikilink
from .models import sanitize_name, title_alias

if TYPE_CHECKING:
    import argparse

    from .atlas_models import ATLASObject
    from .atlas_parser import AtlasParser

# Matches inline markdown links to other ATLAS objects, e.g.
# "[Create Proxy AI Model](/techniques/AML.T0005)". Some have a space before the
# path. These are all sections of atlas.mitre.org that have a page per object.
ATLAS_LINK_PATTERN = re.compile(
    r"\[([^\]]*?)\]\(\s*/"
    r"(techniques|tactics|mitigations|studies|entities|software)/([^\)\s]+)\s*\)"
)

FOOTNOTE_PATTERN = re.compile(r"\[\^([^\]]+)\]")


def convert_atlas_local_links(text: str, notes: dict[str, str] | None = None) -> str:
    """Convert inline ATLAS markdown links to Obsidian wikilinks.

    Args:
        text: Text to convert.
        notes: Name of the note for each ATLAS ID. Without it, the name is
            guessed from the link text, which can differ from the note's name.
    """

    def match_link(match: re.Match[str]) -> str:
        name, section, atlas_id = match.groups()
        guess = f"{sanitize_name(name)} - {atlas_id}"
        if notes is None or notes.get(atlas_id) == guess:
            return f"[[{guess}]]"
        if atlas_id in notes:
            return wikilink(match, notes[atlas_id], name)
        return f"[{name}](https://atlas.mitre.org/{section}/{atlas_id})"

    return ATLAS_LINK_PATTERN.sub(match_link, text)


class AtlasMarkdownGenerator:
    """Class to generate markdown notes for MITRE ATLAS data."""

    def __init__(
        self,
        output_dir: str,
        atlas_data: AtlasParser,
        arguments: argparse.Namespace,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize the class."""
        self.output_dir = Path(output_dir, "ATLAS")
        self.tactics = atlas_data.tactics
        self.techniques = atlas_data.techniques
        self.mitigations = atlas_data.mitigations
        self.case_studies = atlas_data.case_studies
        self.entities = atlas_data.entities
        self.software = atlas_data.software
        self.footnotes = atlas_data.footnotes
        self.notes = {
            obj.id: f"{obj.name} - {obj.id}"
            for objects in (
                self.tactics,
                self.techniques,
                self.mitigations,
                self.case_studies,
                self.entities,
                self.software,
            )
            for obj in objects
        }
        self.tags_prefix = arguments.tags
        self.config = config or {}

    def _write_note(self, path: Path, lines: list[str], url: str) -> None:
        """Write a note, adding definitions for the footnotes it uses."""
        content = convert_atlas_local_links("\n".join(lines), self.notes)
        content = content.replace("ATLAS_URL", url).rstrip("\n") + "\n"
        labels = dict.fromkeys(FOOTNOTE_PATTERN.findall(content))
        definitions = [
            f"[^{label}]: {self.footnotes[label]}\n"
            for label in labels
            if label in self.footnotes
        ]
        if definitions:
            content += "\n" + "".join(definitions)
        path.write_text(escape_tags(content), encoding="utf-8")

    @staticmethod
    def _related_table(obj: ATLASObject, section: str, heading: str) -> list[str]:
        """Return a table of related objects, with only the columns that are used."""
        items = sorted(obj.related[section], key=lambda item: item["id"])
        if not items:
            return []
        columns = [
            column
            for column in ("role", "purpose", "description")
            if any(item[column] for item in items)
        ]
        titles = ["ID", "Name", *(column.capitalize() for column in columns)]
        lines = [
            "",
            "",
            f"### {heading}",
            "",
            f"| {' | '.join(titles)} |",
            f"| {' | '.join('---' for _ in titles)} |",
        ]
        for item in items:
            note = f"{item['name']} - {item['id']}"
            cells = [
                f"[[{note} \\| {item['id']}]]",
                f"[[{note} \\| {item['name']}]]",
                *(table_text(item[column].strip()) for column in columns),
            ]
            lines.append(f"| {' | '.join(cells)} |")
        return lines

    def create_tactic_notes(self) -> None:
        """Function to create markdown notes for ATLAS tactics."""
        tactics_dir = Path(self.output_dir, "Tactics")
        tactics_dir.mkdir(parents=True, exist_ok=True)

        for tactic in self.tactics:
            tactic_file = Path(tactics_dir, f"{tactic.name} - {tactic.id}.md")

            lines = [
                "---\naliases:",
                f"  - {tactic.id}",
                *title_alias(tactic),
                f"  - {tactic.name}",
                f"  - {tactic.name} ({tactic.id})",
                f"  - {tactic.id} ({tactic.name})",
                "url: ATLAS_URL",
                "tags:",
                f"  - {self.tags_prefix}atlas",
                f"  - {self.tags_prefix}atlas_tactic",
                "---",
                "",
                f"## {tactic.id}",
                "",
                tactic.description,
                "",
                "> [!info]",
                f"> ID: {tactic.id}",
                f"> Created: {tactic.created}",
                f"> Last Modified: {tactic.modified}",
                "",
                "",
            ]

            if tactic.techniques_used:
                lines.extend(
                    [
                        "### Techniques",
                        "",
                        "| ID | Name | Description |",
                        "| --- | --- | --- |",
                    ]
                )
                for technique in sorted(tactic.techniques_used, key=lambda x: x["id"]):
                    description: str = table_text(
                        technique["description"].split("\n")[0]
                    )
                    lines.append(
                        f"| [[{technique['name']} - {technique['id']} \\| {technique['id']}]] | {technique['name']} | {description} |"
                    )

            self._write_note(tactic_file, lines, tactic.url)

    def create_technique_notes(self) -> None:  # noqa: PLR0912
        """Function to create markdown notes for ATLAS techniques."""
        techniques_dir = Path(self.output_dir, "Techniques")
        techniques_dir.mkdir(parents=True, exist_ok=True)

        for technique in self.techniques:
            technique_file = Path(
                techniques_dir, f"{technique.name} - {technique.id}.md"
            )

            lines = [
                "---\naliases:",
                f"  - {technique.id}",
                *title_alias(technique),
                f"  - {technique.name}",
                f"  - {technique.name} ({technique.id})",
                f"  - {technique.id} ({technique.name})",
                "url: ATLAS_URL",
                "tags:",
                f"  - {self.tags_prefix}atlas",
                f"  - {self.tags_prefix}atlas_technique",
            ]
            for platform in technique.platforms:
                if platform:
                    lines.append(f"  - {self.tags_prefix}{platform.replace(' ', '_')}")
            lines.extend(["---", ""])

            if technique.is_subtechnique:
                lines.append(f"## {technique.parent_name}: {technique.title}")
            else:
                lines.append(f"## {technique.title}")
            lines.extend(["", technique.description, ""])

            lines.append("> [!info]")
            lines.append(f"> ID: {technique.id}")
            if technique.is_subtechnique:
                lines.append(
                    f"> Sub-technique of: [[{technique.parent_name} - {technique.main_id} \\| {technique.main_id}]]"
                )
            elif technique.subtechniques:
                sub_links = [
                    f"[[{sub['name']} - {sub['id']} \\| {sub['id']}]]"
                    for sub in sorted(technique.subtechniques, key=lambda x: x["id"])
                ]
                lines.append(f"> Sub-techniques: {', '.join(sub_links)}")
            if technique.tactics:
                tactic_links = [
                    f"[[{tactic['name']} - {tactic['id']} \\| {tactic['name']}]]"
                    for tactic in technique.tactics
                ]
                lines.append(f"> Tactic: {', '.join(tactic_links)}")
            if technique.maturity:
                lines.append(f"> Maturity: {technique.maturity}")
            if technique.platforms:
                lines.append(f"> Platforms: {', '.join(technique.platforms)}")
            if technique.attack_reference:
                attack_id = technique.attack_reference.get("id", "")
                attack_url = technique.attack_reference.get("url", "")
                if attack_id and attack_url:
                    lines.append(f"> ATT&CK Technique: [{attack_id}]({attack_url})")
            lines.extend(
                [
                    f"> Created: {technique.created}",
                    f"> Last Modified: {technique.modified}",
                    "",
                    "",
                ]
            )

            lines.append("### Mitigations")
            if technique.mitigations:
                lines.extend(["", "| ID | Name | Description |", "| --- | --- | --- |"])
                for mitigation in sorted(technique.mitigations, key=lambda x: x["id"]):
                    description = table_text(mitigation["description"])
                    lines.append(
                        f"| [[{mitigation['name']} - {mitigation['id']} \\| {mitigation['id']}]] | [[{mitigation['name']} - {mitigation['id']} \\| {mitigation['name']}]] | {description} |"
                    )
            else:
                lines.append("")
                lines.append("No mitigations documented for this technique.")

            if technique.case_studies:
                lines.extend(
                    [
                        "",
                        "",
                        "### Case Studies",
                        "",
                        "| ID | Name | Description |",
                        "| --- | --- | --- |",
                    ]
                )
                for case_study in sorted(technique.case_studies, key=lambda x: x["id"]):
                    description = table_text(case_study["description"])
                    lines.append(
                        f"| [[{case_study['name']} - {case_study['id']} \\| {case_study['id']}]] | [[{case_study['name']} - {case_study['id']} \\| {case_study['name']}]] | {description} |"
                    )

            lines.extend(self._related_table(technique, "entities", "Entities"))
            lines.extend(self._related_table(technique, "software", "Software"))

            self._write_note(technique_file, lines, technique.url)

    def create_mitigation_notes(self) -> None:
        """Function to create markdown notes for ATLAS mitigations."""
        mitigations_dir = Path(self.output_dir, "Defenses", "Mitigations")
        mitigations_dir.mkdir(parents=True, exist_ok=True)

        for mitigation in self.mitigations:
            mitigation_file = Path(
                mitigations_dir, f"{mitigation.name} - {mitigation.id}.md"
            )

            lines = [
                "---\naliases:",
                f"  - {mitigation.id}",
                *title_alias(mitigation),
                f"  - {mitigation.name}",
                f"  - {mitigation.name} ({mitigation.id})",
                f"  - {mitigation.id} ({mitigation.name})",
                "url: ATLAS_URL",
                "tags:",
                f"  - {self.tags_prefix}atlas",
                f"  - {self.tags_prefix}atlas_mitigation",
                "---",
                "",
                f"## {mitigation.id}",
                "",
                mitigation.description,
                "",
                "> [!info]",
                f"> ID: {mitigation.id}",
            ]
            if mitigation.lifecycle_phases:
                lines.append(
                    f"> Lifecycle Phases: {', '.join(mitigation.lifecycle_phases)}"
                )
            if mitigation.categories:
                lines.append(f"> Categories: {', '.join(mitigation.categories)}")
            lines.extend(
                [
                    f"> Created: {mitigation.created}",
                    f"> Last Modified: {mitigation.modified}",
                    "",
                    "",
                    "### Techniques Addressed by Mitigation",
                ]
            )

            if mitigation.techniques_mitigated:
                lines.extend(["", "| ID | Name | Description |", "| --- | --- | --- |"])
                for technique in sorted(
                    mitigation.techniques_mitigated, key=lambda x: x["id"]
                ):
                    description = table_text(technique["description"])
                    lines.append(
                        f"| [[{technique['name']} - {technique['id']} \\| {technique['id']}]] | {technique['name']} | {description} |"
                    )

            self._write_note(mitigation_file, lines, mitigation.url)

    def create_case_study_notes(self) -> None:
        """Function to create markdown notes for ATLAS case studies."""
        case_studies_dir = Path(self.output_dir, "Case Studies")
        case_studies_dir.mkdir(parents=True, exist_ok=True)

        for case_study in self.case_studies:
            case_study_file = Path(
                case_studies_dir, f"{case_study.name} - {case_study.id}.md"
            )

            lines = [
                "---\naliases:",
                f"  - {case_study.id}",
                *title_alias(case_study),
                f"  - {case_study.name}",
                f"  - {case_study.name} ({case_study.id})",
                f"  - {case_study.id} ({case_study.name})",
                "url: ATLAS_URL",
                "tags:",
                f"  - {self.tags_prefix}atlas",
                f"  - {self.tags_prefix}atlas_case_study",
                "---",
                "",
                f"## {case_study.title}",
                "",
                case_study.description,
                "",
                "> [!info]",
                f"> ID: {case_study.id}",
            ]
            if case_study.type:
                lines.append(f"> Type: {case_study.type}")
            if case_study.actor:
                lines.append(f"> Actor: {case_study.actor}")
            if case_study.target:
                lines.append(f"> Target: {case_study.target}")
            if case_study.date:
                lines.append(
                    f"> Date: {case_study.date} ({case_study.date_granularity})"
                )
            lines.extend(
                [
                    f"> Created: {case_study.created}",
                    f"> Last Modified: {case_study.modified}",
                    "",
                    "",
                ]
            )

            if case_study.procedure:
                lines.extend(
                    [
                        "### Procedure",
                        "",
                        "| Step | Tactic | Technique | Description |",
                        "| --- | --- | --- | --- |",
                    ]
                )
                for step in case_study.procedure:
                    description = table_text(step["description"])
                    tactic_cell = (
                        f"[[{step['tactic_name']} - {step['tactic_id']} \\| {step['tactic_name']}]]"
                        if step["tactic_id"]
                        else ""
                    )
                    technique_cell = f"[[{step['technique_name']} - {step['technique_id']} \\| {step['technique_name']}]]"
                    lines.append(
                        f"| {step['step_id']} | {tactic_cell} | {technique_cell} | {description} |"
                    )

            lines.extend(self._related_table(case_study, "entities", "Entities"))
            lines.extend(self._related_table(case_study, "software", "Software"))

            if case_study.references:
                lines.extend(["", "", "### References", ""])
                for reference in case_study.references:
                    title = reference.get("title", "")
                    url = reference.get("url", "")
                    if title and url:
                        lines.append(f"- [{title}]({url})")

            self._write_note(case_study_file, lines, case_study.url)

    def _header(self, obj: ATLASObject, tag: str, aliases: list[str]) -> list[str]:
        """Return the frontmatter, heading and description of a note."""
        names = [
            obj.id,
            obj.name,
            f"{obj.name} ({obj.id})",
            f"{obj.id} ({obj.name})",
            *aliases,
        ]
        return [
            "---\naliases:",
            *(f"  - {name}" for name in dict.fromkeys(names)),
            *title_alias(obj),
            "url: ATLAS_URL",
            "tags:",
            f"  - {self.tags_prefix}atlas",
            f"  - {self.tags_prefix}{tag}",
            "---",
            "",
            f"## {obj.title}",
            "",
            obj.description,
            "",
            "> [!info]",
            f"> ID: {obj.id}",
        ]

    @staticmethod
    def _info_end(obj: ATLASObject, attack_reference: dict[str, str]) -> list[str]:
        """Return the last lines of the info callout."""
        lines = []
        if attack_reference:
            lines.append(
                f"> ATT&CK: [{attack_reference['id']}]({attack_reference['url']})"
            )
        return [
            *lines,
            f"> Created: {obj.created}",
            f"> Last Modified: {obj.modified}",
        ]

    def create_entity_notes(self) -> None:
        """Function to create markdown notes for ATLAS entities."""
        entities_dir = Path(self.output_dir, "Entities")
        if self.entities:
            entities_dir.mkdir(parents=True, exist_ok=True)

        for entity in self.entities:
            associated_names = [
                sanitize_name(associated["name"])
                for associated in entity.associated_entities
            ]
            lines = self._header(entity, "atlas_entity", associated_names)
            if entity.type:
                lines.append(f"> Type: {entity.type}")
            lines.extend(self._info_end(entity, entity.attack_reference))

            if entity.associated_entities:
                lines.extend(["", "", "### Associated Entities", ""])
                for associated in entity.associated_entities:
                    description = associated["description"]
                    # Some only have a citation, which belongs to the name
                    separator = "" if description.startswith("[^") else ": "
                    lines.append(
                        f"- {associated['name']}{separator if description else ''}{description}"
                    )

            lines.extend(self._related_table(entity, "case-studies", "Case Studies"))
            lines.extend(self._related_table(entity, "software", "Software Used"))
            lines.extend(self._related_table(entity, "techniques", "Techniques Used"))
            self._write_note(
                Path(entities_dir, f"{entity.name} - {entity.id}.md"), lines, entity.url
            )

    def create_software_notes(self) -> None:
        """Function to create markdown notes for ATLAS software."""
        software_dir = Path(self.output_dir, "Software")
        if self.software:
            software_dir.mkdir(parents=True, exist_ok=True)

        for software in self.software:
            aliases = [sanitize_name(alias) for alias in software.aliases]
            lines = self._header(software, "atlas_software", aliases)
            if software.type:
                lines.append(f"> Type: {software.type}")
            if software.categories:
                lines.append(f"> Categories: {', '.join(software.categories)}")
            if software.aliases:
                lines.append(f"> Aliases: {', '.join(software.aliases)}")
            lines.extend(self._info_end(software, software.attack_reference))

            lines.extend(
                self._related_table(software, "techniques", "Techniques Implemented")
            )
            lines.extend(self._related_table(software, "entities", "Used by Entities"))
            lines.extend(
                self._related_table(software, "case-studies", "Used in Case Studies")
            )
            self._write_note(
                Path(software_dir, f"{software.name} - {software.id}.md"),
                lines,
                software.url,
            )
