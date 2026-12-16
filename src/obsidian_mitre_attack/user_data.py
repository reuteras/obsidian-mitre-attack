"""Preserve user-owned frontmatter during ATT&CK updates."""

from __future__ import annotations

import json
import re
import shutil
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING, Any

import yaml

if TYPE_CHECKING:
    from collections.abc import Iterator

USER_DEFAULTS = {
    "coverage": "none",
    "priority": None,
    "owner": None,
    "reviewed": None,
    "notes": None,
}
ATTACK_ID = r"(?:T|TA|M|G|S|C|A|DS|DC|DET|AN)\d{4}(?:\.\d{3})?"
TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
VERSION_LINE = re.compile(r"^- (?:enterprise|mobile|ics)-attack version (.+)\.$", re.M)


@dataclass
class Note:
    """Information needed to merge and report an ATT&CK note."""

    name: str
    tactic: str = ""
    user_data: dict[str, Any] = field(default_factory=dict)


def add_user_fields(content: str, values: dict[str, Any]) -> str:
    """Insert YAML-encoded user fields into generated frontmatter."""
    header, delimiter, body = content.partition("\n---\n")
    fields = yaml.safe_dump(USER_DEFAULTS | values, sort_keys=False, allow_unicode=True)
    return f"{header}\n# User-owned fields (preserved on update)\n{fields.rstrip()}{delimiter}{body}"


def _read_note(path: Path) -> tuple[str, dict[str, Any]] | None:
    text = path.read_text(encoding="utf-8-sig")
    if not text.startswith("---\n"):
        return None
    closing = re.search(r"^---[ \t]*$", text[4:], re.M)
    if not closing:
        raise ValueError(f"Unclosed frontmatter in {path}")

    header = text[4 : 4 + closing.start()]
    try:
        metadata = yaml.safe_load(header)
    except yaml.YAMLError:
        # Legacy generators emitted unquoted MITRE aliases and tags. Read the
        # top-level user properties separately if those aliases aren't valid YAML.
        fields = "|".join(USER_DEFAULTS)
        user_header = "\n".join(
            match.group()
            for match in re.finditer(
                rf"^(?:{fields}):[^\n]*(?:\n(?:[ \t-][^\n]*|$))*",
                header,
                re.M,
            )
        )
        try:
            metadata = yaml.safe_load(user_header) or {}
        except yaml.YAMLError as error:
            raise ValueError(f"Invalid user frontmatter in {path}: {error}") from error
        alias = re.search(rf"^aliases:\s*\n[ \t]*- ({ATTACK_ID})[ \t]*$", header, re.M)
        if alias:
            metadata["aliases"] = [alias[1]]
        url = re.search(r"^url:[ \t]*(\S+)[ \t]*$", header, re.M)
        if url:
            metadata["url"] = url[1]

    if not isinstance(metadata, dict):
        return None
    aliases = metadata.get("aliases")
    attack_id = aliases[0] if isinstance(aliases, list) and aliases else None
    if not isinstance(attack_id, str) or not re.fullmatch(ATTACK_ID, attack_id):
        # Older group notes use the actual group names as aliases.
        url = re.fullmatch(
            rf"https://attack\.mitre\.org/groups/({ATTACK_ID})/?",
            str(metadata.get("url", "")),
        )
        if not url:
            return None
        attack_id = url[1]
    return attack_id, {
        name: metadata[name]
        for name, default in USER_DEFAULTS.items()
        if name in metadata and metadata[name] != default
    }


class UserDataManager:
    """Inventory notes, back up user data, and install a staged update."""

    def __init__(self, output_dir: Path, version: str, user_data_dir: str) -> None:
        """Resolve the backup location relative to the generated folder's parent."""
        self.output_dir = output_dir.resolve()
        self.user_data_dir = (self.output_dir.parent / user_data_dir).resolve()
        self.version = version.removeprefix("v")
        if output_dir.is_symlink() or Path.cwd().is_relative_to(self.output_dir):
            raise ValueError("--update requires a dedicated generated output directory")
        if self.output_dir.exists() and not self.output_dir.is_dir():
            raise ValueError("--update output must be a directory")
        if self.user_data_dir.is_relative_to(self.output_dir):
            raise ValueError("user_data_dir must be outside the generated output")
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", self.version):
            raise ValueError(f"Invalid ATT&CK release version: {version}")

    @staticmethod
    def collect_notes(directory: Path) -> dict[str, Note]:
        """Collect ATT&CK IDs, note names and user properties in one pass."""
        notes: dict[str, Note] = {}
        for path in sorted(directory.rglob("*.md")):
            relative = path.relative_to(directory)
            if relative.parts[0] == "ATLAS":
                continue
            result = _read_note(path)
            if result is None:
                continue
            attack_id, values = result
            name = path.stem.removesuffix(f" - {attack_id}")
            folders = relative.parts[2:-1]
            tactic = folders[0] if relative.parts[0] == "Techniques" and folders else ""
            note = notes.setdefault(attack_id, Note(name, tactic))
            for key, value in values.items():
                if key in note.user_data and note.user_data[key] != value:
                    raise ValueError(
                        f"Conflicting {key} values for {attack_id} in {path}"
                    )
                note.user_data[key] = value
        return notes

    def previous_version(self) -> str:
        """Read the previous ATT&CK release from the generated collection index."""
        index = self.output_dir / "MITRE ATT&CK.md"
        if index.is_file():
            match = VERSION_LINE.search(index.read_text(encoding="utf-8"))
            if match:
                return f"v{match[1].removeprefix('v')}"
        return "unknown version"

    def _save_json(self, path: Path, data: dict) -> None:
        self.user_data_dir.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=self.user_data_dir, delete=False
        ) as temporary:
            temporary_path = Path(temporary.name)
            try:
                json.dump(data, temporary, ensure_ascii=False, indent=2, default=str)
                temporary.write("\n")
                temporary.close()
                temporary_path.replace(path)
            finally:
                temporary_path.unlink(missing_ok=True)

    def save_user_data(self, data: dict[str, dict[str, Any]]) -> None:
        """Save the pre-update user data keyed by ATT&CK ID."""
        self._save_json(self.user_data_dir / "user_data.json", data)

    @contextmanager
    def staging_directory(self) -> Iterator[Path]:
        """Stage a replacement beside the live collection and serialize updates."""
        work = self.output_dir.with_name(f".{self.output_dir.name}.update")
        if self.user_data_dir.is_relative_to(work):
            raise ValueError(
                "user_data_dir must be outside the update staging directory"
            )
        work.parent.mkdir(parents=True, exist_ok=True)
        work.mkdir()
        try:
            staged = work / "new"
            staged.mkdir()
            yield staged
        finally:
            # Leave a recoverable copy if restoring the old directory fails.
            if not (work / "previous").exists():
                shutil.rmtree(work)

    def install(self, staged: Path) -> None:
        """Replace the live collection after generation and restore it on failure."""
        previous = staged.parent / "previous"
        if self.output_dir.exists():
            self.output_dir.rename(previous)
        try:
            staged.rename(self.output_dir)
        except BaseException:
            if previous.exists():
                previous.rename(self.output_dir)
            raise
        if previous.exists():
            shutil.rmtree(previous)

    def report_update(
        self, old_version: str, old: dict[str, Note], new: dict[str, Note]
    ) -> str:
        """Archive orphaned properties and format the update summary."""
        added = sorted(new.keys() - old.keys())
        new_techniques = [
            attack_id for attack_id in added if TECHNIQUE_ID.fullmatch(attack_id)
        ]
        removed = sorted(old.keys() - new.keys())
        orphaned = {
            attack_id: old[attack_id].user_data
            for attack_id in removed
            if old[attack_id].user_data
        }
        lines = [f"MITRE ATT&CK update: {old_version} → v{self.version}", ""]
        lines.append(f"New techniques ({len(new_techniques)}):")
        lines.extend(
            f"  {attack_id}  {new[attack_id].name}"
            + (f"  [{new[attack_id].tactic}]" if new[attack_id].tactic else "")
            for attack_id in new_techniques
        )
        lines.extend(["", f"Removed/deprecated ({len(removed)}):"])
        for attack_id in removed:
            entry = f"  {attack_id}  {old[attack_id].name}"
            if attack_id in orphaned:
                values = ", ".join(
                    f"{key}={value!r}" for key, value in orphaned[attack_id].items()
                )
                entry += f"  ← had user data: {values}"
            lines.append(entry)

        restored = sum(
            bool(old[attack_id].user_data) for attack_id in old.keys() & new.keys()
        )
        lines.extend(["", f"User data restored for {restored} ATT&CK IDs."])
        if orphaned:
            path = self.user_data_dir / f"orphaned_v{self.version}.json"
            existing = (
                json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
            )
            self._save_json(path, existing | orphaned)
            lines.append(f"Orphaned user data saved to {path}")
        return "\n".join(lines)
