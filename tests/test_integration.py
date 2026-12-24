"""End-to-end integration tests for obsidian-mitre-attack."""

from __future__ import annotations

import argparse
import logging
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

from obsidian_mitre_attack import (
    CONFIG_DEFAULTS,
    LATEST_RELEASE_URL,
    create_main_readme,
    main,
)


@pytest.mark.integration
@pytest.mark.slow
class TestEndToEndWorkflow:
    """Test complete end-to-end workflow."""

    # Full pipeline tests removed - run manually as they are very slow
    # Use: uv run obsidian-mitre-attack --output ./test-output --tags 'mitre/'

    def test_readme_creation(self, test_config: dict[str, Any], temp_output_dir: Path):
        """Test main README file creation."""
        domains = ["enterprise-attack", "mobile-attack", "ics-attack"]

        args = argparse.Namespace(
            output=str(temp_output_dir),
            tags="",
            verbose=False,
        )

        create_main_readme(arguments=args, domains=domains, config=test_config)

        # Check README was created
        readme_file = temp_output_dir / "MITRE ATT&CK.md"
        assert readme_file.exists()

        # Check README content
        content = readme_file.read_text(encoding="utf-8")
        assert "MITRE ATT&CK®" in content
        assert "enterprise-attack" in content
        assert "mobile-attack" in content
        assert "ics-attack" in content
        assert test_config["version"] in content


# TestDataIntegrity class removed - tests require full data parsing which is very slow
# Run manual validation instead:
# 1. Generate output: uv run obsidian-mitre-attack --output ./test-output --tags 'mitre/'
# 2. Manually verify relationships and markdown quality


@pytest.mark.integration
class TestErrorHandling:
    """Test error handling and edge cases."""

    def test_missing_config_file(self, tmp_path: Path, monkeypatch):
        """Test handling of missing config file."""
        # Change to temp directory where no config exists
        monkeypatch.chdir(tmp_path)

        # Should raise FileNotFoundError
        with pytest.raises(FileNotFoundError, match=r"config\.toml"):
            main([])

    def test_invalid_output_directory(
        self, test_config: dict[str, Any], tmp_path: Path, monkeypatch
    ):
        """Test handling of invalid output directory in config."""
        # Create config with no output directory
        config = test_config.copy()
        config["output_dir"] = ""

        config_file = tmp_path / "config.toml"
        with open(config_file, "w", encoding="utf-8") as f:
            for key, value in config.items():
                if isinstance(value, bool):
                    f.write(f"{key} = {str(value).lower()}\n")
                elif isinstance(value, str):
                    f.write(f'{key} = "{value}"\n')
                else:
                    f.write(f"{key} = {value}\n")

        monkeypatch.chdir(tmp_path)

        # Should raise ValueError
        with pytest.raises(ValueError, match="output directory"):
            main([])


# TestMarkdownQuality class removed - tests require full data parsing which is very slow
# Run manual validation instead by generating output and inspecting files


@pytest.mark.unit
class TestConfigHandling:
    """Test configuration handling."""

    def test_create_main_readme_with_tags(
        self, test_config: dict[str, Any], temp_output_dir: Path
    ):
        """Test README creation with custom tags."""
        args = argparse.Namespace(
            output=str(temp_output_dir),
            tags="custom/prefix/",
            verbose=False,
        )

        domains = ["enterprise-attack"]
        create_main_readme(arguments=args, domains=domains, config=test_config)

        readme_file = temp_output_dir / "MITRE ATT&CK.md"
        content = readme_file.read_text(encoding="utf-8")

        assert "custom/prefix/mitre_attack" in content

    def test_create_main_readme_without_tags(
        self, test_config: dict[str, Any], temp_output_dir: Path
    ):
        """Test README creation without custom tags."""
        args = argparse.Namespace(
            output=str(temp_output_dir),
            tags="",
            verbose=False,
        )

        domains = ["enterprise-attack"]
        create_main_readme(arguments=args, domains=domains, config=test_config)

        readme_file = temp_output_dir / "MITRE ATT&CK.md"
        content = readme_file.read_text(encoding="utf-8")

        # Should have tags but without prefix
        assert "mitre_attack" in content
        assert "This is a collection of the MITRE ATT&CK®[^mitre] framework" in content

    @pytest.mark.parametrize(
        ("embed", "variant"), [(False, "standard"), (True, "embedded")]
    )
    def test_main_readme_release(
        self,
        test_config: dict[str, Any],
        temp_output_dir: Path,
        monkeypatch,
        embed: bool,
        variant: str,
    ):
        """Test that release builds name the release tag and variant."""
        monkeypatch.setenv("TAG_NAME", "v20.2_2026-12-24_01")
        config = test_config | {"embed_analytics_in_detection_strategies": embed}
        args = argparse.Namespace(output=str(temp_output_dir), tags="")
        create_main_readme(arguments=args, domains=[], config=config)

        content = (temp_output_dir / "MITRE ATT&CK.md").read_text(encoding="utf-8")
        frontmatter = yaml.safe_load(content.split("---\n")[1])
        assert frontmatter["release"] == "v20.2_2026-12-24_01"
        assert frontmatter["variant"] == variant
        assert f"\nRelease: v20.2_2026-12-24_01 ({variant})\n" in content
        assert LATEST_RELEASE_URL in content

    def test_main_readme_local_build(
        self, test_config: dict[str, Any], temp_output_dir: Path, monkeypatch
    ):
        """Test that local builds leave out the release."""
        monkeypatch.delenv("TAG_NAME", raising=False)
        args = argparse.Namespace(output=str(temp_output_dir), tags="")
        create_main_readme(arguments=args, domains=[], config=test_config)

        content = (temp_output_dir / "MITRE ATT&CK.md").read_text(encoding="utf-8")
        frontmatter = yaml.safe_load(content.split("---\n")[1])
        assert "release" not in frontmatter
        assert frontmatter["variant"] == "standard"
        assert "\nRelease:" not in content
        assert "\nVariant: standard\n" in content

    def test_defaults_match_default_config(self):
        """Test that the built-in defaults follow default-config.toml."""
        default_config = Path(__file__).parent.parent / "default-config.toml"
        config = tomllib.loads(default_config.read_text(encoding="utf-8"))
        assert {key: config[key] for key in CONFIG_DEFAULTS} == CONFIG_DEFAULTS

    def test_missing_settings_use_defaults(self, tmp_path: Path, monkeypatch):
        """Test that only version is required in config.toml."""
        calls = _capture_generate(monkeypatch)
        monkeypatch.chdir(tmp_path)
        Path("config.toml").write_text('version = "20.1"\n', encoding="utf-8")

        main([])

        args, config = calls[0]
        assert args.output == CONFIG_DEFAULTS["output_dir"]
        assert args.verbose is CONFIG_DEFAULTS["verbose"]
        assert config["repository_url"] == CONFIG_DEFAULTS["repository_url"]

    def test_missing_version(self, tmp_path: Path, monkeypatch):
        """Test that a missing version gives a clear error."""
        monkeypatch.chdir(tmp_path)
        Path("config.toml").write_text('output_dir = "out"\n', encoding="utf-8")
        with pytest.raises(ValueError, match="'version'"):
            main([])

    @pytest.mark.parametrize(
        ("configured", "argv", "level"),
        [
            ("true", [], logging.DEBUG),
            ("true", ["--no-verbose"], logging.INFO),
            ("false", [], logging.INFO),
            ("false", ["-v"], logging.DEBUG),
        ],
    )
    def test_verbose_sets_log_level(
        self, tmp_path: Path, monkeypatch, configured: str, argv: list[str], level: int
    ):
        """Test that the command line overrides verbose in config.toml."""
        _capture_generate(monkeypatch)
        monkeypatch.chdir(tmp_path)
        Path("config.toml").write_text(
            f'version = "20.1"\nverbose = {configured}\n', encoding="utf-8"
        )

        main(argv)

        assert logging.getLogger("obsidian_mitre_attack").level == level


def _capture_generate(monkeypatch) -> list[tuple[argparse.Namespace, dict[str, Any]]]:
    """Replace note generation and return the list its arguments are added to."""
    calls: list[tuple[argparse.Namespace, dict[str, Any]]] = []
    monkeypatch.setattr(
        "obsidian_mitre_attack._generate_notes",
        lambda args, config: calls.append((args, config)),
    )
    return calls
