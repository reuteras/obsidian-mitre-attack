# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Notes for ATLAS entities and software under `ATLAS/Entities/` and
  `ATLAS/Software/`, with the tags `atlas_entity` and `atlas_software`. Technique
  and case study notes list the related entities and software.
- `MITRE ATT&CK.md` shows the release tag and the variant (standard or
  embedded), also as `release` and `variant` properties, and links to the
  latest release.
- Renovate configuration that opens a pull request when a new ATT&CK or ATLAS
  version is published.
- The Release workflow can be run from the Actions page and names the tag itself.
- `--no-verbose` to override `verbose = true` in `config.toml`.
- Project logo (`resources/logo.svg`, `resources/logo.png`) shown in the
  README, a GitHub social preview image (`resources/social-preview.png`), and
  the stdlib-only script that generates them (`resources/generate_logo.py`).
- MITRE ATLAS support (`atlas_enabled` in `config.toml`, on by default): downloads
  [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data) and
  generates Obsidian notes for ATLAS Tactics, Techniques, Mitigations, and Case
  Studies under `output/ATLAS/`, cross-linked in the same style as the existing
  ATT&CK notes. `atlas_version` is pinned to a specific monthly release by
  default for reproducible output; set it to `"latest"` to always follow the
  newest release.
- Support for MITRE ATT&CK v18.0
- Detection Strategies with full cross-linking to techniques
- Analytics with detailed log sources and mutable elements
- Two output modes: standard (separate files) and embedded (tab-panels)
- `embed_analytics_in_detection_strategies` configuration option
- Section linking for embedded analytics using Obsidian `#` syntax
- Platform-specific analytics display (Windows, Linux, macOS)
- Comprehensive YAML frontmatter with aliases and tags for all entities
- Detection Strategy section in technique files with analytics table
- CI caching for STIX data downloads to optimize test performance
- Dual release workflow generating both standard and embedded variants
- GitHub Actions badges in README

### Changed

- Names of notes work on all platforms: at most 80 characters before the ID, no
  accents, and no characters that Windows, Android or Obsidian links don't allow.
  This renames 92 notes in ATT&CK 20.2 and ATLAS 2026.12. The full name is the
  heading and an alias. When upgrading, replace the old folder instead of copying
  the new one over it.
- Progress output uses `logging` and is written to stderr. `--verbose` sets the
  log level.
- `repository_url`, `output_dir` and `verbose` have defaults when missing from
  `config.toml`. A missing `version` gives a clear error.
- The model classes are dataclasses with explicit `add_*` methods.
- Updated to ATT&CK STIX data version 18.0
- Rewrote README with comprehensive documentation
- Improved markdown generator for detection strategies
- Enhanced cross-linking between techniques, detection strategies, and analytics
- Optimized STIX parsing with pre-caching of relationships
- Release workflow now generates two ZIP files (standard and embedded)
- Test workflow now caches STIX data for faster CI runs

### Fixed

- Techniques list all their tactics, and ATLAS tactics list all their techniques
- Group notes list the campaigns attributed to the group
- Text with `|` no longer breaks tables
- `<atlas-technique>` and `<atlas-example>` tags are removed from ATLAS notes
- Placeholders such as `<user>` are shown as text instead of hidden as HTML
- Paths that end with a backslash no longer break the code formatting after them
- CI caches the test data and runs all tests, including the slow ones
- Citations in ATLAS notes are footnotes instead of links to missing notes.
- Links in ATLAS notes use the name of the note when it differs from the text.
- Links in ATLAS notes to case studies, entities and software go to their notes.
- Links to revoked techniques go to their replacement, and links to deprecated
  techniques without one go to attack.mitre.org.
- Links to groups, software and campaigns that share a name open the right note.
- Data components link to the note of their data source, and data source tables no
  longer list revoked techniques (older ATT&CK versions).
- Citations missing from an object's own references have a footnote definition.
- The References column for software in group notes shows how the group's use of
  the software is sourced, not a description of one of its techniques.
- Software notes have a tag for every platform, not only the first.
- The sectors of related assets are listed in asset notes.
- Duplicate reference footnotes in campaign notes.
- Mitigation notes left out techniques without an explicit deprecated flag.
- Generation failed for releases where data components have no ATT&CK ID, such
  as v16.1.
- All Ruff linting errors resolved with appropriate noqa comments
- Unused variable warnings (RUF059, F841)
- Complex function warnings (PLR0915, PLR0912) with noqa annotations
- Fullwidth solidus character warnings (RUF001) for filesystem compatibility
- Detection strategy linking to properly include analytics data
- Parsing order to ensure analytics are available before linking

### Performance

- Index STIX objects once instead of querying them repeatedly. A full run takes
  about 10 seconds instead of more than 2 minutes.
- Added caching for technique lookups in groups parsing
- Pre-cache relationships and objects for faster detection strategy parsing
- Optimized software parsing with relationship caching
- Reduced redundant STIX queries through intelligent caching

## [16.1.0] - 2024-10-15

### Added

- Support for MITRE ATT&CK v16.1
- Assets and targeted assets support
- Data sources with data components
- Campaigns with attribution to groups
- Improved external reference handling

### Changed

- Updated to use `uv` for dependency management
- Improved test coverage
- Enhanced markdown formatting

### Fixed

- Various markdown output issues
- External reference filtering to only include cited footnotes
- Procedure example formatting

## [15.1.0] - 2024-06-20

### Added

- Initial support for three ATT&CK domains (Enterprise, Mobile, ICS)
- Tactics, Techniques, Mitigations, Groups, Software
- Obsidian wikilink formatting
- YAML frontmatter with aliases
- Graph view support through cross-linking

### Changed

- Fork from original vincenzocaputo/obsidian-mitre-attack
- Removed canvas generation feature
- Added full domain coverage (not just enterprise)

## [Previous Versions]

Earlier versions were based on the original [vincenzocaputo/obsidian-mitre-attack](https://github.com/vincenzocaputo/obsidian-mitre-attack) project.

---

## Types of Changes

- **Added** for new features
- **Changed** for changes in existing functionality
- **Deprecated** for soon-to-be removed features
- **Removed** for now removed features
- **Fixed** for any bug fixes
- **Security** for vulnerability fixes
- **Performance** for performance improvements
