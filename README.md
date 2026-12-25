# obsidian-mitre-attack

<p align="center"><img src="resources/logo.svg" alt="obsidian-mitre-attack logo" width="160"></p>

Convert MITRE ATT&CK® knowledge base to Obsidian-compatible Markdown notes with advanced cross-linking and detection strategies.

[![Tests](https://github.com/reuteras/obsidian-mitre-attack/actions/workflows/tests.yml/badge.svg)](https://github.com/reuteras/obsidian-mitre-attack/actions/workflows/tests.yml)
[![Linter](https://github.com/reuteras/obsidian-mitre-attack/actions/workflows/linter.yml/badge.svg)](https://github.com/reuteras/obsidian-mitre-attack/actions/workflows/linter.yml)

## Overview

This project parses MITRE ATT&CK® STIX 2.1 data and converts it into beautifully structured Markdown files optimized for [Obsidian](https://obsidian.md/). The generated notes include cross-references, tags, and metadata that leverage Obsidian's powerful linking, graph view, and query capabilities.

**What's included:**

- ✅ All three ATT&CK domains: Enterprise, Mobile, and ICS
- ✅ Comprehensive coverage: Tactics, Techniques, Mitigations, Groups, Software, Campaigns, Assets, Data Sources
- ✅ [MITRE ATLAS™](https://atlas.mitre.org/) coverage (Tactics, Techniques, Mitigations, Case Studies, Entities, Software), on by default
- ✅ Automatic internal linking using Obsidian's `[[wikilinks]]` syntax
- ✅ YAML frontmatter with aliases and tags for advanced querying
- ✅ Two output modes: standard (separate files) or embedded (requires plugin)

This is an extended fork of [vincenzocaputo/obsidian-mitre-attack](https://github.com/vincenzocaputo/obsidian-mitre-attack) with significant enhancements including support for detection strategies and analytics.

## Quick Start

### Option 1: Download Pre-Generated Files (Recommended)

Download the latest release from the [Releases page](https://github.com/reuteras/obsidian-mitre-attack/releases):

1. **Standard version** (`mitre-attack-obsidian-standard.zip`):
   - Works with vanilla Obsidian
   - Analytics are separate files linked from Detection Strategies

2. **Embedded version** (`mitre-attack-obsidian-embedded.zip`):
   - Requires [obsidian-tab-panels](https://github.com/GnoxNahte/obsidian-tab-panels) plugin
   - Analytics embedded as tabs within Detection Strategy files
   - Matches MITRE ATT&CK website layout

Extract the ZIP file and copy the `MITRE` folder into your Obsidian vault.

#### Which version do I have?

Open `MITRE/MITRE ATT&CK.md` in your vault. It shows the release tag, such as
`v20.2_2026-12-24_01`, and the variant (`standard` or `embedded`), both in the
text and as the `release` and `variant` properties. If the
[latest release](https://github.com/reuteras/obsidian-mitre-attack/releases/latest)
has a newer tag, download the ZIP file for the same variant.

Replace the old `MITRE` folder instead of copying the new one over it. Notes can
get new names between releases, and the old ones would stay as duplicates. Move
your own changes and files out of the folder first.

Releases up to and including `v20.2_2026-12-24_01` don't show the tag. For
those, compare the ATT&CK version and generation date in the file with the
releases page. Collections you generate yourself show only the variant.

### Option 2: Generate Fresh Files

```bash
# Clone the repository
git clone https://github.com/reuteras/obsidian-mitre-attack.git
cd obsidian-mitre-attack

# Install dependencies using uv
uv sync

# Create configuration file
cp default-config.toml config.toml

# Generate files (output to ./output directory)
uv run obsidian-mitre-attack --output $(pwd)/output --tags 'mitre/'
```

### Update an Existing Collection

Set `version` in `config.toml` to the target ATT&CK release and point the
command at your existing generated folder:

```bash
uv run obsidian-mitre-attack --update --output /path/to/vault/mitre --tags 'mitre/'
```

You can edit `coverage`, `priority`, `owner`, `reviewed`, and `notes` on
ATT&CK entity notes directly in Obsidian or through a Base. New notes start
with `coverage: none` and empty values for the other four fields. Updates
restore these fields by ATT&CK ID, including across renames. The update
replaces the generated folder, including its note bodies, other properties,
and any ATLAS notes.

The command reports new techniques, removed IDs, and how many IDs had
properties restored. It saves the pre-update properties in
`.mitre-userdata/user_data.json` beside the generated folder, with properties
for removed IDs also saved in `orphaned_v<version>.json`. Set `user_data_dir`
in `config.toml` to change the backup location.

## Features

### Comprehensive Cross-Linking

All entities are automatically linked:

- Techniques → Tactics, Mitigations, Detection Strategies, Groups, Software
- Groups → Techniques, Software, Campaigns
- Software → Techniques, Groups, Campaigns
- Detection Strategies → Techniques, Analytics

### Obsidian Integration

Generated notes include:

- **YAML frontmatter** with aliases and tags
- **Callouts** for metadata and summaries
- **Tables** for procedures, mitigations, and detections
- **Footnotes** for references
- **Wikilinks** for seamless navigation

## Usage Examples

### With Dataview Plugin

Query techniques used by a specific group:

```dataview
TABLE
  file.link AS Technique,
  Tactic AS "Tactic"
FROM #mitre/technique
WHERE contains(file.inlinks, this.file.link)
SORT Tactic ASC
```

Query all software used by groups in your notes:

```dataview
TABLE
  file.link AS Software,
  Type
FROM #mitre/software
WHERE contains(file.inlinks, this.file.link)
```

### Graph View Navigation

The interconnected structure creates a rich graph visualization:

- See relationships between groups, techniques, and mitigations
- Identify coverage gaps in detection strategies
- Explore campaign attribution paths

![Graph View Example](https://raw.githubusercontent.com/reuteras/obsidian-mitre-attack/main/resources/graph.png)

## Configuration

Create a `config.toml` file by copying `default-config.toml`, which has the current
ATT&CK and ATLAS versions. The versions below are examples:

```toml
repository_url = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master"
output_dir = "output"
version = "20.2"
verbose = true
user_data_dir = ".mitre-userdata"

# Embed Analytics within Detection Strategies
# When true: Analytics embedded as tabs (requires obsidian-tab-panels plugin)
# When false: Analytics as separate linked files (default)
embed_analytics_in_detection_strategies = false

# Also download MITRE ATLAS (Adversarial Threat Landscape for AI Systems) data
# and generate notes for it under output/ATLAS/. On by default.
atlas_enabled = true
atlas_repository_url = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main"
# Pinned to a specific release string for reproducible output. Set to
# "latest" instead to always resolve to the newest monthly release.
atlas_version = "2026.12"
```

### MITRE ATLAS

By default (`atlas_enabled = true`), [MITRE ATLAS™](https://atlas.mitre.org/) — a
knowledge base of adversary tactics and techniques against AI systems, modeled
after ATT&CK — is downloaded from
[mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data) and rendered
as Obsidian notes under `output/ATLAS/`: Tactics, Techniques, Mitigations, Case
Studies, Entities and Software, cross-linked the same way as the ATT&CK notes.
Entities are the people, teams, organizations and activity clusters behind the
case studies. Set `atlas_enabled = false`
to skip it. ATLAS has no domain split (one matrix), so its tags are namespaced
(`atlas`, `atlas_tactic`, `atlas_technique`, `atlas_mitigation`,
`atlas_case_study`, `atlas_entity`, `atlas_software`) to keep them distinct from the ATT&CK tags in Dataview
queries. `atlas_version` is pinned to a specific monthly release by default
(matching the `atlas_data` release used to write this doc); set it to `"latest"`
to always follow the newest release instead, or bump the pinned string yourself
when you want to pick up new ATLAS content.

### Embedded Analytics Mode

When `embed_analytics_in_detection_strategies = true`:

**Pros:**

- View all analytics in one file (like MITRE website)
- Reduced file count
- Better for overview and comparison

**Cons:**

- Requires [obsidian-tab-panels](https://github.com/GnoxNahte/obsidian-tab-panels) plugin
- Larger individual files
- Less modular

**Technique files link to sections:**

```markdown
| [[Detection Strategy - DET0324#Analytic 0919 | AN0919]] | Identifies self-modifying executables... |
```

**Detection Strategy files contain:**

```markdown
### Associated Analytics

\```tabs
--- AN0919 (Windows)
## Analytic 0919
[Full analytic content with log sources and mutable elements]

--- AN0920 (Linux)
## Analytic 0920
[Full analytic content]
\```
```

## Command-Line Options

```bash
usage: obsidian-mitre-attack [-h] [-o OUTPUT] [-t TAGS]
                             [-v | --verbose | --no-verbose] [-u]

options:
  -h, --help            show this help message and exit
  -o, --output OUTPUT   Output directory for generated notes
  -t, --tags TAGS       Tag prefix (e.g., 'mitre/' creates #mitre/technique tags)
  -v, --verbose, --no-verbose
                        Print verbose output. Overrides the setting in config.toml.
  -u, --update          Replace the generated ATT&CK notes and preserve user-owned
                        frontmatter
```

## Project Structure

```text
output/
├── Tactics/
│   ├── Enterprise attack/
│   ├── Mobile attack/
│   └── ICS attack/
├── Techniques/
│   ├── Enterprise attack/
│   ├── Mobile attack/
│   └── ICS attack/
├── Defenses/
│   ├── Mitigations/
│   ├── Assets/
│   └── Detections/
│       ├── Analytics/         # Only an index when embed=true
│       ├── Data Components/
│       └── Detection Strategies/
├── CTI/
│   ├── Groups/
│   ├── Software/
│   └── Campaigns/
└── ATLAS/
    ├── Tactics/
    ├── Techniques/
    ├── Defenses/
    │   └── Mitigations/
    ├── Case Studies/
    ├── Entities/
    └── Software/
```

## Development

### Requirements

- Python 3.11+
- [uv](https://github.com/astral-sh/uv) package manager

### Setup

Clone and install as in "Quick Start → Option 2" above, then:

```bash
# Install pre-commit hooks
pip install pre-commit
pre-commit install

# Run tests
uv run pytest tests/

# Run linting
uv run ruff check src/
uv run ruff format src/
```

Configured pre-commit hooks:

- **Ruff** - Python linting and formatting
- **Markdownlint** - Markdown formatting
- **Checkov** - GitHub Actions security scanning
- **Standard hooks** - Trailing whitespace, YAML/TOML validation, etc.

### Code Quality

This project uses:

- **Ruff** for linting and formatting
- **Pylint** for additional checks
- **pytest** for testing
- **GitHub Actions** for CI/CD

### Data Updates and Releases

- [Renovate](https://docs.renovatebot.com/) opens a pull request when a new
  ATT&CK or ATLAS version is published, without a cooldown. `renovate.json`
  limits it to the versions in `default-config.toml`; Dependabot handles all
  other dependencies.
  Renovate runs daily from
  [renovate-config-github](https://github.com/reuteras/renovate-config-github).
- To publish a release, open the **Release** workflow under Actions and select
  **Run workflow** on `main`. It creates the next tag, such as
  `v20.1_2026-11-29_01`, from the ATT&CK version, the UTC date and a counter.
  Pushing a `v*` tag by hand also works.

## Version History

See [CHANGELOG.md](./CHANGELOG.md) for complete history.

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Add tests for new features
4. Ensure all tests pass (`uv run pytest`)
5. Run linting (`uv run ruff check src/`)
6. Submit a pull request

## License

GPL-3.0-or-later - see the [LICENSE](./LICENSE) file.

## Acknowledgments

- Original project by [Vincenzo Caputo](https://github.com/vincenzocaputo/obsidian-mitre-attack)
- MITRE ATT&CK® framework by [MITRE Corporation](https://attack.mitre.org/)
- STIX data from [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data)
- MITRE ATLAS™ data from [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data) (Apache-2.0 licensed)

## Resources

- [MITRE ATT&CK®](https://attack.mitre.org/)
- [MITRE ATLAS™](https://atlas.mitre.org/)
- [Obsidian](https://obsidian.md/)
- [Dataview Plugin](https://github.com/blacksmithgu/obsidian-dataview)
- [Tab Panels Plugin](https://github.com/GnoxNahte/obsidian-tab-panels)

---

MITRE ATT&CK® is a registered trademark of The MITRE Corporation.
MITRE ATLAS™ is a trademark of The MITRE Corporation.
