# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-05

### ✨ New Features
- Initial Logseq DB Attack Tree Threat Modeler plugin (`#AttackGoal`, `#Attack`, `#Mitigation`, `#Fact`, `#MitreTechnique`, `#CVE` DB schema).
- Bottom-up `AND` / `OR` path exposure evaluator and hover-only inline SVG preview.
- Offline MITRE ATT&CK / ATLAS / CWE fuzzy lookup (`/mitre`) and live CVE.org / OSV.dev lookup (`/cve`).
- One-click exporters for Deciduous YAML, Mermaid `flowchart TD`, and AWS Threat Composer (`.tc.json`).

### 🔧 Maintenance & Internal
- Added SHA-pinned CI, Release, CodeQL, and Dependabot workflows with native `$GITHUB_STEP_SUMMARY` PR test reporting.
