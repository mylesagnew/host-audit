# Changelog

host-audit releases each auditor on its own, so each has its own changelog:

- [Linux (`vps-audit.sh`)](linux/CHANGELOG.md): tags `linux-vX.Y.Z`
- [Windows Server (`winserver-audit.ps1`)](windows/CHANGELOG.md): tags `windows-vX.Y.Z`
- [macOS (`mac-audit.sh`)](macos/CHANGELOG.md): tags `macos-vX.Y.Z`

This file records changes to the repository itself: shared schema, shared
tooling, CI and cross-platform docs. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Monorepo merging [vps-audit](https://github.com/mylesagnew/vps-audit),
  winserver-audit and mac-audit, with their full git histories under
  `linux/`, `windows/` and `macos/`. vps-audit's tags are kept with a `linux-`
  prefix (`linux-v2.0.0` to `linux-v4.1.0`).
- `shared/schema/host-audit.schema.json`: one JSON schema for all three
  auditors (the three previous schemas were identical apart from wording).
- `shared/tools/validate-output.py`: the output validator every platform's CI
  runs, replacing three inline copies.
- Cross-platform docs: `docs/architecture.md`, `docs/output-contract.md`,
  `docs/checks.md` (with a map of equivalent checks), `docs/deployment.md` and a
  shared `docs/threat-model.md`.
- One release workflow for `linux-v*`, `windows-v*` and `macos-v*` tags, and a
  `repo-lint` workflow (actionlint, shared schema).

### Changed
- One LICENSE, SECURITY.md, CONTRIBUTING.md, `.editorconfig`, `.gitignore`
  and Dependabot config for the whole repository.
- Platform workflows are path-filtered and named by platform.
