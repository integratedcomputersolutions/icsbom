<!--
   SPDX-FileCopyrightText: 2026 ICS inc.
   SPDX-License-Identifier: CC-BY-SA-4.0
-->

# Changelog

Notable changes per release. Per-commit history is in the GitHub releases
(auto-generated) and `git log`.

## 2.0.0 — in development (`develop` branch)

Major release: Yocto SBoM exports are scanned with full coverage and correct
attribution, reports distinguish build-fixed CVEs from open ones, and `-s`
no longer silently under-reports against an incomplete NVD cache.
Requires `ics_sbom_libs >= 2.0.0` (released from the same `develop` line).

### Why your report numbers will change

Comparing a report from the previous release (icsbom 1.2.0 /
ics_sbom_libs 1.3.1) with a 2.0.0 report on the same input will show large
differences in both directions. That is expected — the older version had
systematic false negatives, plus false positives and duplicate parsing:

- **More CVEs are found (the old behavior missed them).** Yocto runtime
  package documents carry no CPEs. 1.3.x guessed a CPE from the package
  name, which rarely matches a real product name, so whole families of
  components — most notably the kernel — were invisible in package scans.
  2.0.0 resolves each runtime package to the Yocto recipe that generated it
  and uses the recipe's authoritative CPE(s). Measured on one
  raspberrypi4-64 image export (packages scan, same NVD cache):
  **469 CVEs across 47 packages → 6,222 CVEs across 3,604 packages**,
  including the 5,559 kernel CVEs previously missed. The `-t recipes`
  workaround is no longer required for coverage.
- **Packages no longer falsely report "clean".** When several packages
  shared a CPE, only the first received its CVEs and the rest reported
  clean (9 of 280 packages in one recipe-scan measurement, including
  `libgcc`). Every package carrying a CPE now receives its findings.
- **Fewer "open" CVEs (the old behavior over-reported).** Yocto exports
  record the CVEs a build already patched, per recipe ("CVEs fixed: ...").
  1.3.x counted those as open — about 13% of reported CVEs in one
  measurement. 2.0.0 keeps every CVE visible but marks build-fixed ones
  "(fixed in build)" with a note explaining how they were resolved, and
  excludes them from totals and severity counts by default.
- **New-format exports were parsed up to 4x.** Yocto exports from Sept 2024
  onward (multi-tune directories with `by-hash` index copies) caused every
  document to be parsed up to four times, inflating "Packages Scanned"
  (968 instead of 242 in one export) and making attribution nondeterministic.
  Duplicates are now removed; old-format results are unchanged.
- **Refresh your NVD cache before comparing.** Cache age changes counts
  independently of the icsbom version.

### Added

- Recipe resolution and CPE inheritance for Yocto exports
  (ics-sbom-libs#34, ics-sbom-libs#46).
- Fixed-in-build marking: build-patched CVEs stay in results, are marked
  resolved with a note explaining how, and are excluded from counts and
  severity totals by default (ics-sbom-libs#35).
- `--allow-incomplete-db` to scan against an incomplete NVD cache
  explicitly (icsbom#21).
- Report overviews now carry distinct CVE counts (total and per-severity)
  and the fixed-in-build distinct count, with the per-package sums
  labeled "CVEs (per package)" — packages sharing a recipe CPE repeat the
  same CVEs, so the distinct view is the number that represents actual
  findings (icsbom#23).

### Changed

- `-s/--skip-db-update` refuses to scan against an incomplete NVD cache
  (exit 1, naming the incomplete source) instead of silently reporting
  zero CVEs with exit 0 (icsbom#17).
- Summary totals, severity counts, and "Packages With Issues" report
  unfixed CVEs; fixed-in-build CVEs remain visible and marked
  (ics-sbom-libs#35).
- README usage regenerated from the CLI: input is `-f FILE` (not a
  positional argument), valid `-t` patterns are `recipes`/`packages` (the
  README said "recipies", which never matched), and the documented `-t`
  default was wrong — with no pattern, all `.spdx` files are processed
  (icsbom#19).
- Human-readable tables (console, txt, HTML) cap per-package CVE
  enumeration at 25 entries by default, summarizing the remainder as
  "…and N more (severity breakdown)". Counts, severity columns, and
  totals stay true; CSV and VEX keep complete lists
  (icsbom#23, ics-sbom-libs#50).
- VEX output reworked: each distinct CVE is emitted once per analysis
  state, with affected packages referenced through `affects[]` instead of
  a full vulnerability copy per package×CVE pair (which projected ~10 GB
  on a Yocto image). Components carry their primary CPE plus an
  `ics:additional-cpes` property for the remaining variants.
  Fixed-in-build CVEs are emitted as `analysis.state=resolved` with
  justification `code_not_present` and the recipe note as `detail` — the
  VEX side of icsbom#18 (icsbom#24).

### Fixed

- False negatives from shared-CPE assignment (ics-sbom-libs#44).
- Quadruple parsing and inflated counts on new-format Yocto exports
  (ics-sbom-libs#42).
- VEX build no longer opens an unused database connection and resolves
  component packages through a name index instead of a linear scan per
  result (icsbom#24).

### Known limitations

- Full-coverage Yocto scans still produce large machine-readable outputs.
  Human-readable reports are capped and summarized (icsbom#23); the VEX
  writer deduplicates vulnerabilities per CVE (icsbom#24), but the
  per-package `affects[]` edges remain, so a full-image VEX is still
  expected around 1 GB pretty-printed (measured projection from a subset
  run) — shrinking that further needs BOM-level grouping or compact
  serialization (follow-up).

## Earlier releases

See the GitHub releases pages (auto-generated per release):

- icsbom: <https://github.com/integratedcomputersolutions/icsbom/releases>
- ics_sbom_libs: <https://github.com/integratedcomputersolutions/ics-sbom-libs/releases>