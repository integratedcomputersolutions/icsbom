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
- VEX validation is size-gated: documents up to 8 MB are fully validated
  against the strict CycloneDX 1.5 schema as before; larger documents get a
  structural sample validated instead (metadata, head/tail components, both
  vulnerability analysis states, truncated `affects[]`), with the mode
  logged. `--no-validate` skips validation; `--validate-full` forces it
  regardless of size. A missing validation dependency now warns and still
  writes the VEX instead of silently skipping the file (icsbom#29).
- VEX builds spill (CVE, package) affects pairs to a per-scan temporary
  SQLite database, and oversized documents are assembled by a streaming
  writer that generates the envelope and each vulnerability separately —
  full-coverage VEX generation no longer materializes millions of
  in-memory affects objects. The temp database lives by default in a
  `vex-spill/` subdirectory of the NVD cache directory — the filesystem
  holding the database has proven room for it, and it honors
  `--cache_dir`/`--db_file` — falling back to the system temp directory;
  ICS_VEX_SPILL_DIR overrides the location. It is deleted at process exit
  (SIGTERM included) and never shared between scans (icsbom#30).

### Fixed

- False negatives from shared-CPE assignment (ics-sbom-libs#44).
- Quadruple parsing and inflated counts on new-format Yocto exports
  (ics-sbom-libs#42).

### Known limitations

- Human-readable reports (txt/HTML) can become very large on
  full-coverage Yocto scans. A redesign with distinct-CVE summaries and
  per-package caps is tracked in icsbom#23; the VEX writer rework (which
  will carry the fixed-in-build notes as `analysis.state=resolved`
  justifications) is tracked in icsbom#24.

## Earlier releases

See the GitHub releases pages (auto-generated per release):

- icsbom: <https://github.com/integratedcomputersolutions/icsbom/releases>
- ics_sbom_libs: <https://github.com/integratedcomputersolutions/ics-sbom-libs/releases>