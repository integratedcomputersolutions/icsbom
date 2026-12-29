# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2024 Ics inc.
# SPDX-FileContributor: Chris Rizzitello <crizzitello@ics.com>
# SPDX-FileContributor: Michael Dingwall <mdingwall@ics.com>
# SPDX-FileContributor: Qin Zhang <qzhang@ics.com>
# SPDX-FileContributor: Gerardo Stola <gstola@ics.com>

import logging
import argparse
import time
import json
import copy
import os
import sqlite3
import tempfile
import atexit
import signal
import rlcompleter
import readline

import rich.console
from rich.style import Style
from rich.color import Color
from rich.text import Text
from rich import print, print_json
from rich.markup import escape
from rich_argparse import RawTextRichHelpFormatter

from decimal import Decimal
from pathlib import Path

from spdx_tools.spdx.model import Document as SPDXDocument

from ics_sbom_libs.common import logging_setup, console_output
from ics_sbom_libs.common.vulnerability import vulnerability_styles
from ics_sbom_libs.cve_fetch.vulnerabilitydatabase import VulnerabilityDatabase, DatabaseUpdateError
from ics_sbom_libs.sbom_import.parse_anything import FilteredParser
from ics_sbom_libs.cve_match.matchresult import MatchResult
from ics_sbom_libs.cve_match.cvematcher import CveMatcher, MatchTableOutput
from spdx_tools.spdx.model.actor import Actor as SpdxActor
from license_expression import LicenseExpression

from packageurl import PackageURL
from cyclonedx.exception import MissingOptionalDependencyException
from cyclonedx.factory.license import LicenseFactory
from cyclonedx.model import Property, XsUri

try:
    # support for cyclonedx 7.x
    from cyclonedx.model.contact import OrganizationalEntity
except ImportError:
    # drop back to cyclonedx 6.x
    from cyclonedx.model import OrganizationalEntity

from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.output.json import JsonV1Dot5
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from cyclonedx.model.vulnerability import (
    BomTarget,
    ImpactAnalysisJustification,
    ImpactAnalysisState,
    Vulnerability,
    VulnerabilityAnalysis,
    VulnerabilityRating,
    VulnerabilityScoreSource,
    VulnerabilitySeverity,
    VulnerabilitySource,
)

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cyclonedx.output.json import Json as JsonOutputter

script_name = Path(__file__).stem

# Setup Args
parser = argparse.ArgumentParser(
    prog=script_name, description="process spdx sbom files", formatter_class=RawTextRichHelpFormatter
)
logging_setup.setup_log_arg(parser)
VulnerabilityDatabase.setup_args(parser)
parser.add_argument("--update-db-only", action="store_true", help="Updates the local NVD database cache only.")
parser.add_argument("-f", "--file", type=Path, help="Input File")
parser.add_argument("-o", metavar="OutFile", type=str, help="Output File, [*.txt, *.csv, *.html, *.json.vex]")
parser.add_argument(
    "-i", "--interactive", action="store_true", help="run interactively after matching to view cve data"
)
parser.add_argument("-s", "--skip-db-update", action="store_true", help="Skip database update")
vex_validation = parser.add_mutually_exclusive_group()
vex_validation.add_argument(
    "--no-validate",
    action="store_true",
    help="Skip strict JSON schema validation of VEX output entirely (fastest; not recommended)",
)
vex_validation.add_argument(
    "--validate-full",
    action="store_true",
    help="Force full strict validation of VEX output regardless of size. Default: documents up to 8 MB are "
    "fully validated; larger documents get a structural sample validated instead (icsbom#29)",
)
parser.add_argument(
    "-l",
    "--lookup",
    action="append",
    help="""Lookup packages using key/value pair descriptions with the following keys: 'vendor',\
'product', 'version'. Each lookup description must have 'product' key/value pair.
Examples:
\t-l 'product=libcurl'
\t-l 'vendor=curl,product=libcurl'
\t-l 'product=libcurl,version=8.11'
\t-l 'vendor=curl,product=libcurl,version=8.11'""",
)

FilteredParser.setup_args(parser)
args = parser.parse_args()

logging.basicConfig(level=logging_setup.handle_log_arg(args), force=True)
log = logging.getLogger(script_name)

# Strict JSON-schema validation of the serialized VEX is super-linear in document size
# (measured 2026-12-28: 17 s at 3.2 MB, 523 s at 41 MB — hours projected at the ~1.1 GB
# full-coverage size). Large documents get a structural sample validated instead, and
# serializer-regression coverage lives in the test suite (icsbom#29).
VEX_FULL_VALIDATE_LIMIT_MB = 8
VEX_SAMPLE_COMPONENTS = 25  # head + tail
VEX_SAMPLE_VULNS_PER_STATE = 25  # head + tail, per analysis state
VEX_SAMPLE_AFFECTS = 5  # refs kept per sampled vulnerability
VEX_SAMPLE_DEPENDENCIES = 5  # head + tail

# --- VEX affects spill (icsbom#30) --------------------------------------------------
# (CVE, package) affects pairs spill to a per-scan temporary SQLite database instead of
# materializing a BomTarget object per pair — the in-memory graph peaked at ~10 GB on
# full-coverage scans. One DB per scan (~732 MB measured at 9.7M pairs), deleted at
# process exit (SIGTERM included) or on the next make_vex: nothing scan-derived persists
# or is shared between scans.
#
# Location preference: ICS_VEX_SPILL_DIR (explicit; hard error if unusable) → a
# vex-spill/ subdirectory of the NVD cache directory (the filesystem holding the
# multi-GB database has proven room for the spill, and XDG-cache semantics suit
# ephemeral data; honors --cache_dir/--db_file; falls back with a warning) →
# the system temp directory.
_VEX_SPILL = {}
_VEX_SPILL_BATCH = 20000
_VEX_SPILL_DIR_ENV = "ICS_VEX_SPILL_DIR"
_VEX_SPILL_PREFIX = "icsbom-vex-affects-"
_VEX_SPILL_SUBDIR = "vex-spill"
_VEX_AFFECTS_BYTES_PER_PAIR = 114  # measured: 9,683,217 refs → 1,090.7 MB pretty-printed
_VEX_ATEXIT_REGISTERED = False
_VEX_SPILL_HANDLERS = {}


def _vex_spill_open(hint_dir=None) -> dict:
    global _VEX_ATEXIT_REGISTERED
    _vex_spill_close()

    def _mkstemp(directory):
        fd, path = tempfile.mkstemp(prefix=_VEX_SPILL_PREFIX, suffix=".sqlite", dir=directory)
        os.close(fd)
        return path

    spill_dir = os.environ.get(_VEX_SPILL_DIR_ENV)
    path = None
    if spill_dir:
        try:
            os.makedirs(spill_dir, exist_ok=True)
            path = _mkstemp(spill_dir)
        except OSError as error:
            raise RuntimeError(
                f"Cannot create the VEX affects spill database in '{spill_dir}' ({_VEX_SPILL_DIR_ENV}): "
                f"{error}. Full-coverage scans need roughly 1 GB of free space; "
                f"point {_VEX_SPILL_DIR_ENV} somewhere with room."
            ) from error
    if path is None and hint_dir is not None:
        try:
            scratch = Path(hint_dir) / _VEX_SPILL_SUBDIR
            os.makedirs(scratch, exist_ok=True)
            path = _mkstemp(str(scratch))
        except OSError as error:
            log.warning(
                f"VEX affects spill: cannot use '{hint_dir}' ({error}); falling back to the system temp directory."
            )
    if path is None:
        try:
            path = _mkstemp(None)
        except OSError as error:
            raise RuntimeError(
                f"Cannot create the VEX affects spill database in the system temp directory: {error}. "
                f"Full-coverage scans need roughly 1 GB of free space; "
                f"set {_VEX_SPILL_DIR_ENV} or run with a --cache_dir whose filesystem has room."
            ) from error
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA synchronous=OFF")
    conn.execute(
        "CREATE TABLE affects ("
        "vuln_key TEXT NOT NULL, comp_ref TEXT NOT NULL, PRIMARY KEY (vuln_key, comp_ref)) WITHOUT ROWID"
    )
    conn.commit()
    _VEX_SPILL["path"] = path
    _VEX_SPILL["conn"] = conn
    _vex_spill_install_signal_handlers()
    if not _VEX_ATEXIT_REGISTERED:
        atexit.register(_vex_spill_close)
        _VEX_ATEXIT_REGISTERED = True
    return _VEX_SPILL


def _vex_spill_sigterm_handler(signum, frame):
    # SIGTERM's default disposition kills without running atexit handlers, so clean up
    # first. Then defer to whatever handler was installed before us — an embedding
    # service's shutdown logic must keep working — and only fall back to the default
    # disposition (die by signal) when there was no custom handler.
    # SIGINT arrives as KeyboardInterrupt, which unwinds through atexit normally.
    # SIGKILL cannot be caught — deployments should sweep stray icsbom-vex-affects-* files.
    _vex_spill_close()
    previous = _VEX_SPILL_HANDLERS.get(signum, signal.SIG_DFL)
    if previous is signal.SIG_IGN:
        signal.signal(signum, signal.SIG_IGN)
        return
    if callable(previous):
        previous(signum, frame)
        return
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)


def _vex_spill_install_signal_handlers():
    if _VEX_SPILL_HANDLERS:
        return
    try:
        previous = signal.signal(signal.SIGTERM, _vex_spill_sigterm_handler)
    except ValueError:
        return  # not the main thread (e.g., library used from a worker); service-level sweep is the fallback
    _VEX_SPILL_HANDLERS[signal.SIGTERM] = previous


def _vex_spill_close():
    conn = _VEX_SPILL.pop("conn", None)
    path = _VEX_SPILL.pop("path", None)
    if conn is not None:
        try:
            conn.close()
        except sqlite3.Error:
            pass
    if path and os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass


def _spill_key(cve_number: str, state) -> str:
    """Stable DB key for one (CVE, analysis state) group."""
    return f"{cve_number}\x1f{state.value if state is not None else ''}"


def _vuln_db_key(vuln) -> str:
    """DB key derived back from a Vulnerability's own fields."""
    state_value = ""
    analysis = getattr(vuln, "analysis", None)
    if analysis is not None:
        state_value = getattr(getattr(analysis, "state", None), "value", None) or ""
    return f"{vuln.id}\x1f{state_value}"


def _vuln_refs(conn, vuln_key: str, limit: int | None = None) -> list:
    query = "SELECT comp_ref FROM affects WHERE vuln_key=? ORDER BY comp_ref"
    if limit is not None:
        query += f" LIMIT {int(limit)}"
    return [row[0] for row in conn.execute(query, (vuln_key,))]


def _estimate_vex_mb(conn) -> float:
    pairs = conn.execute("SELECT COUNT(*) FROM affects").fetchone()[0]
    return (pairs * _VEX_AFFECTS_BYTES_PER_PAIR + 6 * 1024 * 1024) / 1048576


def _materialize_affects(bom: Bom):
    """Fill every affects[] from the spill DB — for the library whole-document path."""
    conn = _VEX_SPILL.get("conn")
    if conn is None:
        return
    for vuln in list(bom.vulnerabilities):
        vuln.affects = [BomTarget(ref=ref, versions=None) for ref in _vuln_refs(conn, _vuln_db_key(vuln))]


def create_results_overview(input_sbom_file: Path, cve_matcher: CveMatcher, processing_time: float):
    overview = [console_output.format_string("{:<25}".format("SBoM File Scanned"), f"{input_sbom_file}")]
    overview += [console_output.format_string("{:<25}".format("Time of last scan"), f"{cve_matcher.scanTime}")]
    overview += [console_output.format_string("{:<25}".format("Scanning Time"), f"{processing_time:.3f} Seconds")]
    overview += [
        console_output.format_string("{:<25}".format("Packages Scanned"), f"{cve_matcher.total_package_count}")
    ]
    overview += [
        console_output.format_string("{:<25}".format("Packages With Issues"), f"{cve_matcher.dirty_package_count}")
    ]
    overview += [
        console_output.format_string("{:<25}".format("Packages Without Issues"), f"{cve_matcher.clean_package_count}")
    ]
    # Per-package sums: the same CVE counts once per affected package.
    overview += [console_output.format_string("{:<25}".format("CVEs (per package)"), "")]
    overview += [console_output.format_string("Total", f"{cve_matcher.total_cve_count}", left_justify=False)]

    vuln_info = cve_matcher.get_severity_info()
    for severity in list(vuln_info.keys())[1:]:
        overview += [
            console_output.format_string(
                f"{severity}", vuln_info[severity], vulnerability_styles[severity].style, left_justify=False
            )
        ]

    # Distinct view: packages sharing a recipe CPE repeat the same CVEs, so the
    # per-package sums can dwarf the number of actual findings (icsbom#23).
    distinct: dict[str, str] = {}
    fixed_distinct: set[str] = set()
    for result in cve_matcher.result_list:
        for vuln in result.cve_list:
            distinct.setdefault(vuln.cve_number, vuln.severity)
            if vuln.cve_number in result.fixed_cves:
                fixed_distinct.add(vuln.cve_number)

    distinct_info = {"NONE": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for severity in distinct.values():
        distinct_info[severity] += 1

    overview += [console_output.format_string("{:<25}".format("CVEs (distinct)"), "")]
    overview += [console_output.format_string("Total", f"{len(distinct)}", left_justify=False)]
    for severity in distinct_info.keys():
        overview += [
            console_output.format_string(
                f"{severity}", distinct_info[severity], vulnerability_styles[severity].style, left_justify=False
            )
        ]

    overview += [console_output.format_string("{:<25}".format("Fixed in build (distinct)"), "")]
    overview += [console_output.format_string("Total", f"{len(fixed_distinct)}", left_justify=False)]

    return Text("\n").join(overview)


def print_results(input_sbom_file: Path, cve_matcher: CveMatcher, processing_time: float):
    print(cve_matcher.create_match_table(table_output=MatchTableOutput.CvesOnly))

    print(create_results_overview(input_sbom_file, cve_matcher, processing_time))


def write_text(output_file: Path, input_sbom_file: Path, cve_matcher: CveMatcher, processing_time: float):
    with open(output_file, "w") as f:
        output = rich.console.Console(file=f, width=120)
        output.print("# IcsBom Results\n")
        output.print(create_results_overview(input_sbom_file, cve_matcher, processing_time))
        output.print("\n## Packages With Issues\n")
        output.print(cve_matcher.create_match_table(table_output=MatchTableOutput.CvesOnly))
        output.print("\n## Packages Without Issues\n")
        output.print(cve_matcher.create_match_table(table_output=MatchTableOutput.WithoutCvesOnly))

    print(f"Wrote To file {output_file}")


def write_html(output_file: Path, input_sbom_file: Path, cve_matcher: CveMatcher, processing_time: float):
    null_output = open("/dev/null", "w")

    captured_str = ""
    with rich.console.Console(file=null_output, width=120, force_terminal=True) as capture_console:
        with capture_console.capture() as capture:
            capture_console.print("[b][u]IcsBom Results[/]\n")
            capture_console.print(create_results_overview(input_sbom_file, cve_matcher, processing_time))
            capture_console.print("\n[b]Packages With Issues[/]\n")
            capture_console.print(cve_matcher.create_match_table(table_output=MatchTableOutput.CvesOnly))
            capture_console.print("\n[b]Packages Without Issues[/]\n")
            capture_console.print(cve_matcher.create_match_table(table_output=MatchTableOutput.WithoutCvesOnly))

        captured_str = capture.get()

    record_console = rich.console.Console(file=null_output, width=120, record=True)
    record_console.print(Text().from_ansi(captured_str))
    html_str = record_console.export_html(inline_styles=True)

    with open(output_file, "w") as f:
        f.write(html_str)

    print(f"Wrote To file {output_file}")


def write_csv(output_file: Path, cve_matcher: CveMatcher):
    f = open(output_file, "w")
    for result in cve_matcher.result_list:
        f.write(f"{result.csvify}\n")
    f.close()
    print(f"Wrote To file {output_file}")


def write_results(input_sbom_file: Path, cve_matcher: CveMatcher, processing_time: float, sbom: Bom):
    output_file = Path(args.o)
    if not output_file.parent.exists():
        Path.mkdir(output_file.parent)

    if output_file.name.endswith(".txt"):
        write_text(output_file, input_sbom_file, cve_matcher, processing_time)
    elif output_file.name.endswith(".csv"):
        write_csv(output_file, cve_matcher)
    elif output_file.name.endswith(".htm") or output_file.name.endswith(".html"):
        write_html(output_file, input_sbom_file, cve_matcher, processing_time)
    elif output_file.name.endswith(".json.vex"):
        write_vex(output_file, sbom)
    else:
        print("Can't write type output must be *.txt, *.csv, *.html, or *.json.vex")


def make_vex(sbom, matcher):
    """
    Derived from https://cyclonedx-python-library.readthedocs.io/en/latest/examples.html
    """
    lc_factory = LicenseFactory()

    # region build the BOM
    bom = Bom()
    bom.metadata.component = root_component = Component(
        name=sbom.creation_info.name if sbom else "simplified-bom",
        type=ComponentType.APPLICATION,
        licenses=[lc_factory.make_from_string("MIT")],
        bom_ref=sbom.creation_info.name if sbom else "simplified-bom",
    )

    packages_by_name = {}
    if sbom:
        for package in sbom.packages:
            packages_by_name.setdefault(package.name, package)

    # One Vulnerability per distinct (CVE, analysis state); packages reference it through
    # affects[] instead of carrying a full copy (icsbom#24). The (CVE, package) pairs
    # themselves spill to a per-scan temporary SQLite DB — a BomTarget per pair in RAM
    # peaked at ~10 GB on full-coverage scans (icsbom#30).
    vulnerabilities = {}
    db_keys = {}
    db_path = getattr(matcher, "db_path", None)
    spill = _vex_spill_open(Path(db_path).parent if db_path else None)
    spill_conn = spill["conn"]
    insert_buffer: list = []

    for result in matcher.result_list:
        # Need both results with and without CVEs
        component_name = result.name
        component_version = result.version

        component: Component
        package = packages_by_name.get(component_name) if sbom else None
        if package is not None:
            component = Component(
                type=ComponentType.LIBRARY,
                name=package.name,
                version=package.version,
                bom_ref=component_name + ("@" + component_version if component_version else ""),
                purl=PackageURL("generic", "ics", component_name, component_version),
            )

            if package.license_declared is not None and isinstance(package.license_declared, LicenseExpression):
                component.licenses = [lc_factory.make_from_string(package.license_declared.get_literals()[0].key)]

            if isinstance(package.supplier, SpdxActor):
                component.supplier = OrganizationalEntity(
                    name=package.supplier.name, contacts=[package.supplier.email] if package.supplier.email else []
                )
            if isinstance(package.copyright_text, str):
                component.copyright = package.copyright_text
        else:
            component = Component(
                type=ComponentType.LIBRARY,
                name=component_name,
                group="ics",
                version=component_version,
                licenses=[lc_factory.make_from_string("(c) 2024 ICS inc.")],
                supplier=OrganizationalEntity(name="ICS Inc", urls=[XsUri("https://www.ics.com")]),
                bom_ref=component_name + ("@" + component_version if component_version else ""),
                purl=PackageURL("generic", "ics", component_name, component_version),
            )
        if result.cpe_list:
            component.cpe = result.cpe_list[0]
            if len(result.cpe_list) > 1:
                component.properties.add(Property(name="ics:additional-cpes", value=",".join(result.cpe_list[1:])))

        bom.components.add(component)
        bom.register_dependency(root_component, [component])

        if not result.cve_list:
            continue

        component_ref = component.bom_ref.value
        # fixed_cves arrives with ics-sbom-libs 2.0.0 (#35); stay compatible with older
        # libraries instead of crashing the VEX build.
        fixed_cves = getattr(result, "fixed_cves", None) or {}
        for cve in result.cve_list:
            # Fixed-in-build CVEs carry the resolved analysis state with the recipe note as
            # detail; a CVE affecting packages in both states becomes one entry per state,
            # so no single entry overstates or understates the resolution.
            state = ImpactAnalysisState.RESOLVED if cve.cve_number in fixed_cves else None
            key = (cve.cve_number, state)
            vul = vulnerabilities.get(key)
            if vul is None:
                vul = Vulnerability()
                vul.id = cve.cve_number
                vul.source = VulnerabilitySource(name=cve.source)
                vul.cwes = [
                    int(cwe.split("-")[1]) for cwe in cve.cwes if isinstance(cwe, str) and cwe.startswith("CWE")
                ]
                vul.description = cve.description
                vul.updated = cve.last_modified
                vul.ratings = [
                    VulnerabilityRating(
                        vector=cve.cvss_vector,
                        score=Decimal.from_float(cve.score),
                        severity=VulnerabilitySeverity(cve.severity.lower()),
                        method=VulnerabilityScoreSource.get_from_vector(cve.cvss_vector),
                    )
                ]
                if state is not None:
                    vul.analysis = VulnerabilityAnalysis(
                        state=state,
                        justification=ImpactAnalysisJustification.CODE_NOT_PRESENT,
                        detail=fixed_cves[cve.cve_number],
                    )
                vulnerabilities[key] = vul
                db_keys[key] = _spill_key(cve.cve_number, state)

            # The PRIMARY KEY (vuln_key, comp_ref) provides the deduplication the
            # in-memory refs set used to.
            insert_buffer.append((db_keys[key], component_ref))
            if len(insert_buffer) >= _VEX_SPILL_BATCH:
                spill_conn.executemany("INSERT OR IGNORE INTO affects VALUES (?, ?)", insert_buffer)
                insert_buffer.clear()

    if insert_buffer:
        spill_conn.executemany("INSERT OR IGNORE INTO affects VALUES (?, ?)", insert_buffer)
        insert_buffer.clear()
    spill_conn.commit()

    for vul in vulnerabilities.values():
        bom.vulnerabilities.add(vul)

    return bom


def _ref_value(ref) -> str:
    """Plain string for a BomRef-or-str reference."""
    return ref.value if hasattr(ref, "value") else str(ref)


def _sample_bom(bom: Bom) -> tuple[Bom, str]:
    """Build a small structural sample of ``bom`` for validating oversized VEX output.

    The sample exercises every serializer path the full document uses — metadata,
    head/tail components, head/tail vulnerabilities of each analysis state, and
    head/tail dependencies, with ``affects[]`` truncated. The original BOM is never
    mutated: sampled vulnerabilities are shallow copies with freshly built truncated
    affects sets.
    """
    sample = Bom()
    try:
        sample.metadata = copy.copy(bom.metadata)
    except Exception:  # metadata is optional structure; the sample degrades gracefully
        pass

    def head_tail(items: list, count: int) -> list:
        if len(items) <= count:
            return list(items)
        return list(items[:count]) + list(items[-count:])

    components = list(bom.components)
    picked_components = head_tail(components, VEX_SAMPLE_COMPONENTS)
    for component in picked_components:
        sample.components.add(component)

    unresolved: list = []
    resolved: list = []
    for vuln in bom.vulnerabilities:
        if getattr(vuln, "analysis", None) is not None:
            resolved.append(vuln)
        else:
            unresolved.append(vuln)
    picked_vulns: list = []
    for group in (unresolved, resolved):
        picked_vulns.extend(head_tail(group, VEX_SAMPLE_VULNS_PER_STATE))
    conn = _VEX_SPILL.get("conn")
    for vuln in picked_vulns:
        sampled = copy.copy(vuln)
        if conn is not None and not vuln.affects:
            # Spilled build: the pairs live in the temp DB, not the model.
            refs = _vuln_refs(conn, _vuln_db_key(vuln), limit=VEX_SAMPLE_AFFECTS)
            sampled.affects = [BomTarget(ref=ref, versions=None) for ref in refs]
        else:
            affects = list(vuln.affects) if vuln.affects is not None else []
            if len(affects) > VEX_SAMPLE_AFFECTS:
                sampled.affects = type(vuln.affects)()
                for target in affects[:VEX_SAMPLE_AFFECTS]:
                    sampled.affects.add(target)
        sample.vulnerabilities.add(sampled)

    # Dependencies must not reference components absent from the sample — cyclonedx
    # enforces referential integrity there (unlike affects refs) — so keep only
    # fully covered entries, up to the sample cap.
    dependencies = list(bom.dependencies)
    sampled_refs = {_ref_value(component.bom_ref) for component in picked_components}
    picked_dependencies = []
    for dependency in dependencies:
        refs = {_ref_value(dependency.ref)} | {_ref_value(d) for d in dependency.dependencies or []}
        if refs <= sampled_refs:
            picked_dependencies.append(dependency)
            if len(picked_dependencies) >= VEX_SAMPLE_DEPENDENCIES:
                break
    for dependency in picked_dependencies:
        sample.dependencies.add(dependency)

    stats = (
        f"{len(picked_components)}/{len(components)} components, "
        f"{len(picked_vulns)}/{len(unresolved) + len(resolved)} vulnerabilities "
        f"({len(resolved)} resolved-state), "
        f"{len(picked_dependencies)}/{len(dependencies)} dependencies"
    )
    return sample, stats


def _stream_write_vex(output_filename: Path, bom: Bom):
    """Write the VEX document incrementally, with flat memory (icsbom#30).

    The envelope (metadata, components, dependencies, $schema, …) is generated by the
    library itself with the vulnerabilities temporarily cleared; each vulnerability is
    then generated through a single-vulnerability Bom wrapper, its affects[] materialized
    from the spill DB just before serialization and released after. JSON semantics match
    the library's whole-document output; key order differs (vulnerabilities last).
    """
    conn = _VEX_SPILL["conn"]
    saved_vulns = list(bom.vulnerabilities)
    bom.vulnerabilities.clear()
    try:
        envelope_outputter = JsonV1Dot5(bom)
        envelope_outputter.generate(force_regeneration=True)
        envelope = {k: v for k, v in envelope_outputter._bom_json.items() if k != "vulnerabilities"}
    finally:
        for vuln in saved_vulns:
            bom.vulnerabilities.add(vuln)

    with open(output_filename, "w") as f:
        head = json.dumps(envelope, indent=2)
        f.write(head[: head.rfind("}")].rstrip())
        f.write(',\n  "vulnerabilities": [\n')
        for index, vuln in enumerate(bom.vulnerabilities):
            vuln.affects = [BomTarget(ref=ref, versions=None) for ref in _vuln_refs(conn, _vuln_db_key(vuln))]
            single = Bom()
            single.vulnerabilities.add(vuln)
            single_outputter = JsonV1Dot5(single)
            single_outputter.generate(force_regeneration=True)
            chunk = json.dumps(single_outputter._bom_json["vulnerabilities"][0], indent=2)
            f.write((" " if index == 0 else ",\n") + chunk.replace("\n", "\n    "))
            vuln.affects = []
        f.write("\n  ]\n}\n")


def write_vex(output_filename: Path, sbom: Bom):
    # endregion build the BOM
    conn = _VEX_SPILL.get("conn")
    no_validate = bool(getattr(args, "no_validate", False))
    force_full = bool(getattr(args, "validate_full", False))
    oversized = conn is not None and _estimate_vex_mb(conn) > VEX_FULL_VALIDATE_LIMIT_MB

    if oversized and not force_full:
        # Whole-document serialization would materialize every affects entry in RAM;
        # validate a structural sample (icsbom#29) and stream the file instead (#30).
        if no_validate:
            log.warning("VEX strict validation skipped (--no-validate).")
        else:
            sample, stats = _sample_bom(sbom)
            payload = JsonV1Dot5(sample).output_as_string(indent=2)
            mode = f"structural sample of the spilled document — {stats}"
            if not _validate_payload(payload, mode, sampled=True):
                return
        _stream_write_vex(output_filename, sbom)
        return

    _materialize_affects(sbom)
    my_json_outputter: "JsonOutputter" = JsonV1Dot5(sbom)
    serialized_json = my_json_outputter.output_as_string(indent=2)

    def write_file():
        with open(output_filename, "w") as f:
            f.write(serialized_json)

    if no_validate:
        log.warning("VEX strict validation skipped (--no-validate).")
        write_file()
        return

    size_mb = len(serialized_json) / 1048576  # characters — close enough to MB for the gate
    if force_full or size_mb <= VEX_FULL_VALIDATE_LIMIT_MB:
        payload, mode, sampled = serialized_json, f"full document ({size_mb:.1f} MB)", False
    else:
        sample, stats = _sample_bom(sbom)
        payload = JsonV1Dot5(sample).output_as_string(indent=2)
        mode, sampled = f"structural sample of a {size_mb:.1f} MB document — {stats}", True

    if _validate_payload(payload, mode, sampled):
        write_file()


def _validate_payload(payload: str, mode: str, sampled: bool) -> bool:
    """The icsbom#29 validation gate; True means the caller may write the artifact."""
    try:
        validation_errors = JsonStrictValidator(SchemaVersion.V1_5).validate_str(payload)
        if validation_errors:
            log.error(f"JSON invalid ({mode}) -- ValidationError: {repr(validation_errors)}")
            return False
        if sampled:
            log.warning(
                f"VEX validated against a structural sample only ({mode}); full validation "
                f"skipped due to size — use --validate-full to force it (icsbom#29)."
            )
        else:
            log.info(f"VEX validated: {mode}.")
        return True
    except MissingOptionalDependencyException as error:
        # The validator is a gate, not a prerequisite: without the optional dependency
        # the VEX is still written (previously the file was silently skipped), logged loudly here.
        log.warning(f"JSON validation unavailable ({error}); VEX written without validation.")
        return True


class ReviewCompleter(rlcompleter.Completer):
    def __init__(self, keywords: list, secondary_lists: dict | None = None):
        super(ReviewCompleter, self).__init__()
        self._text = ""
        self._completions: list = []

        if not keywords:
            raise ValueError("No keyword list given")

        self._completion_list = keywords
        self._secondary_completion_list: dict | None = secondary_lists

    def _check_completions(self, text):
        if text != self._text:
            self._text = text

            text_split = self._text.split(" ")

            first_check = text_split[0].strip()
            self._completions = [item for item in self._completion_list if item.startswith(first_check)]

            if self._completions and self._secondary_completion_list and self._completions[0] == first_check:
                if first_check in self._secondary_completion_list.keys():
                    self._completions = [
                        f"{first_check} {item}"
                        for item in self._secondary_completion_list[first_check]
                        if item.startswith(text_split[1]) or text_split[1] == ""
                    ]

    def complete(self, text, state):
        self._check_completions(text)

        if self._completions and len(self._completions) > state:
            return self._completions[state]

        return None


def review(input_sbom_file: Path, input_sbom, match_results, output_sbom, parse_time):

    def help_mode_str(mode: str, arg: str = "", brief: str = ""):
        help_str = Text.assemble((mode, "bold cyan"))
        help_str.pad_left(2, " ")

        if arg:
            arg_str = Text.assemble((arg, "i green"))
            arg_str = Text.assemble((" [", "green"), arg_str, ("] ", "green"))
            help_str += arg_str

        help_str.pad_right(35 - help_str.cell_len, " ")
        help_str += Text.assemble(("  --  ", "yellow"), f"{brief}\n")

        return help_str

    def help_sub_mode_str(mode: str, brief: str = ""):
        help_str = Text.assemble((mode, "bold red"))
        help_str.pad_left(4, " ")
        help_str.pad_right(37 - help_str.cell_len, " ")
        help_str += Text.assemble(("  --  ", "yellow"), f"{brief}\n")
        return help_str

    db = VulnerabilityDatabase()
    db.process_args(args)

    help_string = Text.assemble(("Interactive Mode - options are\n", Style(color=Color.from_rgb(255.0, 165.0, 0.0))))
    help_string += help_mode_str("view", "package name", "Shows brief information on package if available")
    help_string += help_mode_str("review", "vuln package name", "Prints each cve for a the package")

    help_sub_string = help_sub_mode_str("n", "Next cve")
    help_sub_string += help_sub_mode_str("p", "Previous cve")
    help_sub_string += help_sub_mode_str("q", "Quit the review")
    help_sub_string += help_sub_mode_str("c", "Retrieve the full CVE information from the NVD database")
    help_sub_string += help_sub_mode_str("e", "Export the full CVE information from the NVD database")
    help_sub_string += help_sub_mode_str("h/?", "Reshow this help")

    help_string += help_sub_string
    help_string += help_mode_str("search_cpes", "package name", brief="Queries all the CPEs for the given package.")
    help_string += help_mode_str("write_csv", "output filename", brief="Writes the match data to a CSV file.")
    help_string += help_mode_str("write_txt", "output filename", brief="Writes the match data to a TXT file.")
    help_string += help_mode_str("write_html", "output filename", brief="Writes the match data to a HTML file.")
    help_string += help_mode_str("write_vex", "vex filename", brief="Writes the match data to a HTML file.")
    help_string += help_mode_str("list", brief="Reprints the results")
    help_string += help_mode_str("help", brief="Reprints this help")
    help_string += help_mode_str("exit", brief="Exits the application")

    def print_cve(cve):
        if not cve:
            return

        print(cve.rich())

    def print_match_result(package: MatchResult):
        print(console_output.format_string("Name", f"{package.name}"))
        print(console_output.format_string("Version", f"{package.version}"))
        console_output.print_list("CPEs", package.cpe_list)
        print(console_output.format_string("CVE Counts"))
        print(console_output.format_string("Total", f"{len(package.cve_list)}", left_justify=False))
        vuln_info = package.get_severity_info()

        for severity in vuln_info.keys():
            print(
                console_output.format_string(
                    f"{severity}", vuln_info[severity], vulnerability_styles[severity].style, left_justify=False
                )
            )

    def print_cpe_search_result(package_name: str):
        print(console_output.format_string("Name", f"{package_name}"))
        cpe_names = db.query_cpe_dictionary(package_name)
        if cpe_names:
            console_output.print_list("CPEs", cpe_names, with_wrap=(len(cpe_names) > 12))
        else:
            print(console_output.format_string("CPEs:", "Package couldn't be found."))

    def quit_review():
        main.reviewing = -1
        main.previous = -1
        main.ignore = False
        main.process_stack.pop()

    print(help_string)
    package_list = [pkg.name for pkg in match_results.result_list]
    vulnerable_package_list = [pkg.name for pkg in match_results.result_list if pkg.cve_list]

    package_completions = ReviewCompleter(
        ["view", "review", "search_cpes", "write_csv", "write_txt", "write_html", "write_vex", "list", "exit"],
        {"view": package_list, "review": vulnerable_package_list},
    )

    readline.set_completer(package_completions.complete)
    readline.set_completer_delims("")
    readline.parse_and_bind("tab: complete")

    review_package = None
    main.reviewing = -1
    main.ignore = False
    main.previous = -1
    main.process_stack = [script_name, input_sbom_file.stem]
    while True:
        command = input("/".join(main.process_stack) + " > ")
        command.strip()

        if command.lower().startswith("review"):
            cmd_args = command.split(" ")
            if len(cmd_args) != 2:
                if main.reviewing >= 0:
                    print(f"Already reviewing [bold cyan]{review_package.name}[/]")
                    continue
                else:
                    print(
                        "[bold red]Invalid command usage[/]: "
                        "[lightblue]review[/] [green][[i]vuln package name[/i]][/green]"
                    )
                    continue

            elif cmd_args[1] in vulnerable_package_list:
                pkg_index = package_list.index(cmd_args[1])
                review_package = match_results.result_list[pkg_index]
                if main.reviewing >= 0:
                    main.process_stack.pop()

                main.reviewing = 0
                main.process_stack.append(f"{review_package.name} ({review_package.version})")
                main.ignore = False

        elif command.lower().startswith("view"):
            cmd_args = command.split(" ")
            if len(cmd_args) != 2 and main.reviewing == -1:
                print("[red][b]Invalid command usage[/]: [lightblue]view[/] [green][[i]package name[/i]][/green]")
                continue

            elif len(cmd_args) == 1 and main.reviewing >= 0:
                print_match_result(review_package)
                continue

            elif cmd_args[1] in package_list:
                pkg_index = package_list.index(cmd_args[1])
                print_match_result(match_results.result_list[pkg_index])
                continue

        elif command.lower().startswith("search_cpes"):
            cmd_args = command.split(" ")
            if len(cmd_args) != 2 and main.reviewing == -1:
                print(
                    "[red][b]Invalid command usage[/b][/red]: "
                    "[lightblue]search_cpes[/lightblue] [green][[i]package name[/i]][/green]"
                )
                continue

            elif len(cmd_args) == 1 and main.reviewing >= 0:
                print_cpe_search_result(review_package.name)
                continue

            elif len(cmd_args) == 2:
                print_cpe_search_result(cmd_args[1])
                continue

        elif command.lower().startswith("write_csv"):
            cmd_args = command.split(" ")
            if len(cmd_args) != 2:
                print(
                    "[red][b]Invalid command usage[/]: "
                    "[lightblue]write_csv[/] [green]/[[i]output filename[/i]][/green]"
                )
                continue

            else:
                try:
                    write_csv(Path(cmd_args[1]), match_results)
                except OSError as e:
                    print(f"[red][b]ERROR:[/b] Couldn't write the file.[/]\n{e.strerror}")
                continue

        elif command.lower().startswith("write_txt"):
            cmd_args = command.split(" ")
            if len(cmd_args) != 2:
                print(
                    "[red][b]Invalid command usage[/]: "
                    "[lightblue]write_txt[/] [green]/[[i]output filename[/i]][/green]"
                )
                continue

            else:
                try:
                    write_text(
                        Path(cmd_args[1]),
                        input_sbom_file=input_sbom_file,
                        cve_matcher=match_results,
                        processing_time=parse_time,
                    )
                except OSError as e:
                    print(f"[red][b]ERROR:[/b] Couldn't write the file.[/]\n{e.strerror}")
                continue

        elif command.lower().startswith("write_html"):
            cmd_args = command.split(" ")
            if len(cmd_args) != 2:
                print(
                    "[red][b]Invalid command usage[/]: "
                    "[lightblue]write_html[/] [green]/[[i]output filename[/i]][/green]"
                )
                continue

            else:
                try:
                    write_html(
                        Path(cmd_args[1]),
                        input_sbom_file=input_sbom_file,
                        cve_matcher=match_results,
                        processing_time=parse_time,
                    )
                except OSError as e:
                    print(f"[red][b]ERROR:[/b] Couldn't write the file.[/]\n{e.strerror}")
                continue

        elif command.lower().startswith("write_vex"):
            cmd_args = command.split(" ")
            if len(cmd_args) != 2:
                print(
                    "[red][b]Invalid command usage[/]: "
                    "[lightblue]write_vex[/] [green]/[[i]output filename[/i]][/green]"
                )
                continue

            else:
                try:
                    write_vex(Path(cmd_args[1]), output_sbom)
                except OSError as e:
                    print(f"[red][b]ERROR:[/b] Couldn't write the file.[/]\n{e.strerror}")
                continue

        elif command.lower() == "list":
            print_results(input_sbom_file, match_results, parse_time)
            continue

        elif command.lower() == "help":
            print(help_string)

        elif command.lower() == "exit":
            print("Goodbye")
            break

        if main.reviewing >= 0:
            if command.lower() == "n":
                main.previous = main.reviewing
                main.reviewing = min(main.reviewing + 1, len(review_package.cve_list) - 1)
                main.ignore = main.previous == main.reviewing

            elif command.lower() == "p":
                main.previous = main.reviewing
                main.reviewing = max(main.reviewing - 1, 0)
                main.ignore = main.previous == main.reviewing

            elif command.lower() == "q":
                quit_review()
                continue

            elif command.lower() == "c":
                retrieval = db.query_cve_from_nvd(review_package.cve_list[main.reviewing].cve_number)
                print_json(retrieval)
                continue

            elif command.lower() == "e":
                retrieval = db.query_cve_from_nvd(review_package.cve_list[main.reviewing].cve_number)
                with open(
                    Path().absolute() / f"{review_package.name}-{review_package.cve_list[main.reviewing]}.json",
                    "w",
                    encoding="utf-8",
                ) as f:
                    print(f"Exporting {review_package.cve_list[main.reviewing].cve_number} to {f.name}.")

                    json.dump(json.loads(retrieval), f, indent=2)
                continue

            elif command.lower() == "?" or command.lower() == "h":
                print(help_sub_string)
                main.ignore = True

            if not main.ignore:
                print_cve(review_package.cve_list[main.reviewing])

            if main.previous == -1:
                main.ignore = True


def main():
    print("IcsBom", flush=True)
    db = VulnerabilityDatabase()
    db.process_args(args)
    if not args.skip_db_update:
        try:
            db.create_database()
        except DatabaseUpdateError as err:
            for source, reason in err.failures.items():
                print(f"[red][b]ERROR:[/b] NVD {source.upper()} database update failed:[/] {escape(reason)}")
            print(
                "Progress was saved; re-run to resume the update, "
                "or use [b]-s/--skip-db-update[/] to continue with the existing cache.",
                flush=True,
            )
            return 1

    if args.update_db_only:
        return

    if not args.file and len(args.lookup) == 0:
        print("[red][b]ERROR:[/b] missing the input file `-f` or lookups `-l`.[/]", flush=True)
        parser.print_help()
        return -1

    start_time = time.time()
    filtered_parser = FilteredParser()
    filtered_parser.process_args(args)

    imported_sbom: SPDXDocument
    matcher = CveMatcher(db_path=db.db_path)
    if args.file:
        print(f"Parsing File {args.file}", flush=True)
        imported_sbom = filtered_parser.parse(args.file)
        matcher.spdx_document = imported_sbom

    elif len(args.lookup) > 0:
        print("Looking up packages:")
        for package_description in args.lookup:
            package_description_parts = {"product": None, "version": None, "vendor": None}
            package_description = package_description.strip("'").strip('"')
            package_parts = package_description.split(",")
            for part in package_parts:
                key_value = part.split("=")
                if key_value[0].lower() in package_description_parts:
                    package_description_parts[key_value[0].lower()] = key_value[1]

            matcher.add_package(
                package_description_parts["product"],
                package_description_parts["version"],
                package_description_parts["vendor"],
            )

        imported_sbom = matcher.spdx_document

    else:
        print("[red][b]ERROR:[/b] Really missing any inputs.[/]", flush=True)

    try:
        matcher.process()
    except RuntimeError as err:
        print(f"[red][b]ERROR:[/b]{err.args[0]}[/red]")
        exit(1)

    finish_time = time.time()
    parse_time = finish_time - start_time

    # The VEX BOM is expensive to build on full-coverage scans (~9.7M affects
    # entries, gigabytes of RSS); build it only when something will actually
    # consume it — a .json.vex output or interactive mode (icsbom#27).
    want_vex = bool(args.o and args.o.endswith(".json.vex")) or args.interactive
    vex_sbom = make_vex(imported_sbom, matcher) if want_vex else None

    if not args.o:
        print_results(args.file, matcher, parse_time)
    else:
        write_results(args.file, matcher, parse_time, vex_sbom)

    if args.interactive:
        review(
            input_sbom_file=args.file,
            input_sbom=imported_sbom,
            match_results=matcher,
            output_sbom=vex_sbom,
            parse_time=parse_time,
        )


if __name__ == "__main__":
    main()
