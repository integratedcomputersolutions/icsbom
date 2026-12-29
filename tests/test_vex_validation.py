# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Ics inc.
"""VEX validation-gating tests (icsbom#29).

Synthetic BOMs only — no NVD database, no network, no real SBOM input.

Assertions are writer-agnostic: they hold for both the current (per-pair) VEX
writer and the deduped rework, and they strip the volatile auto-generated
`bom-ref` values cyclonedx assigns to vulnerabilities without explicit refs
(a fresh random ref per serialization, so VEX output is never byte-stable).
"""

import json
import logging
import sys

# icsbom.icsbom parses CLI arguments at module level; give it a clean argv before import.
sys.argv = ["icsbom"]

import pytest  # noqa: E402
from cyclonedx.exception import MissingOptionalDependencyException  # noqa: E402
from cyclonedx.model.bom import Bom  # noqa: E402
from cyclonedx.model.component import Component, ComponentType  # noqa: E402
from cyclonedx.model.vulnerability import BomTarget  # noqa: E402
from cyclonedx.model.vulnerability import Vulnerability as CdxVulnerability  # noqa: E402
from cyclonedx.output.json import JsonV1Dot5  # noqa: E402
from cyclonedx.schema import SchemaVersion  # noqa: E402
from cyclonedx.validation.json import JsonStrictValidator  # noqa: E402

import icsbom.icsbom as ib  # noqa: E402
from icsbom.icsbom import make_vex, write_vex, _sample_bom  # noqa: E402
from ics_sbom_libs.common.vulnerability import Vulnerability  # noqa: E402
from ics_sbom_libs.cve_match.matchresult import MatchResult  # noqa: E402


def mkvuln(num, severity="HIGH"):
    vuln = Vulnerability()
    vuln.cve_number = num
    vuln.severity = severity
    return vuln


class FakeMatcher:
    def __init__(self, results):
        self.result_list = results


def make_bom(n_packages=3, shared=False):
    """Synthetic BOM via the real make_vex.

    shared=False: pkg0 has CVE-2024-0001 (fixed-in-build) + CVE-2024-0002; each
    other package has its own CVE.
    shared=True: every package shares CVE-2024-0001 and pkg0 has it fixed —
    the resolved-state split (when the writer supports it) leaves the shared
    CVE with n_packages-1 unresolved affects refs.
    """
    results = []
    for i in range(n_packages):
        result = MatchResult(f"pkg{i}", "1.0")
        result.append_cve(mkvuln("CVE-2024-0001"))
        if not shared and i == 0:
            result.append_cve(mkvuln("CVE-2024-0002"))
        elif not shared:
            result.cve_list[-1] = mkvuln(f"CVE-2024-{1000 + i}")
        results.append(result)
    results[0].fixed_cves = {"CVE-2024-0001": "recipe pkg0: CVEs fixed: CVE-2024-0001"}
    return make_vex(None, FakeMatcher(results))


def handcrafted_bom(n_affects=8):
    """A Bom built directly (no writer involved): one vulnerability with
    n_affects affects refs — lets the truncation logic be tested regardless
    of which writer generation produced the BOM under test."""
    bom = Bom()
    for i in range(n_affects):
        component = Component(name=f"pkg{i}", version="1.0", type=ComponentType.LIBRARY, bom_ref=f"pkg{i}@1.0")
        bom.components.add(component)
    vuln = CdxVulnerability()
    vuln.id = "CVE-2024-0001"
    for i in range(n_affects):
        vuln.affects.add(BomTarget(ref=f"pkg{i}@1.0", versions=None))
    bom.vulnerabilities.add(vuln)
    return bom


def normalize(doc: dict) -> dict:
    """Drop the volatile auto-generated vulnerability bom-refs (fresh random
    values per serialization) so documents can be compared."""
    for vuln in doc.get("vulnerabilities", []):
        vuln.pop("bom-ref", None)
    return doc


@pytest.fixture
def validate_spy(monkeypatch):
    """Record every validate_str payload while still running the real validation."""
    calls = []
    orig = JsonStrictValidator.validate_str

    def spy(self, payload, *a, **k):
        calls.append(payload)
        return orig(self, payload, *a, **k)

    monkeypatch.setattr(JsonStrictValidator, "validate_str", spy)
    return calls


def test_small_document_fully_validated_and_written(tmp_path, validate_spy, caplog):
    caplog.set_level(logging.INFO)
    bom = make_bom(3)
    out = tmp_path / "out.json.vex"
    write_vex(out, bom)
    assert out.exists()
    data = json.loads(out.read_text())
    assert len(data["vulnerabilities"]) == 4
    assert len(validate_spy) == 1
    assert normalize(json.loads(validate_spy[0])) == normalize(json.loads(JsonV1Dot5(bom).output_as_string(indent=2)))
    assert "full document" in caplog.text


def test_oversize_document_validates_sample_not_full(tmp_path, validate_spy, monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    monkeypatch.setattr(ib, "VEX_FULL_VALIDATE_LIMIT_MB", 0)
    monkeypatch.setattr(ib, "VEX_SAMPLE_COMPONENTS", 2)
    monkeypatch.setattr(ib, "VEX_SAMPLE_VULNS_PER_STATE", 2)
    monkeypatch.setattr(ib, "VEX_SAMPLE_AFFECTS", 1)
    bom = make_bom(8, shared=True)
    out = tmp_path / "out.json.vex"
    write_vex(out, bom)
    assert out.exists()
    data = json.loads(out.read_text())
    full = json.loads(JsonV1Dot5(bom).output_as_string(indent=2))
    assert len(data["vulnerabilities"]) == len(full["vulnerabilities"])  # the FULL doc is written
    assert len(validate_spy[0]) < len(JsonV1Dot5(bom).output_as_string(indent=2))  # the SAMPLE is validated
    assert "structural sample" in caplog.text


def test_no_validate_skips_validation(tmp_path, monkeypatch, validate_spy, caplog):
    monkeypatch.setattr(ib.args, "no_validate", True)
    bom = make_bom(3)
    out = tmp_path / "out.json.vex"
    write_vex(out, bom)
    assert out.exists()
    assert validate_spy == []
    assert "--no-validate" in caplog.text


def test_validate_full_overrides_size_limit(tmp_path, validate_spy, monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    monkeypatch.setattr(ib, "VEX_FULL_VALIDATE_LIMIT_MB", 0)
    monkeypatch.setattr(ib.args, "validate_full", True)
    bom = make_bom(3)
    out = tmp_path / "out.json.vex"
    write_vex(out, bom)
    assert out.exists()
    assert normalize(json.loads(validate_spy[0])) == normalize(json.loads(JsonV1Dot5(bom).output_as_string(indent=2)))
    assert "full document" in caplog.text


def test_validation_errors_block_write(tmp_path, monkeypatch, caplog):
    def failing_validator(self, payload, *a, **k):
        return ["synthetic schema error"]

    monkeypatch.setattr(JsonStrictValidator, "validate_str", failing_validator)
    bom = make_bom(3)
    out = tmp_path / "out.json.vex"
    write_vex(out, bom)
    assert not out.exists()
    assert "JSON invalid" in caplog.text


def test_missing_validator_dependency_still_writes(tmp_path, monkeypatch, caplog):
    def missing_validator(self, payload, *a, **k):
        raise MissingOptionalDependencyException("jsonschema is not installed")

    monkeypatch.setattr(JsonStrictValidator, "validate_str", missing_validator)
    bom = make_bom(3)
    out = tmp_path / "out.json.vex"
    write_vex(out, bom)
    assert out.exists()
    assert "without validation" in caplog.text


def test_sample_does_not_mutate_original():
    bom = handcrafted_bom(8)
    counts_before = sorted(len(list(v.affects)) for v in bom.vulnerabilities)
    assert counts_before == [8]
    sample, stats = _sample_bom(bom)
    counts_after = sorted(len(list(v.affects)) for v in bom.vulnerabilities)
    assert counts_before == counts_after  # the original BOM is untouched
    sampled_counts = sorted(len(list(v.affects)) for v in sample.vulnerabilities)
    assert sampled_counts == [min(8, ib.VEX_SAMPLE_AFFECTS)]
    assert "components" in stats


def test_sample_itself_validates_cleanly():
    bom = make_bom(8, shared=True)
    sample, _ = _sample_bom(bom)
    payload = JsonV1Dot5(sample).output_as_string(indent=2)
    errors = JsonStrictValidator(SchemaVersion.V1_5).validate_str(payload)
    assert not errors
