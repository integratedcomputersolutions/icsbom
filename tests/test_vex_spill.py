# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Ics inc.
"""Spill-database and streaming-writer tests for the VEX affects path (icsbom#30).

Synthetic BOMs only — no NVD database, no network, no real SBOM input.
"""

import json
import os
import signal
import subprocess
import sys
import textwrap

# icsbom.icsbom parses CLI arguments at module level; give it a clean argv before import.
sys.argv = ["icsbom"]

import pytest  # noqa: E402

import icsbom.icsbom as ib  # noqa: E402
from icsbom.icsbom import make_vex, write_vex  # noqa: E402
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


def make_bom(n_packages=3, shared=False, db_path=None):
    """Same synthetic fixture as test_vex_validation.py (kept local so the files stay
    independently runnable). db_path, when given, is set on the matcher so the spill
    colocates with a fake NVD cache directory."""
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
    matcher = FakeMatcher(results)
    if db_path is not None:
        matcher.db_path = db_path
    return make_vex(None, matcher)


def normalize(doc: dict) -> dict:
    """Drop volatile auto-generated vulnerability bom-refs and make affects order-
    independent so two serializations of the same BOM can be compared."""
    for vuln in doc.get("vulnerabilities", []):
        vuln.pop("bom-ref", None)
        if "affects" in vuln:
            vuln["affects"] = sorted(vuln["affects"], key=lambda a: a.get("ref", ""))
    return doc


def test_spill_rows_deduplicated_and_keyed():
    make_bom(8, shared=True)  # 8 packages share CVE-2024-0001; pkg0 has it fixed
    conn = ib._VEX_SPILL["conn"]
    rows = conn.execute("SELECT vuln_key, comp_ref FROM affects ORDER BY vuln_key, comp_ref").fetchall()
    assert len(rows) == 8  # 7 unresolved + 1 resolved pair, deduplicated by the PRIMARY KEY
    keys = {row[0] for row in rows}
    assert len(keys) == 2
    assert all(key.startswith("CVE-2024-0001\x1f") for key in keys)
    states = sorted(key.split("\x1f")[1] for key in keys)
    assert states[0] == ""  # unresolved
    assert states[1]  # resolved-state tag is non-empty


def test_small_document_affects_match_expectation(tmp_path):
    bom = make_bom(3)  # pkg0: CVE-0001 (fixed) + CVE-0002; pkg1: CVE-1001; pkg2: CVE-1002
    out = tmp_path / "out.json.vex"
    write_vex(out, bom)
    doc = json.loads(out.read_text())
    got = {}
    for vuln in doc["vulnerabilities"]:
        state = "resolved" if "analysis" in vuln else "open"
        got.setdefault((vuln["id"], state), set()).update(target["ref"] for target in vuln["affects"])
    assert got == {
        ("CVE-2024-0001", "resolved"): {"pkg0@1.0"},
        ("CVE-2024-0002", "open"): {"pkg0@1.0"},
        ("CVE-2024-1001", "open"): {"pkg1@1.0"},
        ("CVE-2024-1002", "open"): {"pkg2@1.0"},
    }


def test_streaming_output_equals_library_output(tmp_path, monkeypatch):
    bom = make_bom(6, shared=True)
    stream_path = tmp_path / "stream.json.vex"
    lib_path = tmp_path / "lib.json.vex"

    monkeypatch.setattr(ib, "VEX_FULL_VALIDATE_LIMIT_MB", 0)
    write_vex(stream_path, bom)  # streaming path (oversized by limit)

    monkeypatch.setattr(ib, "VEX_FULL_VALIDATE_LIMIT_MB", 10_000)
    write_vex(lib_path, bom)  # library path (materialized from the same DB)

    stream_doc = normalize(json.loads(stream_path.read_text()))
    lib_doc = normalize(json.loads(lib_path.read_text()))
    assert stream_doc == lib_doc


def test_sample_truncates_spilled_affects():
    bom = make_bom(8, shared=True)
    assert all(len(list(v.affects)) == 0 for v in bom.vulnerabilities)  # spilled: model is empty
    sample, stats = ib._sample_bom(bom)
    assert all(len(list(v.affects)) <= ib.VEX_SAMPLE_AFFECTS for v in sample.vulnerabilities)
    assert any(len(list(v.affects)) == ib.VEX_SAMPLE_AFFECTS for v in sample.vulnerabilities)
    assert "components" in stats


def test_spill_close_removes_db():
    make_bom(2)
    path = ib._VEX_SPILL["path"]
    assert os.path.exists(path)
    ib._vex_spill_close()
    assert "conn" not in ib._VEX_SPILL and "path" not in ib._VEX_SPILL
    assert not os.path.exists(path)


def test_spill_dir_env_honored(tmp_path, monkeypatch):
    spill_dir = tmp_path / "spill"
    monkeypatch.setenv(ib._VEX_SPILL_DIR_ENV, str(spill_dir))
    make_bom(2)
    assert ib._VEX_SPILL["path"].startswith(str(spill_dir))
    assert spill_dir.is_dir()  # created on demand
    ib._vex_spill_close()
    assert "path" not in ib._VEX_SPILL
    assert list(spill_dir.iterdir()) == []  # the DB file was removed; the dir stays


def test_spill_dir_bad_raises_clear_error(tmp_path, monkeypatch):
    blocker = tmp_path / "afile"
    blocker.write_text("not a directory")
    monkeypatch.setenv(ib._VEX_SPILL_DIR_ENV, str(blocker / "subdir"))
    with pytest.raises(RuntimeError, match="ICS_VEX_SPILL_DIR"):
        make_bom(2)
    assert "conn" not in ib._VEX_SPILL  # nothing half-open after the failure


def test_sigterm_cleans_spill(tmp_path):
    """A scan killed by SIGTERM must not leave its spill DB behind (subprocess: the
    handler dies by default disposition, so pytest itself is never signalled)."""
    package_parent = os.path.dirname(os.path.dirname(ib.__file__))
    path_txt = tmp_path / "recorded-path.txt"
    script = textwrap.dedent(f"""
        import os
        import signal
        import sys

        sys.argv = ["icsbom"]
        sys.path.insert(0, {package_parent!r})
        import icsbom.icsbom as ib

        spill = ib._vex_spill_open()
        with open({str(path_txt)!r}, "w") as f:
            f.write(spill["path"])
        os.kill(os.getpid(), signal.SIGTERM)
        """)
    env = {**os.environ, ib._VEX_SPILL_DIR_ENV: str(tmp_path)}
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=180, env=env)
    recorded = path_txt.read_text()
    assert result.returncode == -signal.SIGTERM  # cleanup ran, then default disposition
    assert not os.path.exists(recorded)


def test_spill_colocated_with_nvd_db(tmp_path):
    nvd_dir = tmp_path / "cache" / "icsbom"
    nvd_dir.mkdir(parents=True)
    make_bom(2, db_path=nvd_dir / "nvd_v4.0.db")
    scratch = nvd_dir / "vex-spill"
    assert ib._VEX_SPILL["path"].startswith(str(scratch))
    assert scratch.is_dir()
    ib._vex_spill_close()
    assert list(scratch.iterdir()) == []  # DB removed; the scratch dir remains


def test_spill_bad_hint_falls_back_to_system_temp(tmp_path, caplog):
    blocker = tmp_path / "afile"
    blocker.write_text("not a directory")
    make_bom(2, db_path=blocker / "nvd.db")  # hint's parent path is unusable
    assert "conn" in ib._VEX_SPILL  # opened anyway, via the fallback
    assert not ib._VEX_SPILL["path"].startswith(str(tmp_path))
    assert "falling back" in caplog.text
    ib._vex_spill_close()


def test_spill_dir_env_wins_over_hint(tmp_path, monkeypatch):
    override = tmp_path / "override"
    monkeypatch.setenv(ib._VEX_SPILL_DIR_ENV, str(override))
    nvd_dir = tmp_path / "cache"
    nvd_dir.mkdir()
    make_bom(2, db_path=nvd_dir / "nvd.db")
    assert ib._VEX_SPILL["path"].startswith(str(override))
    ib._vex_spill_close()


def test_sigterm_chains_to_previous_handler(tmp_path, monkeypatch):
    calls = []

    def previous_handler(signum, frame):
        calls.append(signum)

    # Pretend an embedding service installed its own SIGTERM handler before the first scan.
    monkeypatch.setattr(ib, "_VEX_SPILL_HANDLERS", {signal.SIGTERM: previous_handler})
    make_bom(2)
    path = ib._VEX_SPILL["path"]
    ib._vex_spill_sigterm_handler(signal.SIGTERM, None)
    assert calls == [signal.SIGTERM]  # the embedded handler was consulted
    assert not os.path.exists(path)  # cleanup still happened
    # This test process is still alive: no default-disposition re-raise occurred.


def test_sigterm_respects_ignored_previous(monkeypatch):
    monkeypatch.setattr(ib, "_VEX_SPILL_HANDLERS", {signal.SIGTERM: signal.SIG_IGN})
    make_bom(2)
    path = ib._VEX_SPILL["path"]
    ib._vex_spill_sigterm_handler(signal.SIGTERM, None)
    assert not os.path.exists(path)
    assert signal.getsignal(signal.SIGTERM) is signal.SIG_IGN  # ignore semantics preserved
