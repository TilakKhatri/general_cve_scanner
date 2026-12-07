import json
from datetime import date, timedelta
from pathlib import Path

import pytest

import scanner
from cve_checker import CVEChecker, cvss3_score

FIXTURES = Path(__file__).parent / "fixtures"


# ---------- offline tests ----------

def test_cvss3_known_vectors():
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L") == 5.5
    assert cvss3_score("garbage") is None


def test_severity_level_mapping():
    c = CVEChecker()
    assert c._get_severity_level({"database_specific": {"severity": "MODERATE"}}) == "MEDIUM"
    assert c._get_severity_level({"severity": [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}) == "CRITICAL"
    assert c._get_severity_level({}) == "UNKNOWN"


def test_discover_dependencies():
    deps = scanner.discover_dependencies(FIXTURES / "vulnerable")
    found = {(d["ecosystem"], d["name"], d["version"]) for d in deps}
    assert ("PyPI", "requests", "2.19.0") in found
    assert ("npm", "lodash", "4.17.15") in found
    assert ("Go", "golang.org/x/text", "0.3.0") in found


def test_waivers(tmp_path):
    f = tmp_path / "w.json"
    f.write_text(json.dumps([
        {"id": "CVE-1", "reason": "ok", "expires": (date.today() + timedelta(days=5)).isoformat()},
        {"id": "CVE-2", "reason": "old", "expires": (date.today() - timedelta(days=1)).isoformat()},
    ]))
    waivers = scanner.load_waivers(str(f))
    assert scanner.is_waived({"id": "GHSA-x", "aliases": ["CVE-1"]}, waivers)
    assert not scanner.is_waived({"id": "CVE-2"}, waivers)


def _fake_vuln(level):
    return {"id": "X-1", "aliases": [], "package": "p", "current_version": "1", "fixed_versions": [],
            "severity": "", "severity_level": level, "summary": "s", "details": "", "references": []}


@pytest.mark.parametrize("fail_on,level,expected", [
    ("high", "CRITICAL", 1), ("high", "MEDIUM", 0), ("critical", "HIGH", 0), ("none", "CRITICAL", 0),
    ("high", "UNKNOWN", 1),
])
def test_exit_codes(monkeypatch, tmp_path, fail_on, level, expected):
    (tmp_path / "requirements.txt").write_text("foo==1.0\n")
    monkeypatch.setattr(CVEChecker, "check_package", lambda self, pkg: [_fake_vuln(level)])
    assert scanner.main(["--path", str(tmp_path), "--fail-on", fail_on, "--output", str(tmp_path / "r.md")]) == expected


def test_lookup_failure_returns_2(tmp_path):
    (tmp_path / "requirements.txt").write_text("foo==1.0\n")
    code = scanner.main(["--path", str(tmp_path), "--osv-url", "http://127.0.0.1:9/x", "--timeout", "1"])
    assert code == 2


# ---------- live tests: py -m pytest tests --live ----------

@pytest.mark.live
def test_live_vulnerable_fixture_fails(tmp_path):
    out = tmp_path / "r.json"
    code = scanner.main(["--path", str(FIXTURES / "vulnerable"), "--format", "json", "--output", str(out)])
    assert code == 1
    data = json.loads(out.read_text())
    assert {v["package"] for v in data} >= {"requests", "django", "lodash"}


@pytest.mark.live
def test_live_sarif_output(tmp_path):
    out = tmp_path / "r.sarif"
    scanner.main(["--path", str(FIXTURES / "vulnerable"), "--format", "sarif", "--fail-on", "none", "--output", str(out)])
    sarif = json.loads(out.read_text())
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]


@pytest.mark.live
def test_live_known_cve_and_waiver(tmp_path):
    vulns = CVEChecker().check_package({"name": "python-a2a", "version": "0.5.5", "ecosystem": "PyPI"})
    assert any("CVE-2025-6167" in v["aliases"] for v in vulns)

    (tmp_path / "requirements.txt").write_text("python-a2a==0.5.5\n")
    w = tmp_path / "w.json"
    w.write_text(json.dumps([{"id": "CVE-2025-6167"}]))
    out = tmp_path / "r.json"
    scanner.main(["--path", str(tmp_path), "--format", "json", "--fail-on", "none",
                  "--waivers", str(w), "--output", str(out)])
    assert not any(v["id"] == "GHSA-rp38-pj7h-r8q2" for v in json.loads(out.read_text()))
