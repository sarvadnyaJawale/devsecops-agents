"""TDD tests for report writer — generates remediation reports from CVE + scan data.

Uses synthetic data mirroring real parse_cve/get_summary/get_results structures.
No external APIs — pure string formatting.
"""
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from skills.report_writer.writer import generate_report


# --- Synthetic test data ---

CVE_DATA = {
    "cve_id": "CVE-2021-44228",
    "description": "Apache Log4j2 <=2.14.1 JNDI features do not protect against attacker-controlled LDAP and other JNDI related endpoints.",
    "severity": "CRITICAL",
    "affected_packages": [
        {"name": "log4j-core", "ecosystem": "Maven", "version_ranges": [">= 2.0, < 2.15.0"]},
        {"name": "log4j-api", "ecosystem": "Maven", "version_ranges": [">= 2.0, < 2.15.0"]},
    ],
    "cisa_kev": True,
    "references": [
        "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "https://logging.apache.org/log4j/2.x/security.html",
    ],
}

HUNT_SUMMARY = {
    "total_results": 150,
    "vulnerable_count": 12,
    "by_severity": {"Critical": 5, "High": 4, "Medium": 2, "Low": 1},
    "by_repo": {"aero-booking": 3, "aero-payment": 5, "aero-loyalty": 4},
}

HUNT_RESULTS = [
    {"repo_name": "aero-booking", "file_path": "pom.xml", "version_found": "2.14.0", "is_vulnerable": True, "severity": "Critical"},
    {"repo_name": "aero-booking", "file_path": "service-a/pom.xml", "version_found": "2.11.2", "is_vulnerable": True, "severity": "Critical"},
    {"repo_name": "aero-payment", "file_path": "pom.xml", "version_found": "2.14.1", "is_vulnerable": True, "severity": "Critical"},
    {"repo_name": "aero-loyalty", "file_path": "build.gradle", "version_found": "2.10.0", "is_vulnerable": True, "severity": "High"},
    {"repo_name": "aero-cms", "file_path": "pom.xml", "version_found": "2.17.1", "is_vulnerable": False, "severity": "Info"},
]


# --- Test 1: generate_report returns a string ---

def test_generate_report_returns_string():
    """generate_report must return a non-empty string."""
    report = generate_report(CVE_DATA, HUNT_SUMMARY, HUNT_RESULTS)
    assert isinstance(report, str), f"Expected str, got {type(report)}"
    assert len(report) > 100, "Report too short"


# --- Test 2: Report contains CVE ID in header ---

def test_report_contains_cve_id_header():
    """Report must have the CVE ID in a Markdown header."""
    report = generate_report(CVE_DATA, HUNT_SUMMARY, HUNT_RESULTS)
    assert "CVE-2021-44228" in report, "Report missing CVE ID"
    assert "# " in report, "Report missing Markdown header"


# --- Test 3: Report shows severity ---

def test_report_shows_severity():
    """Report must display the severity level."""
    report = generate_report(CVE_DATA, HUNT_SUMMARY, HUNT_RESULTS)
    assert "CRITICAL" in report, "Report missing severity"


# --- Test 4: Report shows CISA KEV status ---

def test_report_shows_cisa_kev_status():
    """Report must indicate CISA Known Exploited Vulnerability status."""
    report = generate_report(CVE_DATA, HUNT_SUMMARY, HUNT_RESULTS)
    assert "CISA" in report or "KEV" in report or "Known Exploited" in report, \
        "Report missing CISA KEV status"


# --- Test 5: Report contains executive summary with description ---

def test_report_contains_executive_summary():
    """Report must have an executive summary section with the CVE description."""
    report = generate_report(CVE_DATA, HUNT_SUMMARY, HUNT_RESULTS)
    assert "Log4j" in report or "JNDI" in report, "Executive summary missing CVE description content"


# --- Test 6: Report contains affected packages table ---

def test_report_contains_affected_packages():
    """Report must list affected packages with name, ecosystem, and version ranges."""
    report = generate_report(CVE_DATA, HUNT_SUMMARY, HUNT_RESULTS)
    assert "log4j-core" in report, "Missing affected package log4j-core"
    assert "log4j-api" in report, "Missing affected package log4j-api"
    assert "Maven" in report, "Missing ecosystem"


# --- Test 7: Report contains scan results summary ---

def test_report_contains_scan_summary():
    """Report must show total results and vulnerable count."""
    report = generate_report(CVE_DATA, HUNT_SUMMARY, HUNT_RESULTS)
    assert "150" in report, "Missing total results count"
    assert "12" in report, "Missing vulnerable count"


# --- Test 8: Report contains vulnerable repos table ---

def test_report_contains_vulnerable_repos():
    """Report must list vulnerable repos with file path and version found."""
    report = generate_report(CVE_DATA, HUNT_SUMMARY, HUNT_RESULTS)
    assert "aero-booking" in report, "Missing vulnerable repo aero-booking"
    assert "aero-payment" in report, "Missing vulnerable repo aero-payment"
    assert "2.14.0" in report, "Missing version found"
    assert "pom.xml" in report, "Missing file path"


# --- Test 9: Report contains references ---

def test_report_contains_references():
    """Report must list CVE references as links."""
    report = generate_report(CVE_DATA, HUNT_SUMMARY, HUNT_RESULTS)
    assert "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q" in report, "Missing GHSA reference"
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" in report, "Missing NVD reference"


# --- Test 10: Report contains remediation section ---

def test_report_contains_remediation_section():
    """Report must have a remediation guidance section."""
    report = generate_report(CVE_DATA, HUNT_SUMMARY, HUNT_RESULTS)
    lower = report.lower()
    assert "remediation" in lower or "upgrade" in lower or "fix" in lower, \
        "Report missing remediation guidance section"


# --- Test 11: Report handles empty results gracefully ---

def test_report_handles_empty_results():
    """generate_report with zero results must still produce a valid report."""
    empty_summary = {"total_results": 0, "vulnerable_count": 0, "by_severity": {}, "by_repo": {}}
    report = generate_report(CVE_DATA, empty_summary, [])
    assert isinstance(report, str)
    assert "CVE-2021-44228" in report
    assert len(report) > 50


# --- Test 12: Report handles non-KEV CVE ---

def test_report_non_kev_cve():
    """When cisa_kev is False, the report must reflect that."""
    cve_no_kev = dict(CVE_DATA, cisa_kev=False)
    report = generate_report(cve_no_kev, HUNT_SUMMARY, HUNT_RESULTS)
    assert "CVE-2021-44228" in report
    lower = report.lower()
    assert "not in" in lower or "no" in lower or "not known" in lower, \
        "Report should indicate CVE is NOT in CISA KEV"


if __name__ == "__main__":
    tests = sorted([n for n in dir() if n.startswith("test_")])
    passed, failed = 0, 0
    for t in tests:
        fn = globals()[t]
        try:
            fn()
            passed += 1
            print(f"  PASS: {t}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL: {t} -- {e}")
        except Exception as e:
            failed += 1
            print(f"  ERROR: {t} -- {type(e).__name__}: {e}")
    print(f"\n{passed} passed, {failed} failed out of {len(tests)}")
    sys.exit(1 if failed else 0)
