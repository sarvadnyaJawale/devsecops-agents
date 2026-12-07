"""TDD tests for CVE parser — GHSA → OSV → NVD waterfall with CISA KEV enrichment.

Tests use real, publicly known CVE IDs to verify the parser returns
structured data from industry-standard sources.
"""
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from skills.cve_parser.parser import parse_cve


# --- Test 1: Returns structured dict with required fields ---

def test_parse_cve_returns_required_fields():
    """parse_cve must return a dict with all required top-level fields."""
    result = parse_cve("CVE-2024-24576")
    assert isinstance(result, dict), "parse_cve must return a dict"
    required = {"cve_id", "description", "severity", "affected_packages", "cisa_kev", "references"}
    missing = required - set(result.keys())
    assert not missing, f"Missing required fields: {missing}"


# --- Test 2: CVE ID is echoed back ---

def test_parse_cve_echoes_cve_id():
    """The returned cve_id must match the input."""
    result = parse_cve("CVE-2024-24576")
    assert result["cve_id"] == "CVE-2024-24576"


# --- Test 3: Severity is a recognized level ---

def test_parse_cve_severity_is_valid():
    """Severity must be one of CRITICAL, HIGH, MEDIUM, LOW, or UNKNOWN."""
    result = parse_cve("CVE-2024-24576")
    valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
    assert result["severity"] in valid, f"Got severity '{result['severity']}', expected one of {valid}"


# --- Test 4: CVE-2024-24576 is CRITICAL ---

def test_cve_2024_24576_is_critical():
    """CVE-2024-24576 (Rust std::process::Command injection) is CVSS 10.0 = CRITICAL."""
    result = parse_cve("CVE-2024-24576")
    assert result["severity"] == "CRITICAL", f"Expected CRITICAL, got {result['severity']}"


# --- Test 5: affected_packages is a non-empty list with structured entries ---

def test_affected_packages_structure():
    """Each affected package must have name, ecosystem, and version_ranges."""
    result = parse_cve("CVE-2024-24576")
    pkgs = result["affected_packages"]
    assert isinstance(pkgs, list), "affected_packages must be a list"
    assert len(pkgs) > 0, "CVE-2024-24576 must have at least one affected package"
    for pkg in pkgs:
        assert "name" in pkg, f"Package missing 'name': {pkg}"
        assert "ecosystem" in pkg, f"Package missing 'ecosystem': {pkg}"
        assert "version_ranges" in pkg, f"Package missing 'version_ranges': {pkg}"


# --- Test 6: cisa_kev is a boolean ---

def test_cisa_kev_is_boolean():
    """cisa_kev must be True or False."""
    result = parse_cve("CVE-2024-24576")
    assert isinstance(result["cisa_kev"], bool), f"cisa_kev must be bool, got {type(result['cisa_kev'])}"


# --- Test 7: references is a list ---

def test_references_is_list():
    """references must be a list of URL strings."""
    result = parse_cve("CVE-2024-24576")
    assert isinstance(result["references"], list), "references must be a list"


# --- Test 8: description is non-empty ---

def test_description_is_nonempty():
    """The CVE description must be a non-empty string."""
    result = parse_cve("CVE-2024-24576")
    assert isinstance(result["description"], str), "description must be a string"
    assert len(result["description"]) > 20, "description too short — probably missing"


# --- Test 9: Nonexistent CVE returns graceful error ---

def test_nonexistent_cve_returns_none():
    """A CVE that doesn't exist in any source must return None."""
    result = parse_cve("CVE-9999-99999")
    assert result is None, f"Expected None for nonexistent CVE, got {result}"


# --- Test 10: Waterfall — OSV fallback works for CVEs not in GHSA ---

def test_osv_fallback_for_non_ghsa_cve():
    """CVE-2024-3094 (xz-utils backdoor) should be found via OSV even if not in GHSA."""
    result = parse_cve("CVE-2024-3094")
    assert result is not None, "CVE-2024-3094 (xz backdoor) must be found"
    assert result["severity"] == "CRITICAL", f"xz backdoor is CRITICAL, got {result['severity']}"
    assert len(result["affected_packages"]) > 0, "Must have affected packages"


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
