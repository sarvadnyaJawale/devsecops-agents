"""CVE parser — GHSA → OSV → NVD waterfall with CISA KEV enrichment.

Takes a CVE ID, tries data sources in priority order, returns structured data.
"""
import json
import math
import urllib.request
import urllib.error


def _fetch_json(url, headers=None, method="GET", timeout=15):
    """Fetch JSON from a URL. Returns parsed dict/list or None on error."""
    req = urllib.request.Request(url, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except (urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError, TimeoutError):
        return None


def _extract_cvss_base_score(vector_or_score):
    """Extract numeric base score from a CVSS vector string or plain number.

    Handles 'CVSS:3.1/AV:N/...' vectors by computing from impact/exploitability,
    and plain '9.8' strings.
    """
    if not vector_or_score:
        return None
    s = str(vector_or_score).strip()
    try:
        return float(s)
    except ValueError:
        pass
    if not s.startswith("CVSS:"):
        return None
    metrics = {}
    for part in s.split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v
    iss_weights = {
        "C": {"H": 0.56, "L": 0.22, "N": 0.0},
        "I": {"H": 0.56, "L": 0.22, "N": 0.0},
        "A": {"H": 0.56, "L": 0.22, "N": 0.0},
    }
    try:
        c = iss_weights["C"].get(metrics.get("C", "N"), 0.0)
        i = iss_weights["I"].get(metrics.get("I", "N"), 0.0)
        a = iss_weights["A"].get(metrics.get("A", "N"), 0.0)
        iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
        av_w = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
        ac_w = {"L": 0.77, "H": 0.44}
        pr_w_u = {"N": 0.85, "L": 0.62, "H": 0.27}
        pr_w_c = {"N": 0.85, "L": 0.68, "H": 0.50}
        ui_w = {"N": 0.85, "R": 0.62}
        scope_changed = metrics.get("S") == "C"
        pr_weights = pr_w_c if scope_changed else pr_w_u
        exploit = (8.22
                   * av_w.get(metrics.get("AV", "N"), 0.85)
                   * ac_w.get(metrics.get("AC", "L"), 0.77)
                   * pr_weights.get(metrics.get("PR", "N"), 0.85)
                   * ui_w.get(metrics.get("UI", "N"), 0.85))
        if iss <= 0:
            return 0.0
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
            base = min(1.08 * (impact + exploit), 10.0)
        else:
            impact = 6.42 * iss
            base = min(impact + exploit, 10.0)
        return math.ceil(base * 10) / 10
    except (KeyError, ValueError, TypeError):
        return None


def _cvss_to_severity(score):
    """Map CVSS score to severity label."""
    if score is None:
        return "UNKNOWN"
    score = float(score)
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score >= 0.1:
        return "LOW"
    return "UNKNOWN"


def _try_ghsa(cve_id):
    """Try GitHub Advisory Database (GHSA). Returns structured dict or None."""
    url = f"https://api.github.com/advisories?cve_id={cve_id}"
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    data = _fetch_json(url, headers=headers)
    if not data or not isinstance(data, list) or len(data) == 0:
        return None

    advisory = data[0]
    severity_str = (advisory.get("severity") or "").upper()
    if severity_str not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        cvss_score = None
        cvss = advisory.get("cvss")
        if cvss:
            cvss_score = cvss.get("score")
        severity_str = _cvss_to_severity(cvss_score)

    packages = []
    for vuln in advisory.get("vulnerabilities", []):
        pkg_info = vuln.get("package", {})
        ranges = []
        vr = vuln.get("vulnerable_version_range")
        if vr:
            ranges.append(vr)
        packages.append({
            "name": pkg_info.get("name", "unknown"),
            "ecosystem": pkg_info.get("ecosystem", "unknown"),
            "version_ranges": ranges,
        })

    references = []
    for ref in advisory.get("references", []):
        if isinstance(ref, str):
            references.append(ref)
        elif isinstance(ref, dict) and ref.get("url"):
            references.append(ref["url"])
    html_url = advisory.get("html_url")
    if html_url:
        references.insert(0, html_url)

    result = {
        "cve_id": cve_id,
        "description": advisory.get("description") or advisory.get("summary") or "",
        "severity": severity_str,
        "affected_packages": packages,
        "references": references,
        "source": "ghsa",
    }
    if not packages:
        return None
    return result


def _try_osv(cve_id):
    """Try OSV.dev API. Returns structured dict or None."""
    url = f"https://api.osv.dev/v1/vulns/{cve_id}"
    data = _fetch_json(url)
    if not data or "id" not in data:
        return None

    severity_str = "UNKNOWN"
    for sev in data.get("severity", []):
        score_str = sev.get("score", "")
        if score_str:
            numeric_score = _extract_cvss_base_score(score_str)
            if numeric_score is not None:
                severity_str = _cvss_to_severity(numeric_score)
                break

    if severity_str == "UNKNOWN":
        db_severity = data.get("database_specific", {}).get("severity")
        if db_severity and db_severity.upper() in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            severity_str = db_severity.upper()

    packages = []
    for affected in data.get("affected", []):
        pkg = affected.get("package") or {}
        pkg_name = pkg.get("name", "")
        pkg_ecosystem = pkg.get("ecosystem", "")
        ranges = []
        for r in affected.get("ranges", []):
            events = r.get("events", [])
            introduced = None
            fixed = None
            last_affected = None
            for ev in events:
                if "introduced" in ev:
                    introduced = ev["introduced"]
                if "fixed" in ev:
                    fixed = ev["fixed"]
                if "last_affected" in ev:
                    last_affected = ev["last_affected"]
            db_specific = r.get("database_specific", {})
            extracted = db_specific.get("extracted_events", [])
            for item in extracted:
                if isinstance(item, dict) and "range" in item:
                    for rev in item["range"]:
                        if "introduced" in rev and not introduced:
                            introduced = rev["introduced"]
                        if "fixed" in rev and not fixed:
                            fixed = rev["fixed"]
                        if "last_affected" in rev and not last_affected:
                            last_affected = rev["last_affected"]
            if introduced is not None and fixed is not None:
                ranges.append(f">= {introduced}, < {fixed}")
            elif introduced is not None and last_affected is not None:
                ranges.append(f">= {introduced}, <= {last_affected}")
            elif introduced is not None:
                ranges.append(f">= {introduced}")
            if not pkg_name and r.get("repo"):
                repo_url = r["repo"]
                pkg_name = repo_url.rstrip("/").split("/")[-1]
                pkg_ecosystem = "GIT"
        if not pkg_name:
            pkg_name = "unknown"
        if not pkg_ecosystem:
            pkg_ecosystem = "unknown"
        packages.append({
            "name": pkg_name,
            "ecosystem": pkg_ecosystem,
            "version_ranges": ranges,
        })

    references = []
    for ref in data.get("references", []):
        if isinstance(ref, dict) and ref.get("url"):
            references.append(ref["url"])

    return {
        "cve_id": cve_id,
        "description": data.get("summary") or data.get("details", "")[:500] or "",
        "severity": severity_str,
        "affected_packages": packages,
        "references": references,
        "source": "osv",
    }


def _try_nvd(cve_id):
    """Try NVD (NIST) API v2.0. Returns structured dict or None."""
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    data = _fetch_json(url, timeout=20)
    if not data:
        return None

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None

    cve_data = vulns[0].get("cve", {})
    desc_list = cve_data.get("descriptions", [])
    description = ""
    for d in desc_list:
        if d.get("lang") == "en":
            description = d.get("value", "")
            break

    severity_str = "UNKNOWN"
    metrics = cve_data.get("metrics", {})
    for metric_key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        metric_list = metrics.get(metric_key, [])
        if metric_list:
            cvss_data = metric_list[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            if score is not None:
                severity_str = _cvss_to_severity(score)
                break

    references = []
    for ref in cve_data.get("references", []):
        if ref.get("url"):
            references.append(ref["url"])

    return {
        "cve_id": cve_id,
        "description": description,
        "severity": severity_str,
        "affected_packages": [],
        "references": references,
        "source": "nvd",
    }


def _check_cisa_kev(cve_id):
    """Check if CVE is in CISA Known Exploited Vulnerabilities catalog."""
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    data = _fetch_json(url, timeout=20)
    if not data:
        return False
    for vuln in data.get("vulnerabilities", []):
        if vuln.get("cveID") == cve_id:
            return True
    return False


def parse_cve(cve_id):
    """Parse a CVE ID through GHSA → OSV → NVD waterfall, enrich with CISA KEV.

    Returns a structured dict or None if the CVE is not found in any source.
    """
    result = _try_ghsa(cve_id)
    if not result:
        result = _try_osv(cve_id)
    if not result:
        result = _try_nvd(cve_id)
    if not result:
        return None

    result["cisa_kev"] = _check_cisa_kev(cve_id)
    result.pop("source", None)
    return result
