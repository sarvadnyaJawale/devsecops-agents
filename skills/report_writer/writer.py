"""Report writer — generates structured remediation reports from CVE + scan data."""
from datetime import datetime, timezone


def generate_report(cve_data, hunt_summary, hunt_results):
    """Generate a Markdown remediation report.

    Args:
        cve_data: dict from parse_cve() with cve_id, description, severity,
                  affected_packages, cisa_kev, references
        hunt_summary: dict from get_summary() with total_results, vulnerable_count,
                      by_severity, by_repo
        hunt_results: list of dicts from get_results() with repo_name, file_path,
                      version_found, is_vulnerable, severity
    Returns:
        Formatted Markdown report string.
    """
    sections = [
        _header(cve_data),
        _executive_summary(cve_data, hunt_summary),
        _affected_packages(cve_data),
        _scan_summary(hunt_summary),
        _vulnerable_repos(hunt_results),
        _remediation(cve_data),
        _references(cve_data),
    ]
    return "\n\n".join(sections) + "\n"


def _header(cve_data):
    cve_id = cve_data["cve_id"]
    severity = cve_data["severity"]
    kev = cve_data.get("cisa_kev", False)
    kev_text = "Yes — CISA Known Exploited Vulnerability" if kev else "No — not in CISA KEV catalog"
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (
        f"# {cve_id} — Remediation Report\n\n"
        f"| Field | Value |\n"
        f"|-------|-------|\n"
        f"| **CVE** | {cve_id} |\n"
        f"| **Severity** | {severity} |\n"
        f"| **CISA KEV** | {kev_text} |\n"
        f"| **Generated** | {ts} |"
    )


def _executive_summary(cve_data, hunt_summary):
    desc = cve_data["description"]
    vuln_count = hunt_summary.get("vulnerable_count", 0)
    total = hunt_summary.get("total_results", 0)
    return (
        f"## Executive Summary\n\n"
        f"{desc}\n\n"
        f"SCA Hunter scanned {total} dependency references across the organization's repositories "
        f"and found **{vuln_count} vulnerable** instances requiring remediation."
    )


def _affected_packages(cve_data):
    pkgs = cve_data.get("affected_packages", [])
    if not pkgs:
        return "## Affected Packages\n\nNo affected package data available."
    rows = "| Package | Ecosystem | Affected Versions |\n|---------|-----------|-------------------|\n"
    for pkg in pkgs:
        name = pkg.get("name", "unknown")
        eco = pkg.get("ecosystem", "unknown")
        ranges = ", ".join(pkg.get("version_ranges", []))
        rows += f"| {name} | {eco} | {ranges} |\n"
    return f"## Affected Packages\n\n{rows.rstrip()}"


def _scan_summary(hunt_summary):
    total = hunt_summary.get("total_results", 0)
    vuln = hunt_summary.get("vulnerable_count", 0)
    by_sev = hunt_summary.get("by_severity", {})
    by_repo = hunt_summary.get("by_repo", {})

    sev_lines = ""
    if by_sev:
        for s, c in sorted(by_sev.items(), key=lambda x: x[1], reverse=True):
            sev_lines += f"  - {s}: {c}\n"

    repo_lines = ""
    if by_repo:
        for r, c in sorted(by_repo.items(), key=lambda x: x[1], reverse=True):
            repo_lines += f"  - {r}: {c}\n"

    parts = [
        f"## Scan Results Summary\n",
        f"- **Total references scanned:** {total}",
        f"- **Vulnerable instances:** {vuln}",
    ]
    if sev_lines:
        parts.append(f"- **By severity:**\n{sev_lines.rstrip()}")
    if repo_lines:
        parts.append(f"- **By repository:**\n{repo_lines.rstrip()}")

    return "\n".join(parts)


def _vulnerable_repos(hunt_results):
    vuln_results = [r for r in hunt_results if r.get("is_vulnerable")]
    if not vuln_results:
        return "## Vulnerable Repositories\n\nNo vulnerable repositories found."
    header = "## Vulnerable Repositories\n\n| Repository | File | Version Found | Severity |\n|------------|------|---------------|----------|\n"
    rows = ""
    for r in vuln_results:
        rows += f"| {r['repo_name']} | {r['file_path']} | {r['version_found']} | {r['severity']} |\n"
    return header + rows.rstrip()


def _remediation(cve_data):
    pkgs = cve_data.get("affected_packages", [])
    lines = ["## Remediation Guidance\n"]
    if pkgs:
        for pkg in pkgs:
            name = pkg.get("name", "unknown")
            ranges = pkg.get("version_ranges", [])
            if ranges:
                constraint = ranges[0]
                lines.append(f"- **{name}**: Upgrade to a version outside the affected range ({constraint})")
            else:
                lines.append(f"- **{name}**: Upgrade to the latest patched version")
    else:
        lines.append("- Upgrade affected components to the latest patched version")
    lines.append("")
    lines.append("After upgrading, re-run SCA Hunter to verify remediation.")
    return "\n".join(lines)


def _references(cve_data):
    refs = cve_data.get("references", [])
    if not refs:
        return "## References\n\nNo references available."
    lines = ["## References\n"]
    for ref in refs:
        lines.append(f"- {ref}")
    return "\n".join(lines)
