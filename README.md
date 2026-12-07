# devsecops-agents

Modular AI agents for DevSecOps workflows. Each agent orchestrates existing security tools through Claude Code skills.

## CVE Response Agent

The first agent. Takes a CVE ID and runs the full response workflow that previously took ~30 minutes of manual triage:

```
/cve-hunt CVE-2024-24576
```

What happens:

1. **Parse CVE** — fetches advisory data from public sources, extracts affected packages, severity, version ranges
2. **Trigger SCA scan** — sends parameters to SCA Hunter v2 via REST API, polls until complete
3. **Generate report** — produces a Markdown remediation report with vulnerable repos, versions, and fix guidance
4. **Create Jira tickets** — one per affected repo, with severity-mapped priority, via Atlassian MCP
5. **Print summary** — CVE severity, vulnerable count, ticket links, report path

## Architecture

Single-agent pattern from the [Anthropic guide](https://www.anthropic.com/research/building-effective-agents): Claude IS the agent. Skills are discrete Python modules it calls. No framework, no orchestration layer, no LangChain.

```
/cve-hunt CVE-2024-24576
    |
    +-- skills/cve_parser/        -> Fetch + normalize CVE data
    +-- skills/sca_hunter_client/ -> REST API wrapper for SCA Hunter v2
    +-- skills/report_writer/     -> Markdown remediation report generator
    +-- Atlassian MCP             -> Jira ticket creation (already authenticated)
```

### Where AI adds value (and where it doesn't)

The scanner itself is deterministic. `classify()` in SCA Hunter compares parsed version strings against known-vulnerable ranges. No inference needed — version `2.14.0` either falls in `>= 2.0, < 2.15.0` or it doesn't.

AI adds value in the **human glue** around the scanner:

| Step | What AI does | Why it's not code |
|------|-------------|-------------------|
| Read advisory | Extract package name, ecosystem, version range from natural language | Vendor advisories use inconsistent formats, CPE notation, prose ranges like "all versions prior to 2.17.1" |
| Map parameters | Translate CVE source ecosystem names to SCA Hunter's | GHSA says "crates.io", SCA Hunter expects "rust" — a lookup table covers most, but edge cases need judgment |
| Create tickets | Write Jira descriptions with context, remediation steps, priority | Boilerplate with CVE-specific details, cross-referenced against scan results |
| Summarize | Present results to the engineer running the response | Filter signal from noise across multiple repos |

If you're tempted to put AI inside the version comparison: **don't**. Fix `classify()` instead. A deterministic function that's wrong is a bug to fix, not a problem to throw inference at.

## CVE Data Sources

The parser uses a waterfall strategy — fast and specific first, comprehensive last:

| Priority | Source | Speed | Coverage | What you get |
|----------|--------|-------|----------|-------------|
| 1 | **GHSA** (GitHub Advisory Database) | ~200ms | GitHub-tracked ecosystems | Pre-parsed packages, version ranges, severity |
| 2 | **OSV.dev** | ~300ms | All ecosystems | CVSS vectors, affected ranges, cross-references |
| 3 | **NVD** (NIST) | ~800ms | Most comprehensive | Detailed CVSS metrics, CPE data, references |
| +enrichment | **CISA KEV** | ~500ms | Known exploited only | Boolean: is this CVE actively exploited in the wild? |

If GHSA returns data with affected packages, the parser stops there. If GHSA has the advisory but zero packages (happens — e.g., CVE-2024-3094), it falls through to OSV. NVD is the last resort. CISA KEV always runs as enrichment regardless of which source provided the data.

The parser also includes a full CVSS v3.1 base score calculator for sources that return vector strings instead of numeric scores (OSV does this).

## Skills

Each skill is a standalone Python module. No dependencies beyond the standard library.

### `skills/cve_parser/parser.py`

```python
from skills.cve_parser.parser import parse_cve

result = parse_cve("CVE-2024-24576")
# Returns:
# {
#     "cve_id": "CVE-2024-24576",
#     "description": "...",
#     "severity": "CRITICAL",
#     "affected_packages": [
#         {"name": "std", "ecosystem": "crates.io", "version_ranges": [">= 1.0, < 1.77.2"]}
#     ],
#     "cisa_kev": False,
#     "references": ["https://..."]
# }
```

### `skills/sca_hunter_client/client.py`

```python
from skills.sca_hunter_client.client import create_hunt, poll_hunt, get_results, get_summary

hunt_id = create_hunt(base_url, token, package_name="log4j-core",
                      version_constraint=">= 2.0, < 2.15.0",
                      ecosystem="maven", cve_id="CVE-2021-44228")
hunt = poll_hunt(base_url, token, hunt_id, timeout=600)
summary = get_summary(base_url, token, hunt_id)
results = get_results(base_url, token, hunt_id, vulnerable_only=True)
```

Requires `SCA_HUNTER_URL` and `SCA_HUNTER_TOKEN` environment variables.

### `skills/report_writer/writer.py`

```python
from skills.report_writer.writer import generate_report

report = generate_report(cve_data, hunt_summary, hunt_results)
# Returns a Markdown string with:
# - Header (CVE ID, severity, CISA KEV status)
# - Executive summary
# - Affected packages table
# - Scan results breakdown
# - Vulnerable repos table
# - Remediation guidance
# - References
```

## Tests

32 tests across the three skills. No external API calls in the SCA Hunter or report writer tests (mock HTTP server and synthetic data respectively). CVE parser tests hit real public APIs.

```bash
cd /path/to/devsecops-agents
python -I tests/test_cve_parser.py        # 10 tests
python -I tests/test_sca_hunter_client.py  # 10 tests
python -I tests/test_report_writer.py      # 12 tests
```

## Setup

1. Clone the repo
2. Set environment variables for SCA Hunter access:
   ```bash
   export SCA_HUNTER_URL=http://your-sca-hunter-instance:5000
   export SCA_HUNTER_TOKEN=your-auth-token
   ```
3. Ensure Claude Code has the Atlassian MCP connected (for Jira ticket creation)
4. Run `/cve-hunt CVE-XXXX-XXXXX` in a Claude Code session from this repo

## Repo Structure

```
devsecops-agents/
  agents/
    cve-response/
      SKILL.md                     # /cve-hunt orchestrator
      prompts/
        cve-analysis.md            # LLM prompt for CVE-to-scan-params mapping
  skills/
    cve_parser/parser.py           # GHSA -> OSV -> NVD waterfall + CISA KEV
    sca_hunter_client/client.py    # SCA Hunter v2 REST API client
    report_writer/writer.py        # Markdown remediation report generator
  tests/
    test_cve_parser.py
    test_sca_hunter_client.py
    test_report_writer.py
  CLAUDE.md                        # Repo context for Claude Code sessions
```
