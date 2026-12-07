# devsecops-agents

Modular AI agents for DevSecOps workflows. Each agent orchestrates existing security tools through Claude Code skills.

## Quick Start

```bash
git clone https://github.com/sarvadnyaJawale/devsecops-agents.git
cd devsecops-agents
```

Set environment variables:

```bash
# For /cve-hunt (SCA scanning + Jira tickets)
export SCA_HUNTER_URL=http://your-sca-hunter-instance:5000
export SCA_HUNTER_TOKEN=your-auth-token

# For /cve-exploit (exploitation demos on staging)
export EXPLOIT_ALLOWED_NAMESPACES=staging-security-lab,staging-test
export KUBECONFIG=~/.kube/config
```

Connect the Atlassian MCP in Claude Code (for Jira ticket creation). Then run either agent from a Claude Code session inside this repo.

---

## Agent 1: `/cve-hunt` — CVE Response

Takes a CVE ID, runs the full triage-to-ticket workflow that previously took ~30 minutes of manual work.

```
/cve-hunt CVE-2024-24576
```

What happens:

1. **Parse CVE** — fetches advisory data from GHSA → OSV → NVD (waterfall), enriches with CISA KEV
2. **Trigger SCA scan** — sends package/version/ecosystem to SCA Hunter v2, polls until complete
3. **Generate report** — Markdown remediation report with vulnerable repos, versions, fix guidance
4. **Create Jira tickets** — one per affected repo, severity-mapped priority, via Atlassian MCP
5. **Print summary** — severity, vulnerable count, ticket links, report path

### Skills used

| Skill | Module | What it does |
|-------|--------|-------------|
| CVE Parser | `skills/cve_parser/parser.py` | GHSA → OSV → NVD waterfall + CISA KEV enrichment + CVSS v3.1 calculator |
| SCA Hunter Client | `skills/sca_hunter_client/client.py` | REST API wrapper: create hunt, poll status, fetch results |
| Report Writer | `skills/report_writer/writer.py` | Markdown report: header, executive summary, repos table, remediation |

---

## Agent 2: `/cve-exploit` — Exploitation Demo

Takes a CVE ID and demonstrates real-world exploitation against staging workloads. Built for security awareness — show your team exactly how a vulnerability gets exploited.

```
/cve-exploit CVE-2021-44228
/cve-exploit CVE-2024-21626 --live --namespace staging-app
/cve-exploit CVE-2024-24576 --demo
```

Flags:

- `--live` — target an existing staging pod instead of a throwaway container (extra confirmation required)
- `--namespace <name>` — override default namespace (must be in allowlist)
- `--demo` — step-by-step explanations at each stage, built for training sessions

What happens:

1. **Parse CVE** — same parser as `/cve-hunt`, shared skill
2. **Map exploit** — matches CVE description to vulnerability class → Claude-Red methodology
3. **Load Claude-Red methodology** — reads the matching offensive skill from [Claude-Red](https://github.com/SnailSploit/Claude-Red) for exploit steps
4. **Safety gate** — namespace allowlist check, production blocklist, full exploit plan shown, explicit user confirmation required
5. **Execute exploit** — spins up throwaway pod (or targets live pod with `--live`), runs exploit steps via kubectl, auto-cleans up
6. **Generate report + recording** — Markdown report with attack chain + asciinema `.cast` terminal recording
7. **Print summary** — what the exploit achieved, paths to artifacts

### Safety model

Three layers, all enforced before any exploit runs:

1. **Environment allowlist** — `EXPLOIT_ALLOWED_NAMESPACES` env var must list the target namespace
2. **Hardcoded blocklist** — `production`, `prod`, `default`, `kube-system`, `kube-public` are always blocked, regardless of env var
3. **User confirmation** — full exploit plan shown before execution; `--live` mode requires a second confirmation

### Vulnerability class mapping

The exploit mapper matches CVE descriptions to 8 vulnerability classes, each linked to a Claude-Red offensive skill:

| Class | Claude-Red Skill | Example CVE pattern |
|-------|-----------------|-------------------|
| deserialization | `offensive-deserialization` | JNDI, RMI, Java deserialization |
| rce | `offensive-rce` | Remote code execution, command injection |
| ssrf | `offensive-ssrf` | Server-side request forgery |
| sqli | `offensive-sqli` | SQL injection |
| path_traversal | `offensive-path-traversal`* | Directory traversal, path manipulation |
| prototype_pollution | `offensive-prototype-pollution`* | Prototype pollution (npm) |
| container_escape | `offensive-container-escape` | Container breakout, runc |
| k8s_attack | `offensive-k8s-attacks` | Kubernetes RBAC, API server |

*These skills don't exist in Claude-Red yet — the agent falls back to CVE advisory data and public PoC references.

### Skills used

| Skill | Module | What it does |
|-------|--------|-------------|
| CVE Parser | `skills/cve_parser/parser.py` | Shared with `/cve-hunt` — same waterfall + CISA KEV |
| Exploit Mapper | `skills/exploit_mapper/mapper.py` | CVE description → vuln class → Claude-Red skill + container config |
| Exploit Runner | `skills/exploit_runner/runner.py` | Namespace safety checks, kubectl pod lifecycle, exploit execution |
| Exploit Reporter | `skills/exploit_reporter/reporter.py` | Markdown report + asciinema v2 terminal recording |

---

## Architecture

Single-agent pattern from the [Anthropic guide](https://www.anthropic.com/research/building-effective-agents): Claude IS the agent. Skills are discrete Python modules it calls. No framework, no orchestration layer, no LangChain.

```
/cve-hunt CVE-2024-24576             /cve-exploit CVE-2021-44228
    |                                     |
    +-- skills/cve_parser/  <─────────────+  (shared)
    +-- skills/sca_hunter_client/         +-- skills/exploit_mapper/
    +-- skills/report_writer/             +-- skills/exploit_runner/
    +-- Atlassian MCP (Jira)              +-- skills/exploit_reporter/
```

### Where AI adds value (and where it doesn't)

The scanners and version comparisons are deterministic. `classify()` in SCA Hunter compares parsed version strings against known-vulnerable ranges. No inference needed.

AI adds value in the **human glue** around the tools:

| Step | What AI does | Why it's not code |
|------|-------------|-------------------|
| Read advisory | Extract package name, ecosystem, version range from natural language | Vendor advisories use inconsistent formats, CPE notation, prose ranges |
| Map parameters | Translate CVE source ecosystem names to tool-specific names | Edge cases need judgment beyond a lookup table |
| Map exploit | Match CVE description patterns to vulnerability classes | Keyword overlap between classes requires context |
| Create tickets | Write Jira descriptions with CVE-specific context and remediation | Boilerplate with cross-referenced scan results |
| Explain exploit | Narrate what each exploit step achieved in `--demo` mode | Technical context varies per CVE |

If you're tempted to put AI inside the version comparison: **don't**. Fix `classify()` instead.

## CVE Data Sources

The parser uses a waterfall strategy — fast and specific first, comprehensive last:

| Priority | Source | Speed | Coverage | What you get |
|----------|--------|-------|----------|-------------|
| 1 | **GHSA** (GitHub Advisory Database) | ~200ms | GitHub-tracked ecosystems | Pre-parsed packages, version ranges, severity |
| 2 | **OSV.dev** | ~300ms | All ecosystems | CVSS vectors, affected ranges, cross-references |
| 3 | **NVD** (NIST) | ~800ms | Most comprehensive | Detailed CVSS metrics, CPE data, references |
| +enrichment | **CISA KEV** | ~500ms | Known exploited only | Boolean: is this CVE actively exploited in the wild? |

If GHSA returns data with affected packages, the parser stops. If GHSA has the advisory but zero packages (e.g., CVE-2024-3094), it falls through to OSV. NVD is the last resort. CISA KEV always runs as enrichment.

The parser includes a full CVSS v3.1 base score calculator for sources returning vector strings instead of numeric scores.

## Tests

73 tests across 6 skills. No external API calls in SCA Hunter, report writer, exploit mapper, exploit runner, or exploit reporter tests. CVE parser tests hit real public APIs.

```bash
# Run everything
python -m pytest tests/ -v

# Per agent
python -m pytest tests/test_cve_parser.py tests/test_sca_hunter_client.py tests/test_report_writer.py     # /cve-hunt (32)
python -m pytest tests/test_exploit_mapper.py tests/test_exploit_runner.py tests/test_exploit_reporter.py  # /cve-exploit (41)
```

## Repo Structure

```
devsecops-agents/
  agents/
    cve-response/
      SKILL.md                     # /cve-hunt orchestrator
      prompts/
        cve-analysis.md            # LLM prompt for CVE-to-scan-params mapping
    cve-exploit-demo/
      SKILL.md                     # /cve-exploit orchestrator
      prompts/
        exploit-mapping.md         # LLM prompt for CVE-to-exploit mapping
  skills/
    cve_parser/parser.py           # GHSA -> OSV -> NVD waterfall + CISA KEV
    sca_hunter_client/client.py    # SCA Hunter v2 REST API client
    report_writer/writer.py        # Markdown remediation report generator
    exploit_mapper/mapper.py       # CVE -> vuln class -> Claude-Red skill mapping
    exploit_runner/runner.py       # Namespace safety + kubectl pod lifecycle
    exploit_reporter/reporter.py   # Markdown report + asciinema recording
  tests/
    test_cve_parser.py             # 10 tests
    test_sca_hunter_client.py      # 10 tests
    test_report_writer.py          # 12 tests
    test_exploit_mapper.py         # 15 tests
    test_exploit_runner.py         # 12 tests
    test_exploit_reporter.py       # 14 tests
  docs/
    superpowers/specs/
      2026-12-07-cve-exploit-demo-design.md  # /cve-exploit design spec
  CLAUDE.md                        # Repo context for Claude Code sessions
```
