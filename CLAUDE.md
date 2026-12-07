# devsecops-agents

Modular AI agents for DevSecOps workflows at Air Arabia.

## Architecture

Single-agent pattern: Claude IS the agent. Each agent orchestrates existing tools via skills.

```
/cve-hunt CVE-2024-24576
    │
    ├── skills/cve_parser/     → Fetch CVE data (GHSA → OSV → NVD + CISA KEV)
    ├── skills/sca_hunter_client/ → Trigger SCA Hunter v2 scan via REST API
    └── skills/report_writer/  → Generate Markdown remediation report
```

## Running Tests

```bash
cd /home/sarvadnya-jawle/Desktop/devsecops-agents
python -I tests/test_cve_parser.py
python -I tests/test_sca_hunter_client.py
python -I tests/test_report_writer.py
```

## Security Rules

- Never expose internal Air Arabia infrastructure details, IPs, or credentials
- SCA Hunter auth tokens must come from environment variables, never hardcoded
- CVE data is fetched from public APIs only (GHSA, OSV, NVD, CISA KEV)
- Jira tickets created via Atlassian MCP (already authenticated in Claude Code sessions)
