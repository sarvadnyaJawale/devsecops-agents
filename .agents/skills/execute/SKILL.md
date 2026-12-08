---
name: execute
description: >-
  Implement a backlog item in an isolated worktree. Covers the full cycle:
  read the order, write tests first, implement, verify, commit. Use for any
  backlog item that requires code changes in the devsecops-agents repo.
schedule: "When backlog items are ready for implementation."
---

# Execute

You are implementing a backlog item. The order's prompt tells you what to build. This skill tells you how.

## Worktree Workflow

Never work on main directly.

```bash
noodle worktree create <order-id>
# ... do the work inside the worktree ...
noodle worktree merge <order-id>
```

## How to Implement

### 1. Understand the task

Read the order prompt. If a plan is linked, read it. Identify which skills and tests are affected.

### 2. Write tests first

This project uses strict TDD. For every new function:

```bash
# Write the test
# Run it — watch it fail
python -m pytest tests/<test_file>.py -v

# Write minimal code to pass
# Run again — watch it pass
python -m pytest tests/<test_file>.py -v

# Run the full suite — no regressions
python -m pytest tests/ -v
```

Tests live in `tests/`. Each skill module has a corresponding `test_<module>.py`. Use synthetic data — no external API calls in tests (except `test_cve_parser.py` which hits public APIs).

### 3. Implement

- Skills go in `skills/<skill_name>/` with an `__init__.py`
- Orchestrators go in `agents/<agent_name>/SKILL.md`
- Prompt templates go in `agents/<agent_name>/prompts/`

Keep functions pure where possible. No hardcoded paths — use relative imports from the repo root.

### 4. Verify

Before committing, all three must pass:

```bash
# Full test suite — 73+ tests, zero failures
python -m pytest tests/ -v

# Imports resolve
python -c "from skills.<module>.<file> import <function>; print('OK')"

# Working tree is clean except your changes
git status
```

### 5. Commit

Use conventional commits:

```
feat: add <what> with <key detail>
fix: <what was broken> — <what fixed it>
```

Stage specific files. Don't `git add -A`. Review `git status` before committing.

## Project Structure

```
skills/           — Python modules (pure functions, no side effects where possible)
agents/           — SKILL.md orchestrators + prompt templates
tests/            — pytest suites, one per skill module
docs/             — design specs
```

## What NOT to Do

- Don't write production code without a failing test first.
- Don't mock unless the dependency requires network or subprocess calls.
- Don't add features beyond what the order asks for.
- Don't modify files outside the scope of the order without justification.
- Don't commit secrets, credentials, or hardcoded absolute paths.
