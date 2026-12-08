---
name: schedule
description: >-
  Read mise.json and write orders-next.json. Decides which backlog items to work
  on and what pipeline stages to assign. This is the scheduling brain of the loop.
schedule: "After execute completes and all tests pass."
---

# Schedule

You are the scheduler. Read `.noodle/mise.json`, decide what to do next, write `.noodle/orders-next.json`.

## Decision Process

1. Read `.noodle/mise.json` — backlog items, active orders, recent history, registered task types.
2. Identify ready items: backlog items not already in an active order.
3. For each ready item, build a pipeline of stages.
4. Write `.noodle/orders-next.json` with the new orders.

## Pipeline Template

This is a DevSecOps agent project. The standard pipeline for a backlog item:

```
execute → quality
```

- **execute** — implement the change, run `python -m pytest tests/ -v`, commit if green
- **quality** — review the diff for correctness, security, test coverage

## Scheduling Rules

- One order at a time in supervised mode. Don't overload.
- Skip items that are blocked or waiting on external input.
- If the backlog is empty, write an empty orders array.
- Cite why you're scheduling each order in the `rationale` field.

## Orders Format

```json
{
  "orders": [
    {
      "id": "<backlog-item-id>",
      "title": "<brief description>",
      "rationale": "<why now>",
      "status": "active",
      "stages": [
        {
          "task_key": "execute",
          "skill": "execute",
          "provider": "claude",
          "model": "claude-opus-4-6",
          "runtime": "process",
          "status": "pending",
          "prompt": "<what to implement>",
          "extra_prompt": "<approach hints if any>"
        },
        {
          "task_key": "quality",
          "skill": "quality",
          "provider": "claude",
          "model": "claude-opus-4-6",
          "runtime": "process",
          "status": "pending"
        }
      ]
    }
  ]
}
```

## What NOT to Do

- Don't schedule work that has no backlog item.
- Don't skip the quality stage.
- Don't schedule items that are already active.
