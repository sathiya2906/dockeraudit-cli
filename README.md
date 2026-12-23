# dockeraudit-cli

A zero-dependency **Python** Dockerfile CIS-style security linter that inspects container build files for supply-chain and runtime anti-patterns, outputs structured JSON findings, and returns CI-friendly exit codes.

## Problem & Motivation
Common Dockerfile mistakes—unpinned `:latest` images, running containers as `root`, baking credentials into `ENV`, or omitting `HEALTHCHECK`—silently weaken production security. `dockeraudit-cli` catches these early in CI before images are built.

## Audit Flowchart
```mermaid
flowchart TD
  A["Input Dockerfile"] --> B["Line-by-Line Rule Engine"]
  B --> C["DA001/DA002: :latest or Unpinned Tag (HIGH)"]
  B --> D["DA003/DA006: Root or Missing USER (HIGH/MED)"]
  B --> E["DA004: Remote URL in ADD (MEDIUM)"]
  B --> F["DA005: Secret Pattern in ENV (CRITICAL)"]
  B --> G["DA007: Missing HEALTHCHECK (LOW)"]
  C & D & E & F & G --> H["Emit JSON Findings Report"]
  H --> I{"Any HIGH or CRITICAL?"}
  I -->|Yes| J["Exit 1 (Block CI)"]
  I -->|No| K["Exit 0 (Pass)"]
```

## Run & Test
```bash
python -m pytest -v
python src/auditor.py path/to/Dockerfile
```

## License
MIT License — Copyright (c) 2026 Sathiyapriya S.
