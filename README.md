# dockeraudit-cli

Zero-dependency **Python** Dockerfile security linter flagging `:latest`/unpinned tags, root `USER`, remote `ADD`, hardcoded `ENV` secrets, and missing `HEALTHCHECK` instructions with CI exit codes.

## Run & Test
```bash
python -m pytest -v
python src/auditor.py path/to/Dockerfile
```

## License
MIT License — Copyright (c) 2026 Sathiyapriya S.
