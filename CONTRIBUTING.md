# Contributing

Keep contributions secret-safe and reproducible.

- Do not commit `.jafanda/`, localKeys, Tuya tokens, MQTT credentials, APKs, decoded APK output, packet captures, or private device identifiers.
- Use placeholders in docs and tests unless a value is already public and non-sensitive.
- Run `uv run ruff check .`, `uv run ruff format --check .`, `uv run ty check`, and `uv run pytest` before opening a pull request.
- Use Conventional Commit messages such as `fix: handle empty DPS response` or `docs: clarify localKey validation`.
