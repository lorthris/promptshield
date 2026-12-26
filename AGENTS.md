# PromptShield agent rules

Instructions for autonomous AI agents in this repository.

## Component map

- `promptshield/detector.py`: Heuristics, signatures, Shannon entropy, and checksums for secret and PII detection.
- `promptshield/redactor.py`: Deterministic pseudonym substitution and restore mapping.
- `promptshield/guard.py`: Heuristic firewall against prompt injections and jailbreaks.
- `promptshield/clipboard.py`: Clipboard sanitiser for Windows (ctypes) and macOS (Tk); other systems are refused.
- `promptshield/cli.py`: Unified command-line interface and entry points.
- `docs/`: Static web demonstration and documentation served through GitHub Pages.
- `tests/`: Automated unit tests.

## Verification gate

Run all verification commands before you complete any change:

```bash
python -m ruff check .
python -m ruff format --check .
python -m pytest tests/
python -m promptshield.cli scan promptshield/
```

## Security and secrets

- Keep secrets in the self-hosted Vaultwarden collection `promptshield`.
- Follow the `vault-secrets` skill for every login, key and token. Agents own the vault and act in it without asking James.
- In this repository `python -B ~/.claude/tools/vw-run/vw_run.py` takes the account `promptshield` by itself.
- The `gumroad` command has no login of its own. Run it as `python -B ~/.claude/tools/vw-run/vw_run.py --env GUMROAD_ACCESS_TOKEN=gumroad-publisher.access_token -- gumroad <arguments>`.
- Never write credentials, tokens, or private keys to source files, tests, command parameters, or logs.

## Invariants

- Zero telemetry: All heuristics, pattern scans, and masking operations run locally. Do not add network calls or remote telemetry to core modules.
- Language: Use Australian English spelling in code identifiers, docstrings, comments, and documentation.

## Project navigation

Use `docs/project_map/INDEX.md` or open `docs/project_map/index.html` before broad searches.
The authored source is `docs/project_map/project_map_source.json`.

Run `python scripts/project_map.py q <path-or-words>` for ownership and related context.
Use `impact` and `tests` with the same target before a change. Use `brief` for the command card.
Ordinary code edits refresh the live index on the next query.
Update the authored source when components, ownership, workflows or boundaries change.
After an authored-source or included-path change, run
`python scripts/project_map.py build` and `python scripts/project_map.py check`.
The launcher uses the shared engine under `~/.claude/tools/project-map`;
set `PROJECT_MAP_ENGINE` to its `project_map.py` file for a separate installation.
Keep credentials, local state, caches and generated packages out of content queries. The manifest includes metadata for tracked and intended paths. Use the local workspace snapshot to inspect ignored and untracked path metadata.
