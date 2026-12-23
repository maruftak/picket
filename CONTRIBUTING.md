# Contributing to picket

Thanks for helping. Picket's value is its discipline, so contributions are held
to that bar: the scope and audit guarantees must never regress.

## Ground rules

1. **Authorized use only.** Picket is a defensive/authorized-testing tool. We do
   not accept features whose primary purpose is autonomous exploitation,
   evasion, or testing without consent. When in doubt, open an issue first.
2. **Fail-closed stays fail-closed.** Any change to `scope.py` or the scope gate
   in `recon/` must keep the default "deny unless explicitly allowed" behaviour
   and must ship tests proving it.
3. **The audit chain is append-only.** Don't add an API that rewrites history.

## Dev setup

```bash
git clone https://github.com/maruftak/picket.git
cd picket
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Before you open a PR

```bash
ruff check .
black --check .
bandit -r src/
pytest --cov=src --cov-report=term-missing
```

- Keep coverage at **80%+** (it is higher today — don't drop it).
- Type-annotate every function signature.
- Prefer small, focused modules (< 400 lines) and immutable data.
- One logical change per PR.

## Commit style

Conventional commits: `feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`.

## Where to start

Look for [`good first issue`](https://github.com/maruftak/picket/labels/good%20first%20issue).
Good areas for new contributors:

- additional recon wrappers behind the scope gate (masscan, a safe ping sweep),
- richer report templates / export formats,
- IPv6 scope tests,
- a `picket doctor` command that checks nmap + Ollama availability.
