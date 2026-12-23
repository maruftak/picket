## What this changes

<!-- One or two sentences. -->

## Why

<!-- Link the issue: Closes #NN -->

## Checklist

- [ ] `ruff check .` passes
- [ ] `black --check .` passes
- [ ] `bandit -r src/` clean
- [ ] `pytest` passes, coverage ≥ 80%
- [ ] New/changed behaviour has tests
- [ ] If this touches scope or audit: the fail-closed / append-only guarantees
      still hold and are covered by tests
- [ ] Docs updated if needed
