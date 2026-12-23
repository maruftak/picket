# picket

**A scope-locked, audit-first pentest drop box with offline AI reporting.**

Picket runs on a small box (built for a Raspberry Pi 5) that you plug into a
network you are **authorized** to test. It is deliberately **not** an autonomous
attacker. It does three things that are easy to get wrong by hand, and does them
strictly:

1. **Fail-closed scope enforcement** — every target is checked against an
   explicit allow-list *before* it is touched. One out-of-scope host aborts the
   run. There is no "scan everything and sort it out later."
2. **Tamper-evident audit log** — every action is appended to a SHA-256 hash
   chain. Altering, deleting, or reordering any entry breaks the chain, and
   `picket verify` finds the break.
3. **Offline reporting** — a small local model (via [Ollama](https://ollama.com),
   e.g. `qwen2.5:1.5b`) drafts the report narrative on the box. The model host
   must be loopback; findings never leave the device.

Recon itself is standard, deterministic tooling (`nmap`). The AI only *describes*
findings — it never proposes or runs attacks. Small models are not trustworthy
attack planners, so picket does not pretend otherwise.

> ⚠️ **Authorized testing only.** Picket is for networks you own or have written
> permission to test. The `authorization` field in every scope is mandatory and
> is stamped into every report and audit entry. See [SECURITY.md](SECURITY.md).

## Why it exists

Commercial autonomous pentest platforms (NodeZero, Pentera, RidgeBot) and
open-source AI assistants (PentestGPT) already cover "AI finds the attack path."
Picket does not compete there. Its wedge is the unglamorous, genuinely useful
part those tools under-serve: **provable scope discipline, a defensible evidence
trail, and fully offline operation.**

## Install

```bash
git clone https://github.com/maruftak/picket.git
cd picket
pip install -e ".[dev]"      # or: pip install -e .
```

Requires Python ≥ 3.10, `nmap` for scanning, and (for reporting) Ollama with a
pulled model:

```bash
ollama pull qwen2.5:1.5b
```

## Quick start

```bash
# 1. Create a scope and EDIT it (set authorization + your real targets).
picket init -o scope.yaml

# 2. Scope-gated scan. Out-of-scope targets abort before any packet is sent.
# Note the '=' form for flags that start with '-' (e.g. --nmap-arg=-sV).
picket scan --scope scope.yaml --ports 1-1024 --nmap-arg=-sV 192.168.56.0/24

# 3. Draft a report offline from the findings.
picket report --scope scope.yaml

# 4. Prove the evidence trail is intact.
picket verify
picket log -v
```

## How the pieces fit

```
scope.yaml ──► Scope (fail-closed)
                 │  require_in_scope() before every target
                 ▼
            recon (nmap)  ──► findings.json
                 │  every action
                 ▼
         audit log (hash chain)  ──► picket verify
                 │
                 ▼
        report (local model, loopback only)  ──► report.md
```

## Project layout

```
src/picket/
├── scope.py        # load + fail-closed enforcement
├── audit.py        # append-only hash-chained log
├── recon/nmap.py   # scope-gated nmap wrapper
├── report/llm.py   # offline Ollama report drafting
└── cli.py          # init / scan / report / verify / log
```

## Contributing

Forks and PRs welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and the
[good first issues](https://github.com/maruftak/picket/labels/good%20first%20issue).

## License

[MIT](LICENSE).
