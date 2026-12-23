# Security & Responsible Use

## Intended use

Picket is for **authorized** security testing: networks and systems you own or
have **explicit written permission** to test. Every scope file requires an
`authorization` field, and that value is written into every audit entry and
every report so no artifact can be separated from the mandate behind it.

Using picket against systems without authorization is illegal in most
jurisdictions. You are responsible for your use.

## What picket deliberately does not do

- It does not run exploits or autonomous attacks.
- It does not let the model propose or execute attack steps.
- It does not send findings off the device (the model host must be loopback).

## Reporting a vulnerability

If you find a security issue in picket itself, please **do not** open a public
issue. Email the maintainer (see the GitHub profile for `maruftak`) with:

- a description and impact,
- steps to reproduce,
- any suggested fix.

You'll get an acknowledgement, and we'll coordinate a fix and disclosure.

## Handling engagement data

- `.gitignore` excludes `*.jsonl`, `findings*.json`, `report*.md`, and
  `scope.yaml` so real engagement data is not committed by accident.
- Treat audit logs and findings as sensitive client data. Store and transport
  them accordingly.
