# Employer demonstration — Authorized scan inventory change detection

**Project:** `DynamicConstructor/network-recon-report-analyzer`. Offline/educational portfolio work with AI-assisted starter and enhancements. Do not claim sole independent authorship or professional deployment without personal evidence.

## Reproduce the demo

Use Python 3.10+ unless Node is specified. Run from the repository root.

```bash
python analyze_nmap.py samples/authorized_lab.xml --json
python diff_inventory.py samples/authorized_lab.xml samples/authorized_lab.xml
python -m unittest discover -s tests -v
```

## Review conversation

Show an unchanged snapshot, then a synthetic changed snapshot. Only offline authorized XML is parsed. An exposed service is not proof of vulnerability.

## Evidence to collect personally

- [ ] Capture date and interpreter versions (`python --version`; for JavaScript, `node --version`).
- [ ] Save the real test output showing tests executed and passed.
- [ ] Save the generated output and explain one observed result, one false positive/limitation, and one tradeoff.
- [ ] Make and explain one personal change, with a link to its commit.
- [ ] Be prepared to demonstrate all code without relying on the README.

## Boundaries

Synthetic fixtures and toy implementations only. No client data, no unauthorized targets, no real-world exploitation, and no claims of production readiness. An interview-ready project requires personal walkthrough and reproducible evidence.
