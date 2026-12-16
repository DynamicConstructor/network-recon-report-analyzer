# Network Reconnaissance Report Analyzer

## Interactive technical simulation — start here

**[Download/open the browser simulation source](docs/simulation.html)** · [Unified five-mission workbench](https://github.com/DynamicConstructor/DynamicConstructor/blob/main/docs/index.html)

For a no-install local demo, download the HTML file (use GitHub's download/raw-file control), then open the saved file in a modern browser. Alternatively, clone this repository and open `docs/simulation.html`. GitHub's source viewer does not execute the HTML. No server, external packages, or paid CI is needed.

Select a mission, fixture tier and mode, then start. Inspect fictional evidence, answer three technical objectives, submit for automatic scoring and export a JSON report. Training/demo mode includes explanations; assessment mode withholds them until submission. Each mission also links to a separate real coding extension in its source repository. Higher tiers vary evidence parameters in this initial release; original advanced coding scenarios are still to be added.

The simulation is safe for static hosting: no real targets, live SQL execution, untrusted HTML rendering or external network requests. Intentionally vulnerable original exercises remain local-only. Browser scores are self-reported, not identity-verified or evidence of independent authorship. No personal completion is claimed.


### Employer-review enhancement: offline inventory changes

`diff_inventory.py` compares previously collected authorized Nmap XML snapshots without transmitting packets, scanning hosts, or claiming to verify exploitable vulnerabilities.

```bash
python diff_inventory.py samples/authorized_lab.xml samples/authorized_lab.xml
python -m unittest discover -s tests -v
```

**Walkthrough and evidence checklist:** [Employer demonstration](docs/EMPLOYER-DEMO.md). This is an educational demonstration, not a production deployment; manually reproduce the outcomes before claiming independent implementation.

**Start here:** [Technical case study](docs/CASE-STUDY.md) · [Cloud verification](docs/VALIDATION.md) · [Reproducible demonstration](docs/DEMO-EVIDENCE.md)

**Type:** Offline analysis of synthetic Nmap XML. No scanning is performed by this code.

## Purpose
Parse an Nmap XML report, summarize hosts and open services, and identify potential review items such as exposed Telnet or FTP. This is an observation tool: an open port alone is not proof of a vulnerability.

## Run

```bash
python analyze_nmap.py samples/authorized_lab.xml
python analyze_nmap.py samples/authorized_lab.xml --json
python analyze_nmap.py samples/authorized_lab.xml --markdown inventory-report.md
python -m unittest discover -s tests -v
```

## Expanded offline packet analysis

`pcap_workbench.py` adds a **classic PCAP** reader for Ethernet / IPv4 traffic, identifying TCP, UDP, and ICMP, top source addresses, destination ports, and simple flow summaries. It parses existing captures; it does **not** scan or sniff the network. Unsupported formats (including PCAPNG) must be converted with an authorized tool or analyzed separately.

Create a three-packet fictional fixture and analyze it:

```bash
python generate_sample_pcap.py synthetic.pcap
python pcap_workbench.py synthetic.pcap
python pcap_workbench.py synthetic.pcap --format json --output packet-report.json
python pcap_workbench.py synthetic.pcap --format markdown --output packet-report.md
python -m unittest discover -s tests -v
```

This expansion adds seven tests for protocol classification, ports, flow summaries, markdown output, invalid capture headers, malformed IPv4 lengths, and avoiding false ports from Ethernet padding; ten Python tests now cover both tools. The generator uses documentation-only addresses and writes no real traffic. Never commit live network captures containing personal or organizational information.

## Sample findings

The **fictional** example contains a host with TCP ports 22 (SSH), 80 (HTTP), and 23 (Telnet) open. The analyzer recommends reviewing whether Telnet is necessary and enforcing encrypted remote administration. Another host exposes TCP 443 (HTTPS). These are hypothetical inventory observations, not real scanned machines.

## Architecture

```mermaid
flowchart LR
  A[Authorized Nmap XML] --> B[XML parser]
  B --> C[Open service inventory]
  C --> D[Review rules]
  D --> E[Console, JSON or Markdown]
```

### Review record — NET-001

| Field | Observation |
|---|---|
| Source | Synthetic XML, host `192.0.2.10` |
| Port/service | TCP 23, Telnet |
| Assessment | Service merits manual review; not a proven vulnerability |
| Potential concern | Telnet generally lacks encrypted session transport |
| Recommendation | Disable if unneeded; use encrypted remote administration |
| Verification | Parser test confirms the review note is emitted |

## Reproduce with an owned lab (optional)

If Alexander has Nmap installed, he may scan **only a host he owns or has explicit permission to test** and export XML:

```bash
nmap -sT -sV -oX authorized_lab.xml 127.0.0.1
python analyze_nmap.py authorized_lab.xml
```

Do not publish IP addresses, hostnames, banners, or service versions from a real business network. For a Wireshark extension, capture traffic solely on an authorized lab interface, explain DNS/TCP/TLS packet metadata, and share redacted screenshots rather than raw private packet captures.

## Evidence checklist

- [ ] Reproduce parser results on bundled synthetic XML
- [ ] Explain difference between open service and confirmed vulnerability
- [ ] Optionally capture permissioned local-lab Nmap results and redact them
- [ ] Add sanitized Wireshark protocol analysis as future enhancement
