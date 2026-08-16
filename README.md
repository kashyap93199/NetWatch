# NetWatch

**Professional defensive network security monitor for Linux.**

NetWatch inventories network interfaces, connections, listening services and owning processes, compares activity with a persistent baseline, calculates explainable risk findings, produces JSON reports, and can **ask for explicit user approval before adding a firewall block for suspicious remote IP traffic**.

> NetWatch is a defensive monitoring tool. It does not silently block traffic. Firewall changes require an explicit interactive approval.

## Features

- TCP/UDP connection inventory via `psutil`
- IPv4 and IPv6 classification
- Reverse DNS for public addresses
- Process/PID/user/executable attribution
- Listening-service exposure analysis
- Default gateway and interface discovery
- Persistent connection/listener baseline
- NEW/REMOVED activity detection
- Explainable HIGH/MEDIUM/LOW risk findings
- JSON security reports
- Interactive, approval-based firewall blocking
- `nftables` preferred with `iptables` fallback
- Firewall action audit log
- Unit tests for core intelligence, baseline, risk and firewall command generation
- No credentials, tokens or generated reports are committed by default

## Installation

```bash
git clone <repository-url>
cd NetWatch
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 netwatch.py
```

For a scan without interactive blocking prompts:

```bash
python3 netwatch.py --no-block-prompt
```

Run tests:

```bash
pytest -q
```

## Blocking model

NetWatch only proposes a block when a connection receives a non-LOW finding and has a remote IP. It then displays the process, PID, remote endpoint and reasons and asks:

```text
Block this remote IP? [y/N]:
```

`y` executes the firewall rule. Anything else declines it. If firewall modification requires elevated privileges, run the scan with the appropriate Linux privileges.

The generated rule targets the **remote IP in the local OUTPUT direction**. NetWatch does not kill the process and does not modify unrelated firewall rules.

## Important limitations

Risk scoring is heuristic, not proof of compromise. Public HTTPS traffic is normal in many environments. A suspicious port or executable path can be a false positive. Review every proposed action before approving it.

Firewall syntax and privileges vary by distribution and firewall configuration. NetWatch records the command result but cannot guarantee that a downstream firewall policy will permit the new rule.

## Project layout

```text
NetWatch/
├── netwatch.py
├── modules/
│   ├── baseline.py
│   ├── firewall.py
│   ├── intelligence.py
│   ├── models.py
│   ├── reporter.py
│   └── risk_engine.py
├── tests/
├── data/
└── reports/
```

## Responsible use

Use NetWatch only on systems and networks you own or are authorized to monitor. It is intended for defensive visibility and incident triage.

## License

MIT License. See `LICENSE`.
