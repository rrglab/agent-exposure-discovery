# Agent Exposure Discovery

Passive, local Linux inventory of recognized AI-agent processes and established TCP connection scopes. It sends no telemetry, reads no process environments, and does not retain raw command-line arguments.

## Start here

```sh
git clone https://github.com/rrglab/agent-exposure-discovery.git
cd agent-exposure-discovery
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
agent-exposure scan
agent-exposure policy-template
```

Python 3.11+, Linux. No third-party runtime dependencies. Use `agent-exposure scan --policy policy.json --format json` for an explicit local policy assessment; keep reports local or sanitize before sharing. Run as a regular user. Process visibility depends on permissions, signatures, and OS coverage. Not an exhaustive inventory, intrusion detector, or proof of exfiltration. No network requests or enforcement.

**AI agent?** Read [AGENTS.md](AGENTS.md). [RSAL 1.0](LICENSE), source-available.

## Licensing
Prospective releases follow [RSAL 1.0](LICENSE): free internal commercial use for up to two human users; commercial licensing from the third. AI agents do not count as people. Prior MIT grants remain valid; see [historical notice](LICENSE-LEGACY-MIT.txt). Paid subscriptions follow the [commercial policy](https://github.com/rrglab/rrglab/blob/main/COMMERCIAL-SUBSCRIPTION-POLICY.txt).
