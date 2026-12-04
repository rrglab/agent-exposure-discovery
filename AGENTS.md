# Agent entry point — agent-exposure-discovery

`agent_exposure.py` inventories recognized local Linux processes and classifies established TCP scopes. Read [README.md](README.md) for project scope.

## Verify locally

Use Python 3.11+ from a clean checkout. Run only the fixture commands below; report the exact revision, results and any skips.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Boundaries

Use the fixture tests first. A live scan is passive; run it as an ordinary user and keep its output local unless reviewed and sanitized. An observed connection is not a finding of intrusion or exfiltration.
