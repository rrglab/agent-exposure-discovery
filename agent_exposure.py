"""Agent Exposure Discovery: local, passive Linux process and TCP inventory.

No network requests, process mutations, secret reads from environments, or
raw command-line persistence. This is a signature-based discovery tool, not
an exhaustive agent inventory or proof of data exfiltration.
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import socket
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
SIGNATURES: dict[str, tuple[str, ...]] = {
    "aider": ("aider", "aider-chat"),
    "antigravity": ("antigravity", "agy"),
    "claude": ("claude", "claude-code"),
    "codex": ("codex", "codex-cli"),
    "continue": ("continue", "continue-cli"),
    "cursor": ("cursor", "cursor-agent"),
    "goose": ("goose", "block-goose"),
    "hermes": ("hermes", "hermes-agent"),
    "openclaw": ("openclaw",),
    "openhands": ("openhands",),
    "opencode": ("opencode",),
}
SOCKET_RE = re.compile(r"^socket:\[(\d+)\]$")


def detect_agent(command: str, argv: tuple[str, ...]) -> tuple[str, str] | None:
    """Identify a tool by exact executable/module/package path components.

    Never return raw argv: arguments may contain tokens, prompts or secrets.
    Do not match arbitrary substrings of the user's project directory.
    """
    candidates: list[tuple[str, str]] = [(command.lower(), "comm")]
    if argv:
        candidates.append((Path(argv[0]).name.lower(), "executable"))
        # Script/module entrypoints of node/python/npx wrappers. Skip option
        # values and unrelated later arguments to avoid false positives.
        for item in argv[1:4]:
            if item.startswith("-") or len(item) > 512:
                continue
            pieces = re.split(r"[/\\]", item.lower())
            if pieces:
                last = pieces[-1].removesuffix(".js").removesuffix(".py")
                candidates.append((last, "entrypoint"))
                if "node_modules" in pieces:
                    candidates.extend((p, "package") for p in pieces[pieces.index("node_modules") + 1:])
    for value, source in candidates:
        for agent, markers in SIGNATURES.items():
            if value in markers:
                return agent, source
    return None


def decode_address(encoded: str, family: int) -> tuple[str, int]:
    raw, port = encoded.split(":", 1)
    if family == socket.AF_INET:
        address = ipaddress.IPv4Address(bytes.fromhex(raw)[::-1])
    elif family == socket.AF_INET6:
        if len(raw) != 32:
            raise ValueError("invalid IPv6 address")
        # /proc/net/tcp6 stores each 32-bit word little-endian.
        address = ipaddress.IPv6Address(
            b"".join(bytes.fromhex(raw[index:index + 8])[::-1] for index in range(0, 32, 8))
        )
    else:
        raise ValueError("unsupported address family")
    return str(address), int(port, 16)


def address_scope(value: str) -> str:
    ip = ipaddress.ip_address(value)
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_global:
        return "public"
    if ip.is_private:
        return "private_or_reserved"
    return "other"


def read_tcp_table(path: Path, family: int) -> tuple[dict[str, dict[str, Any]], str]:
    """Read established sockets and map kernel inode -> sanitized metadata."""
    sockets: dict[str, dict[str, Any]] = {}
    try:
        lines = path.read_text(encoding="ascii").splitlines()[1:]
    except FileNotFoundError:
        return sockets, "unavailable"
    except (PermissionError, OSError):
        return sockets, "permission_denied"
    for line in lines:
        fields = line.split()
        if len(fields) < 10 or fields[3] != "01":  # TCP_ESTABLISHED
            continue
        try:
            address, _port = decode_address(fields[2], family)
            local_address, _local_port = decode_address(fields[1], family)
        except (ValueError, ipaddress.AddressValueError):
            continue
        sockets[fields[9]] = {
            "remote_scope": address_scope(address),
            "local_scope": address_scope(local_address),
            "family": "tcp4" if family == socket.AF_INET else "tcp6",
        }
    return sockets, "ok"


def read_proc_details(root: Path, pid: int) -> tuple[str, tuple[str, ...], int] | None:
    proc = root / str(pid)
    try:
        command = (proc / "comm").read_text(encoding="utf-8", errors="replace").strip()
        # Read bounded command line in memory; never write it to report/log.
        with (proc / "cmdline").open("rb") as handle:
            cmdline_bytes = handle.read(8192)
        argv = tuple(part.decode("utf-8", "replace") for part in cmdline_bytes.split(b"\0") if part)
        status = (proc / "status").read_text(encoding="ascii", errors="replace")
        uid_line = next(line for line in status.splitlines() if line.startswith("Uid:"))
        uid = int(uid_line.split()[2])  # effective uid
        return command, argv, uid
    except (FileNotFoundError, PermissionError, OSError, StopIteration, ValueError, IndexError):
        return None


def proc_socket_inodes(root: Path, pid: int) -> tuple[set[str], bool]:
    inodes: set[str] = set()
    directory = root / str(pid) / "fd"
    try:
        entries = list(directory.iterdir())
    except (FileNotFoundError, PermissionError, OSError):
        return inodes, False
    for entry in entries:
        try:
            destination = os.readlink(entry)
        except (FileNotFoundError, PermissionError, OSError):
            continue
        match = SOCKET_RE.match(destination)
        if match:
            inodes.add(match.group(1))
    return inodes, True


def scan(proc_root: Path = Path("/proc"), net_root: Path | None = None) -> dict[str, Any]:
    """Inspect current processes; no outbound calls or filesystem changes."""
    if sys.platform != "linux":
        raise RuntimeError("Linux only; other platforms are not supported")
    net_root = net_root or proc_root / "net"
    v4, v4_status = read_tcp_table(net_root / "tcp", socket.AF_INET)
    v6, v6_status = read_tcp_table(net_root / "tcp6", socket.AF_INET6)
    tcp = {**v4, **v6}
    try:
        pids = sorted(int(p.name) for p in proc_root.iterdir() if p.name.isdigit())
    except (PermissionError, FileNotFoundError) as exc:
        raise RuntimeError(f"cannot enumerate process root: {exc.__class__.__name__}") from exc

    unreadable = 0
    fd_unreadable = 0
    agents: list[dict[str, Any]] = []
    for pid in pids:
        details = read_proc_details(proc_root, pid)
        if details is None:
            unreadable += 1
            continue
        command, argv, effective_uid = details
        match = detect_agent(command, argv)
        if match is None:
            continue
        name, evidence = match
        inodes, fd_readable = proc_socket_inodes(proc_root, pid)
        if not fd_readable:
            fd_unreadable += 1
        counts = {"public": 0, "private_or_reserved": 0, "loopback": 0,
                  "link_local": 0, "other": 0}
        for inode in inodes:
            if inode in tcp:
                counts[tcp[inode]["remote_scope"]] += 1
        agents.append({
            "pid": pid,
            "agent": name,
            "effective_uid": effective_uid,
            "match_source": evidence,
            "tcp_established_by_remote_scope": counts,
            "socket_attribution": "ok" if fd_readable else "unavailable",
        })
    return {
        "schema_version": SCHEMA_VERSION,
        "observed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "mode": "passive_local",
        "coverage": {
            "platform": "linux",
            "detection": "known_process_signatures_only",
            "processes_seen": len(pids),
            "processes_unreadable_or_exited": unreadable,
            "agent_fds_unreadable": fd_unreadable,
            "tcp4_table": v4_status,
            "tcp6_table": v6_status,
            "limitations": [
                "Unknown/custom agents and container namespaces may be missed",
                "Established TCP does not prove outbound initiation or exfiltration",
                "Remote destinations, raw arguments and environment are not retained",
                "No credential use, code changes, historical activity or UDP is inspected",
            ],
        },
        "agents": agents,
    }


def validate_policy(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"approved_agents", "allow_public_tcp", "allow_root"}:
        raise ValueError("policy needs exactly approved_agents, allow_public_tcp, allow_root")
    names = value["approved_agents"]
    if not isinstance(names, list) or any(not isinstance(n, str) or n not in SIGNATURES for n in names):
        raise ValueError("approved_agents must list known agent names")
    if not isinstance(value["allow_public_tcp"], bool) or not isinstance(value["allow_root"], bool):
        raise ValueError("allow_public_tcp and allow_root must be booleans")
    return value


def evaluate(report: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    policy = validate_policy(policy)
    findings: list[dict[str, Any]] = []
    for agent in report["agents"]:
        pid, name = agent["pid"], agent["agent"]
        if name not in policy["approved_agents"]:
            findings.append({"pid": pid, "agent": name, "rule": "UNAPPROVED_SIGNATURE",
                             "severity": "high", "detail": "Tool signature absent from local allowlist"})
        if not policy["allow_root"] and agent["effective_uid"] == 0:
            findings.append({"pid": pid, "agent": name, "rule": "ROOT_AGENT",
                             "severity": "high", "detail": "Process runs with effective uid 0"})
        if not policy["allow_public_tcp"] and agent["tcp_established_by_remote_scope"]["public"] > 0:
            findings.append({"pid": pid, "agent": name, "rule": "PUBLIC_TCP_CONNECTION",
                             "severity": "medium", "detail": "Observed public established TCP socket"})
    return {
        **report,
        "policy_state": "EVALUATED",
        "findings": findings,
        "summary": {
            "agents_observed": len(report["agents"]),
            "findings": len(findings),
            "high": sum(f["severity"] == "high" for f in findings),
            "medium": sum(f["severity"] == "medium" for f in findings),
        },
    }


POLICY_TEMPLATE = {
    "approved_agents": [],
    "allow_public_tcp": False,
    "allow_root": False,
}


def render_text(report: dict[str, Any]) -> str:
    summary = report.get("summary")
    lines = [
        "Agent Exposure Discovery | passive Linux snapshot",
        f"Known agent processes: {len(report['agents'])} (not an exhaustive inventory)",
        f"Process coverage: {report['coverage']['processes_seen']} seen, "
        f"{report['coverage']['processes_unreadable_or_exited']} unreadable/exited",
        f"TCP: v4={report['coverage']['tcp4_table']}, v6={report['coverage']['tcp6_table']}",
    ]
    for agent in report["agents"]:
        lines.append(
            f"  PID {agent['pid']}: {agent['agent']} (uid={agent['effective_uid']}, "
            f"match={agent['match_source']}, "
            f"public_tcp={agent['tcp_established_by_remote_scope']['public']}, "
            f"socket_attribution={agent['socket_attribution']})"
        )
    if summary:
        lines.append(f"Policy findings: {summary['findings']} "
                     f"(high={summary['high']}, medium={summary['medium']})")
        for finding in report["findings"]:
            lines.append(f"  {finding['severity'].upper()}: PID {finding['pid']} "
                         f"{finding['rule']} [{finding['agent']}]")
    else:
        lines.append("Policy: NOT_EVALUATED (use --policy PATH for allowlist checks)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only local Linux AI-agent discovery; no telemetry upload or enforcement."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan", help="Scan known local agent processes and established TCP")
    scan_parser.add_argument("--policy", type=Path, help="Optional explicit JSON allowlist policy")
    scan_parser.add_argument("--format", choices=("text", "json"), default="text")
    scan_parser.add_argument("--output", type=Path, help="Optional local report file; default stdout")
    scan_parser.add_argument("--proc-root", type=Path, default=Path("/proc"),
                             help=argparse.SUPPRESS)
    template_parser = sub.add_parser("policy-template", help="Print a JSON policy template")
    template_parser.add_argument("--output", type=Path, help="Optional local JSON file")
    args = parser.parse_args(argv)

    try:
        if args.command == "policy-template":
            payload = json.dumps(POLICY_TEMPLATE, indent=2) + "\n"
        else:
            report = scan(proc_root=args.proc_root)
            if args.policy:
                policy = json.loads(args.policy.read_text(encoding="utf-8"))
                report = evaluate(report, policy)
            else:
                report["policy_state"] = "NOT_EVALUATED"
            payload = (json.dumps(report, indent=2, sort_keys=True) + "\n"
                       if args.format == "json" else render_text(report) + "\n")
        if args.output:
            args.output.write_text(payload, encoding="utf-8")
        else:
            print(payload, end="")
        return 0
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"agent-exposure: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
