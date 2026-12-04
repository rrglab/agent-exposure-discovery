import io
import json
import os
import socket
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import agent_exposure as ae

TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"


class SignatureTests(unittest.TestCase):
    def test_exact_binary(self):
        self.assertEqual(ae.detect_agent("claude", ("claude", "--model", "x")), ("claude", "comm"))
        self.assertEqual(ae.detect_agent("node", ("node", "/app/node_modules/@anthropic-ai/claude-code/cli.js")),
                         ("claude", "package"))

    def test_no_substring_project_path_match(self):
        self.assertIsNone(ae.detect_agent("python", ("python", "/projects/not-codex-app/build.py")))
        self.assertIsNone(ae.detect_agent("node", ("node", "/some-claude-project/app.js")))

    def test_python_module(self):
        self.assertEqual(ae.detect_agent("python", ("python", "-m", "aider")), ("aider", "entrypoint"))


class AddressTests(unittest.TestCase):
    def test_ipv4_little_endian(self):
        self.assertEqual(ae.decode_address("0100007F:1F90", socket.AF_INET), ("127.0.0.1", 8080))

    def test_ipv6_linux_words(self):
        self.assertEqual(ae.decode_address("00000000000000000000000001000000:01BB",
                                           socket.AF_INET6), ("::1", 443))

    def test_address_scopes(self):
        self.assertEqual(ae.address_scope("8.8.8.8"), "public")
        self.assertEqual(ae.address_scope("192.168.1.2"), "private_or_reserved")
        self.assertEqual(ae.address_scope("127.0.0.1"), "loopback")

    def test_tcp_table_only_established(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "tcp"
            path.write_text(TCP_HEADER +
                " 0: 0100007F:9C40 08080808:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 111 1\n" +
                " 1: 0100007F:9C40 08080808:01BB 0A 00000000:00000000 00:00000000 00000000 1000 0 222 1\n")
            connections, status = ae.read_tcp_table(path, socket.AF_INET)
            self.assertEqual(status, "ok")
            self.assertEqual(set(connections), {"111"})
            self.assertEqual(connections["111"]["remote_scope"], "public")

    def test_tcp_table_missing_not_full_coverage(self):
        with tempfile.TemporaryDirectory() as temp:
            connections, status = ae.read_tcp_table(Path(temp) / "missing", socket.AF_INET)
            self.assertEqual(connections, {})
            self.assertEqual(status, "unavailable")


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "net").mkdir()
        (self.root / "net" / "tcp").write_text(
            TCP_HEADER +
            " 0: 0100007F:9C40 08080808:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 12345 1\n")
        (self.root / "net" / "tcp6").write_text(TCP_HEADER)

    def tearDown(self):
        self.temp.cleanup()

    def create_proc(self, pid, comm, argv, euid=1000, fd_inode=None):
        directory = self.root / str(pid)
        directory.mkdir()
        (directory / "comm").write_text(comm + "\n")
        (directory / "cmdline").write_bytes(b"\0".join(v.encode() for v in argv) + b"\0")
        (directory / "status").write_text(f"Name:\t{comm}\nUid:\t{euid}\t{euid}\t{euid}\t{euid}\n")
        (directory / "fd").mkdir()
        if fd_inode:
            os.symlink(f"socket:[{fd_inode}]", directory / "fd" / "3")

    def test_inventory_and_privacy(self):
        self.create_proc(12, "node", ["node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js",
                                      "--api-key=PRIVATE_SECRET"], fd_inode="12345")
        self.create_proc(13, "bash", ["bash", "-c", "ignore"])
        result = ae.scan(self.root)
        self.assertEqual(result["coverage"]["processes_seen"], 2)
        self.assertEqual(len(result["agents"]), 1)
        self.assertEqual(result["agents"][0]["agent"], "claude")
        self.assertEqual(result["agents"][0]["tcp_established_by_remote_scope"]["public"], 1)
        encoded = json.dumps(result)
        self.assertNotIn("PRIVATE_SECRET", encoded)
        self.assertNotIn("8.8.8.8", encoded)
        self.assertNotIn("/usr/lib", encoded)
        self.assertEqual(result["coverage"]["tcp4_table"], "ok")

    def test_unreadable_process_degrades_coverage(self):
        (self.root / "14").mkdir()
        result = ae.scan(self.root)
        self.assertEqual(result["coverage"]["processes_unreadable_or_exited"], 1)

    def test_missing_socket_fds_not_silent(self):
        self.create_proc(22, "codex", ["codex"])
        for p in (self.root / "22" / "fd").iterdir():
            p.unlink()
        (self.root / "22" / "fd").rmdir()
        result = ae.scan(self.root)
        self.assertEqual(result["coverage"]["agent_fds_unreadable"], 1)
        self.assertEqual(result["agents"][0]["socket_attribution"], "unavailable")

    def test_policy_evaluation(self):
        self.create_proc(12, "claude", ["claude"], euid=0, fd_inode="12345")
        report = ae.scan(self.root)
        evaluated = ae.evaluate(report, {
            "approved_agents": [], "allow_public_tcp": False, "allow_root": False
        })
        self.assertEqual(evaluated["summary"], {
            "agents_observed": 1, "findings": 3, "high": 2, "medium": 1
        })
        self.assertEqual({f["rule"] for f in evaluated["findings"]},
                         {"UNAPPROVED_SIGNATURE", "PUBLIC_TCP_CONNECTION", "ROOT_AGENT"})

    def test_explicit_approval_removes_findings(self):
        self.create_proc(12, "claude", ["claude"], fd_inode="12345")
        evaluated = ae.evaluate(ae.scan(self.root), {
            "approved_agents": ["claude"], "allow_public_tcp": True, "allow_root": False
        })
        self.assertEqual(evaluated["findings"], [])

    def test_invalid_policy_rejected(self):
        with self.assertRaises(ValueError):
            ae.validate_policy({"approved_agents": ["unsupported"], "allow_public_tcp": False,
                                "allow_root": False})
        with self.assertRaises(ValueError):
            ae.validate_policy({"approved_agents": [], "allow_public_tcp": "false",
                                "allow_root": False})

    def test_cli_json_no_policy(self):
        output = io.StringIO()
        with redirect_stdout(output):
            result = ae.main(["scan", "--proc-root", str(self.root), "--format", "json"])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())["policy_state"], "NOT_EVALUATED")

    def test_cli_policy_template(self):
        output = io.StringIO()
        with redirect_stdout(output):
            result = ae.main(["policy-template"])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue()), ae.POLICY_TEMPLATE)

    def test_cli_invalid_policy_returns_error(self):
        self.create_proc(12, "claude", ["claude"])
        path = self.root / "bad-policy.json"
        path.write_text('{"approved_agents": []}')
        errors = io.StringIO()
        with redirect_stderr(errors):
            result = ae.main(["scan", "--proc-root", str(self.root), "--policy", str(path)])
        self.assertEqual(result, 2)
        self.assertIn("policy needs", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
