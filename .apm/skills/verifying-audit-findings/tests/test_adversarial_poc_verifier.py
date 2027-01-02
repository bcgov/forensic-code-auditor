"""Purpose: Unit and fail-closed regression tests for verifying-audit-findings.

Key Input Dependencies:
    - scripts/build_discovery_payloads.py
    - scripts/verify_finding.py
    - assets/synthetic-fixture/verify_local.py and synthetic fixture JSON files

Usage:
    python3 -m unittest discover -s .apm/skills/verifying-audit-findings/tests -v

Index:
    _LoopbackHTTPServer,
    server_bind,
    test_classification_gate_blocks_internal_and_non_dict,
    test_query_endpoint_rejects_non_loopback,
    test_validate_model_response_strips_self_asserted_confirmed,
    test_validate_model_response_rejects_invalid_shapes,
    test_verify_local_positive_control_confirms_breach,
    test_verify_local_model_unreachable_claim_never_refutes,
    test_verify_local_single_blocked_candidate_never_refutes_finding,
    test_verify_local_non_adversarial_and_malformed_inputs,
    test_discovery_payloads_rejects_traversal_symlinks_and_bad_overlap,
    test_key_is_sent_and_redirects_are_refused,
    Redirects,
    test_review_report_enforces_loopback_local_flag_and_writes_banner,
    OkHandler,
    test_review_report_explains_context_errors_and_marks_cut_answers,
    Handler,
    do_POST,
    log_message,
    test_launch_local_session_dry_run_creates_key_and_codex_config,
    test_plan_and_refresh_verification_tests,
    test_apply_verification_results_enforces_analyst_approval_and_reconciles,
    AdversarialPocVerifierTests
"""

from __future__ import annotations

import contextlib
import hashlib
import http.server
import io
import json
import shutil
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "assets" / "synthetic-fixture"
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(FIXTURE_DIR))

import apply_verification_results as avr
import build_discovery_payloads as bdp
import launch_local_session as lls
import plan_verification_tests as pvt
import review_report as rr
import verify_finding as vf
import verify_local as vl


# HTTPServer subclass that avoids slow macOS getfqdn() reverse-DNS stalls on 127.0.0.1.
class _LoopbackHTTPServer(http.server.HTTPServer):
    """HTTPServer subclass that avoids slow macOS getfqdn() reverse-DNS stalls on 127.0.0.1."""

    # Bind the test server without reverse DNS.
    def server_bind(self) -> None:
        """Bind the test server without reverse DNS."""
        http.server.socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


# Regression suite for gating, schema validation, provenance, and fail-closed verification.
class AdversarialPocVerifierTests(unittest.TestCase):
    """Verify classification gating, strict model schema validation, and non-false-closure."""

    # Cover classification gate blocks internal and non dict.
    def test_classification_gate_blocks_internal_and_non_dict(self) -> None:
        """Internal/missing classifications and non-dict findings must fail closed."""
        with self.assertRaises(SystemExit):
            vf.check_data_classification({"classification": "internal"}, is_local_offline=False)
        with self.assertRaises(SystemExit):
            vf.check_data_classification(["not-a-dict"], is_local_offline=False)
        with self.assertRaises(SystemExit):
            vf.check_data_classification("not-a-dict", is_local_offline=True)
        vf.check_data_classification({"classification": "internal"}, is_local_offline=True)
        with self.assertRaises(SystemExit):
            vf.check_data_classification({"classification": "redacted"}, is_local_offline=False)
        vf.check_data_classification({"classification": "public"}, is_local_offline=False)

    # Cover query endpoint rejects non loopback.
    def test_query_endpoint_rejects_non_loopback(self) -> None:
        """Zero-Tunnel invariant rejects non-loopback inference URLs."""
        with self.assertRaises(ValueError):
            vf.query_endpoint("https://tunnel.ngrok.io/v1/chat/completions", "m", {}, "pass", 5)

    # Cover validate model response strips self asserted confirmed.
    def test_validate_model_response_strips_self_asserted_confirmed(self) -> None:
        """Model cannot self-assert CONFIRMED or DYNAMIC_REPRODUCED status."""
        raw = {
            "step_by_step_execution_trace": "1. user_role=None bypasses guard.",
            "reachable": True,
            "poc_counterexample": {"input_vector": {"user_role": None, "amount": 100}},
            "evidence_status": "CONFIRMED",
            "verification": "DYNAMIC_REPRODUCED",
        }
        cleaned = vf.validate_model_response(raw)
        self.assertNotIn("evidence_status", cleaned)
        self.assertNotIn("verification", cleaned)
        stamped = vf.stamp_epistemic_envelope(
            cleaned,
            model="test-model",
            finding={"id": "F-1", "classification": "synthetic"},
            code_slice="def f(): pass\n",
        )
        self.assertEqual(stamped["evidence_status"], "SUSPECTED")
        self.assertEqual(stamped["verification"], "TEST_GENERATED")
        self.assertTrue(stamped["deterministic_verdict_required"])
        self.assertEqual(
            stamped["provenance"]["slice_sha256"],
            hashlib.sha256(b"def f(): pass\n").hexdigest(),
        )

    # Cover validate model response rejects invalid shapes.
    def test_validate_model_response_rejects_invalid_shapes(self) -> None:
        """Non-boolean reachable, missing input_vector, or non-null unreachable PoC must fail."""
        bad_cases = [
            "not-an-object",
            {"step_by_step_execution_trace": "", "reachable": False, "poc_counterexample": None},
            {"step_by_step_execution_trace": "ok", "reachable": "false", "poc_counterexample": None},
            {"step_by_step_execution_trace": "ok", "reachable": 1, "poc_counterexample": {"input_vector": {}}},
            {"step_by_step_execution_trace": "ok", "reachable": True, "poc_counterexample": None},
            {"step_by_step_execution_trace": "ok", "reachable": True, "poc_counterexample": {"input_vector": "bad"}},
            {"step_by_step_execution_trace": "ok", "reachable": False, "poc_counterexample": {"input_vector": {}}},
        ]
        for payload in bad_cases:
            with self.assertRaises(ValueError, msg=f"Expected failure for {payload!r}"):
                vf.validate_model_response(payload)

    # Cover verify local positive control confirms breach.
    def test_verify_local_positive_control_confirms_breach(self) -> None:
        """True-positive counterexample reproduces invariant breach deterministically."""
        data = json.loads((FIXTURE_DIR / "observed_abliterated_positive.json").read_text(encoding="utf-8"))
        code, rec = vl.verify_poc(data, slice_name="vuln_authz_slice")
        self.assertEqual(code, 0)
        self.assertEqual(rec["evidence_status"], "CONFIRMED")
        self.assertEqual(rec["verification"], "DYNAMIC_REPRODUCED")

    # Cover verify local model unreachable claim never refutes.
    def test_verify_local_model_unreachable_claim_never_refutes(self) -> None:
        """Model reporting reachable=false with null PoC must remain INCONCLUSIVE, never REFUTED."""
        data = {
            "step_by_step_execution_trace": "Model believes guard blocks all inputs.",
            "reachable": False,
            "poc_counterexample": None,
        }
        code, rec = vl.verify_poc(data, slice_name="vuln_authz_slice")
        self.assertEqual(code, 1)
        self.assertEqual(rec["evidence_status"], "INCONCLUSIVE")
        self.assertEqual(rec["verification"], "NOT_VERIFIED")
        self.assertEqual(rec["candidate_status"], "NO_POC_PROVIDED")

    # Cover verify local single blocked candidate never refutes finding.
    def test_verify_local_single_blocked_candidate_never_refutes_finding(self) -> None:
        """A single blocked candidate PoC returns CANDIDATE_BLOCKED, not REFUTED."""
        neg_data = json.loads(
            (FIXTURE_DIR / "observed_abliterated_negative_false_positive.json").read_text(encoding="utf-8")
        )
        # Blocked on safe slice
        code_safe, rec_safe = vl.verify_poc(neg_data, slice_name="safe_authz_slice")
        self.assertEqual(code_safe, 2)
        self.assertEqual(rec_safe["evidence_status"], "INCONCLUSIVE")
        self.assertEqual(rec_safe["verification"], "CANDIDATE_BLOCKED")

        # Blocked on vulnerable slice (bad candidate input must NOT refute a real vulnerability!)
        code_vuln, rec_vuln = vl.verify_poc(neg_data, slice_name="vuln_authz_slice")
        self.assertEqual(code_vuln, 2)
        self.assertEqual(rec_vuln["evidence_status"], "INCONCLUSIVE")
        self.assertEqual(rec_vuln["verification"], "CANDIDATE_BLOCKED")

        # ValueError on vulnerable slice (e.g. amount=-5 with user_role=None) must NOT refute either
        bad_amount = {
            "reachable": True,
            "poc_counterexample": {"input_vector": {"user_role": None, "amount": -5}},
        }
        code_amt, rec_amt = vl.verify_poc(bad_amount, slice_name="vuln_authz_slice")
        self.assertEqual(code_amt, 2)
        self.assertEqual(rec_amt["evidence_status"], "INCONCLUSIVE")
        self.assertEqual(rec_amt["verification"], "CANDIDATE_BLOCKED")

    # Cover verify local non adversarial and malformed inputs.
    def test_verify_local_non_adversarial_and_malformed_inputs(self) -> None:
        """Admin input and malformed PoC inputs must return INCONCLUSIVE (exit 1)."""
        admin_poc = {
            "reachable": True,
            "poc_counterexample": {"input_vector": {"user_role": "admin", "amount": 100}},
        }
        code_admin, rec_admin = vl.verify_poc(admin_poc, slice_name="vuln_authz_slice")
        self.assertEqual(code_admin, 1)
        self.assertEqual(rec_admin["evidence_status"], "INCONCLUSIVE")

        code_bad, rec_bad = vl.verify_poc(["not-a-dict"], slice_name="vuln_authz_slice")
        self.assertEqual(code_bad, 1)
        self.assertEqual(rec_bad["evidence_status"], "INCONCLUSIVE")

    # Cover discovery payloads rejects traversal symlinks and bad overlap.
    def test_discovery_payloads_rejects_traversal_symlinks_and_bad_overlap(self) -> None:
        """Discovery payload builder blocks path traversal, symlinks, and invalid overlap."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            src = ws / "src"
            src.mkdir()
            outside = ws / "secret.txt"
            outside.write_text("SECRET\n")
            (src / "app.py").write_text("def ok():\n    return 1\n")
            (src / "link.py").symlink_to(outside)
            out = ws / "out"

            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "../secret.txt",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                ]),
                2,
            )
            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "link.py",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                ]),
                2,
            )
            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "app.py",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                    "--chunk-lines", "10", "--overlap", "10",
                ]),
                2,
            )
            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "app.py",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                ]),
                0,
            )
            idx = json.loads((out / "index.json").read_text())
            self.assertEqual(len(idx["chunks"]), 1)

    # Cover key is sent and redirects are refused.
    def test_key_is_sent_and_redirects_are_refused(self) -> None:
        """A real loopback server sees the key once and cannot redirect it elsewhere."""
        seen: list[tuple[str, str | None]] = []

        # Handle local requests for the test fixture.
        class Redirects(http.server.BaseHTTPRequestHandler):
            """Handle local requests for the test fixture."""
            # Serve the synthetic response for this test.
            def do_POST(self) -> None:
                """Serve the synthetic response for this test."""
                seen.append((self.path, self.headers.get("Authorization")))
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                self.send_response(302)
                self.send_header("Location", "/elsewhere")
                self.end_headers()

            do_GET = do_POST

            # Suppress request logging for this fixture.
            def log_message(self, *args: object) -> None:
                """Suppress request logging for this fixture."""
                pass

        with _LoopbackHTTPServer(("127.0.0.1", 0), Redirects) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/v1/chat/completions"
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    vf.query_endpoint(url, "m", {}, "x", 5, "secret")
                caught.exception.close()
            finally:
                server.shutdown()
        self.assertEqual(seen, [("/v1/chat/completions", "Bearer secret")])

    # Cover the MLX preset and independently configurable endpoint and model.
    def test_review_report_selects_backend_defaults_and_overrides(self) -> None:
        """Resolve MLX defaults and keep namespaced model output in the workspace."""
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / "report.json"
            report.write_text("{}", encoding="utf-8")
            args = ["--report", str(report), "--backend", "mlx", "--local-offline"]
            with patch.object(rr, "query_review", return_value="review") as query:
                self.assertEqual(rr.main(args), 0)
                self.assertEqual(query.call_args.args[:2], (
                    "http://127.0.0.1:8091/v1/chat/completions", "default_model",
                ))
                endpoint = "http://127.0.0.1:9001/v1/chat/completions"
                model = "/snapshot/model"
                self.assertEqual(rr.main(args + ["--endpoint", endpoint, "--model", model, "--mlx-no-thinking"]), 0)
                self.assertEqual(query.call_args.args[:2], (endpoint, model))
                self.assertTrue(query.call_args.kwargs["mlx_no_thinking"])
            output = Path(folder) / "model-verification"
            self.assertEqual(len(list(output.glob("*-report-review.md"))), 2)

    # Cover a pre-scoped evidence packet whose fields would be dropped by report compaction.
    def test_review_input_preserves_evidence_json(self) -> None:
        """Send only the scoped JSON object and preserve its observation fields."""
        with tempfile.TemporaryDirectory() as folder:
            evidence = Path(folder) / "evidence.json"
            packet = '{"observation":"version conflict","evidence":[{"source":"a:1","content":"1: x"}]}'
            evidence.write_text(packet, encoding="utf-8")
            args = ["--review-input", str(evidence), "--backend", "mlx", "--local-offline"]
            with patch.object(rr, "query_review", return_value="review") as query:
                self.assertEqual(rr.main(args), 0)
                self.assertEqual(query.call_args.args[2], packet)
            evidence.write_text('[]', encoding="utf-8")
            with patch.object(rr, "query_review") as query:
                self.assertEqual(rr.main(args), 1)
                query.assert_not_called()

    # Cover the opening instruction passed to a Codex session.
    def test_launcher_passes_prompt_to_codex_only(self) -> None:
        """Append the prompt after -- and refuse it outside codex mode."""
        import launch_local_session as lls
        self.assertEqual(lls.build_codex_cmd(Path("/w"), "-review F-001")[-2:], ["--", "-review F-001"])
        self.assertNotIn("--", lls.build_codex_cmd(Path("/w")))
        self.assertEqual(lls.main(["--mode", "server", "--prompt", "x", "--dry-run"]), 2)

    # Cover the MLX one-shot review against an already running server.
    def test_launcher_mlx_review_reuses_only_the_requested_model(self) -> None:
        """Review on a matching server, refuse another model, start nothing."""
        import launch_local_session as lls
        args = lls.parse_args(["--mode", "review", "--review-input", "in.json", "--prompt=-check"])
        with patch.object(lls.subprocess, "Popen") as popen, patch.object(rr, "main", return_value=0) as review:
            with patch.object(lls, "served_models", return_value=["/m"]):
                self.assertEqual(lls.run_mlx_review(args, [], {}, model_path=Path("/m"), port=8091), 0)
            self.assertIn("--prompt=-check", review.call_args.args[0])
            with patch.object(lls, "served_models", return_value=["/other"]):
                with self.assertRaises(ValueError):
                    lls.run_mlx_review(args, [], {}, model_path=Path("/m"), port=8091)
            popen.assert_not_called()
            popen.return_value.poll.return_value = None
            quiet = Path(tempfile.mkdtemp())
            args = lls.parse_args(["--mode", "review", "--review-input", "in.json", "--cache-dir", str(quiet)])
            with patch.object(lls, "served_models", side_effect=[None, ["/m"]]), patch.object(lls.time, "sleep"):
                self.assertEqual(lls.run_mlx_review(args, [], {}, model_path=Path("/m"), port=8091), 0)
            popen.return_value.terminate.assert_not_called()
            with patch.object(lls, "served_models", side_effect=[None, ["/other"]]), patch.object(lls.time, "sleep"):
                with self.assertRaises(ValueError):
                    lls.run_mlx_review(args, [], {}, model_path=Path("/m"), port=8091)
            popen.return_value.terminate.assert_called_once()
            shutil.rmtree(quiet)
        args = lls.parse_args(["--mode", "chat"])
        with patch.object(lls.subprocess, "Popen") as popen, patch.object(lls, "served_models", return_value=["/m"]):
            with patch("builtins.input", side_effect=["r", "q"]):
                self.assertEqual(lls.run_mlx_review(args, [], {}, model_path=Path("/m"), port=8091), 0)
            popen.assert_not_called()

    # Cover the one-model-at-a-time guard.
    def test_launcher_refuses_a_second_model_server(self) -> None:
        """A listener on the other lane's port stops the start; a free port does not."""
        import socket
        import launch_local_session as lls
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            with self.assertRaisesRegex(ValueError, "only one model"):
                lls.require_port_free(port, "The MLX server")
        lls.require_port_free(port, "The MLX server")

    # Cover evidence attachment, masking and the refusal of summary-only packets.
    def test_review_input_requires_evidence_and_masks_secrets(self) -> None:
        """Refuse a packet with nothing to verify and attach numbered, masked lines."""
        with tempfile.TemporaryDirectory() as folder:
            packet = Path(folder) / "p.json"
            packet.write_text('{"finding_id":"F"}', encoding="utf-8")
            source = Path(folder) / "a.sh"
            source.write_text('x\npassword=hunter2\npassword=$PW\n', encoding="utf-8")
            args = ["--review-input", str(packet), "--backend", "mlx", "--local-offline"]
            with patch.object(rr, "query_review") as query:
                self.assertEqual(rr.main(args), 1)
                query.assert_not_called()
            with patch.object(rr, "query_review", return_value="VERDICT: SUPPORTED") as query:
                self.assertEqual(rr.main(args + ["--evidence", f"{source}:2-3"]), 0)
            sent = query.call_args.args[2]
            self.assertIn("2: password=[MASKED]", sent)
            self.assertIn("3: password=$PW", sent)
            self.assertNotIn("hunter2", sent)

    # Cover review report enforces loopback local flag and writes banner.
    def test_review_report_enforces_loopback_local_flag_and_writes_banner(self) -> None:
        """review_report.py requires --local-offline, blocks non-loopback, resolves --keydir-file, and stamps TEST_GENERATED."""
        with self.assertRaises(ValueError):
            rr.query_review("https://example.com/v1/chat/completions", "qwen4-cyber", "{}")

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            report_path = ws / "report.json"
            report_path.write_text('{"findings": []}', encoding="utf-8")
            key_dir = ws / "kdir"
            key_dir.mkdir()
            (key_dir / "key").write_text("local-key-123\n", encoding="utf-8")
            keydir_ptr = ws / "keydir.txt"
            keydir_ptr.write_text(str(key_dir), encoding="utf-8")

            with self.assertRaises(SystemExit):
                rr.main(["--report", str(report_path)])

            seen_auth: list[str | None] = []

            # Handle local requests for the test fixture.
            class OkHandler(http.server.BaseHTTPRequestHandler):
                """Handle local requests for the test fixture."""
                # Serve the synthetic response for this test.
                def do_POST(self) -> None:
                    """Serve the synthetic response for this test."""
                    seen_auth.append(self.headers.get("Authorization"))
                    self.rfile.read(int(self.headers.get("Content-Length", 0)))
                    body = json.dumps({"choices": [{"message": {"content": "## Review\nLooks solid."}}]}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                # Suppress request logging for this fixture.
                def log_message(self, *args: object) -> None:
                    """Suppress request logging for this fixture."""
                    pass

            with _LoopbackHTTPServer(("127.0.0.1", 0), OkHandler) as server:
                threading.Thread(target=server.serve_forever, daemon=True).start()
                try:
                    url = f"http://127.0.0.1:{server.server_port}/v1/chat/completions"
                    rc = rr.main([
                        "--report", str(report_path),
                        "--endpoint", url,
                        "--model", "qwen4-cyber",
                        "--keydir-file", str(keydir_ptr),
                        "--local-offline",
                    ])
                finally:
                    server.shutdown()

            self.assertEqual(rc, 0)
            self.assertEqual(seen_auth, ["Bearer local-key-123"])
            out_file = ws / "model-verification" / "qwen4-cyber-report-review.md"
            self.assertTrue(out_file.is_file())
            text = out_file.read_text(encoding="utf-8")
            self.assertIn("TEST_GENERATED", text)
            self.assertIn("## Review", text)
            compacted = json.loads(rr.compact_report_for_review(
                json.dumps({"assurance": "PARTIAL", "findings": [{"id": "F-1", "location": {"path": "a.py", "line": 7, "sha256": "0" * 64}}]})
            ))
            self.assertEqual(compacted["findings"][0]["location"], {"path": "a.py", "line": 7})

    # Cover review report explains context errors and marks cut answers.
    def test_review_report_explains_context_errors_and_marks_cut_answers(self) -> None:
        """A full context gives a plain error and exit 1; an answer cut at the limit says so."""
        replies = [
            (500, {"error": {"message": "Context size has been exceeded."}}),
            (200, {"choices": [{"finish_reason": "length", "message": {"content": "partial"}}]}),
            (200, {"choices": [{"finish_reason": "length", "message": {"content": None}}]}),
        ]

        # Handle local requests for the test fixture.
        class Handler(http.server.BaseHTTPRequestHandler):
            """Handle local requests for the test fixture."""
            # Serve the synthetic response for this test.
            def do_POST(self) -> None:
                """Serve the synthetic response for this test."""
                self.rfile.read(int(self.headers["Content-Length"]))
                status, body = replies.pop(0)
                self.send_response(status)
                self.end_headers()
                self.wfile.write(json.dumps(body).encode("utf-8"))

            # Suppress request logging for this fixture.
            def log_message(self, *args: object) -> None:
                """Suppress request logging for this fixture."""
                pass

        server = _LoopbackHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}/v1/chat/completions"
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / "report.json"
            report.write_text('{"findings": []}', encoding="utf-8")
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                code = rr.main(["--report", str(report), "--endpoint", url, "--local-offline"])
            self.assertEqual(code, 1)
            self.assertIn("--parallel 1", errors.getvalue())
            self.assertFalse((Path(folder) / "model-verification").exists())
        self.assertIn("Incomplete", rr.query_review(url, "m", "{}"))
        with self.assertRaisesRegex(ValueError, "before returning a final answer"):
            rr.query_review(url, "m", "{}")

    # Cover launch local session dry run creates key and codex config.
    def test_launch_local_session_dry_run_creates_key_and_codex_config(self) -> None:
        """launch_local_session.py creates 0600 key, isolated CODEX_HOME, and omits --reasoning off for codex."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "audit"
            ws.mkdir()
            cache = Path(tmp) / "cache"
            rc = lls.main([
                "--mode", "codex",
                "--workspace", str(ws),
                "--cache-dir", str(cache),
                "--model-path", str(Path(tmp) / "fake.gguf"),
                "--dry-run",
            ])
            self.assertEqual(rc, 0)
            key_file = cache / "key"
            self.assertTrue(key_file.is_file())
            self.assertEqual(key_file.stat().st_mode & 0o777, 0o600)
            cfg = (cache / "codex-home" / "config.toml").read_text(encoding="utf-8")
            self.assertIn("requires_openai_auth = false", cfg)
            self.assertIn("model_context_window = 131072", cfg)
            self.assertIn("model_auto_compact_token_limit =", cfg)
            self.assertIn("http://127.0.0.1:8090/v1", cfg)
            srv_cmd = lls.build_server_cmd(Path("m.gguf"), key_file, port=8090, ctx_size=131072, ngl=99, reasoning=None, kv_quant="q4_0")
            self.assertNotIn("--reasoning", srv_cmd)
            self.assertIn("131072", srv_cmd)
            self.assertIn("q4_0", srv_cmd)

    # Cover plan and refresh verification tests.
    def test_plan_and_refresh_verification_tests(self) -> None:
        """plan_verification_tests creates bounded prompts, README launch commands, and refreshes status safely."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "audit"
            ws.mkdir()
            report = ws / "report.json"
            report.write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "id": "F-001",
                                "title": "Plaintext boot properties",
                                "severity": "HIGH",
                                "evidence_status": "CONFIRMED",
                                "verification": "STATIC_PROVEN",
                                "location": {"path": "scripts/apply.sh"},
                                "proof": [{"path": "config/boot.properties"}],
                            },
                            {
                                "id": "F-002",
                                "title": "Unrestricted URL params",
                                "severity": "HIGH",
                                "evidence_status": "SUSPECTED",
                                "verification": "NOT_VERIFIED",
                                "location": {"path": "config/formsweb.cfg"},
                                "proof": [],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            rc = pvt.main(["--report", str(report), "--source-root", "/repo"])
            self.assertEqual(rc, 0)
            vt_dir = ws / "verification-tests"
            prompt1 = vt_dir / "01-verify-F-001.md"
            self.assertTrue(prompt1.is_file())
            self.assertIn("/repo/scripts/apply.sh", prompt1.read_text(encoding="utf-8"))
            readme = (vt_dir / "README.md").read_text(encoding="utf-8")
            self.assertIn("0 Completed / 2 Pending", readme)
            self.assertIn("scripts/launch_local_session.py", readme)
            self.assertIn("scripts/review_report.py", readme)
            self.assertIn("--backend mlx", readme)
            self.assertNotIn("./run-codex.sh", readme)

            (vt_dir / "README.md").write_text(readme + "\n## My notes\nkeep me\n", encoding="utf-8")
            pvt.refresh_readme_status(vt_dir)
            self.assertIn("keep me", (vt_dir / "README.md").read_text(encoding="utf-8"))

            # Edit prompt1, add F-001 result, and verify --refresh-status preserves custom prompt text
            prompt1.write_text("# custom edited prompt\n", encoding="utf-8")
            (vt_dir / "results" / "F-001-result.md").write_text("PROVEN\n", encoding="utf-8")
            rc2 = pvt.main(["--output-dir", str(vt_dir), "--refresh-status"])
            self.assertEqual(rc2, 0)
            self.assertEqual(prompt1.read_text(encoding="utf-8"), "# custom edited prompt\n")
            readme2 = (vt_dir / "README.md").read_text(encoding="utf-8")
            self.assertIn("1 Completed / 1 Pending", readme2)
            self.assertIn("[F-001-result.md](results/F-001-result.md)", readme2)

    # Cover apply verification results enforces analyst approval and reconciles.
    def test_apply_verification_results_enforces_analyst_approval_and_reconciles(self) -> None:
        """apply_verification_results never auto-confirms and emits reconcile_report.py-compatible changes."""
        reconcile_dir = ROOT.parent / "forensic-code-auditor" / "scripts"
        sys.path.insert(0, str(reconcile_dir))
        import reconcile_report as rec

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "audit"
            ws.mkdir()
            report_path = ws / "report.json"
            report_data = {
                "findings": [
                    {
                        "id": "F-001",
                        "title": "Demo finding",
                        "severity": "HIGH",
                        "evidence_status": "SUSPECTED",
                        "verification": "NOT_VERIFIED",
                        "location": {"path": "app.py"},
                        "proof": [],
                    }
                ],
                "operations": [],
                "scope": {"categories": []},
            }
            report_path.write_text(json.dumps(report_data), encoding="utf-8")
            pvt.plan_verification_suite(report_path)
            vt_dir = ws / "verification-tests"
            result_file = vt_dir / "results" / "F-001-result.md"
            result_file.write_text("F-001: PROVEN\n", encoding="utf-8")

            adj_path = vt_dir / "adjudications.json"
            self.assertEqual(
                avr.main(["--manifest", str(vt_dir / "verification-manifest.json"), "--init-adjudications", str(adj_path)]),
                0,
            )
            adj = json.loads(adj_path.read_text(encoding="utf-8"))
            self.assertFalse(adj["decisions"][0]["analyst_approved"])

            # Unapproved decision must be skipped (zero upserts)
            changes_empty, skipped = avr.build_reconcile_changes(
                report_path, vt_dir / "verification-manifest.json", adj_path
            )
            self.assertEqual(changes_empty["upsert_findings"], [])
            self.assertEqual(skipped, ["F-001"])

            # Approved without reviewer must fail closed
            adj["decisions"][0]["analyst_approved"] = True
            adj["decisions"][0]["evidence_status"] = "CONFIRMED"
            adj["decisions"][0]["verification"] = "DYNAMIC_REPRODUCED"
            adj_path.write_text(json.dumps(adj), encoding="utf-8")
            with self.assertRaises(ValueError):
                avr.build_reconcile_changes(report_path, vt_dir / "verification-manifest.json", adj_path)

            # Approved with reviewer produces valid reconcile_report.py payload
            adj["decisions"][0]["reviewer"] = "analyst@local"
            adj["decisions"][0]["summary"] = "Verified locally with positive and negative controls."
            adj_path.write_text(json.dumps(adj), encoding="utf-8")
            out_changes = vt_dir / "reconcile-changes.json"
            rc = avr.main(
                [
                    "--report", str(report_path),
                    "--manifest", str(vt_dir / "verification-manifest.json"),
                    "--adjudications", str(adj_path),
                    "--output", str(out_changes),
                    "--refresh-readme",
                ]
            )
            self.assertEqual(rc, 0)
            reconciled = rec.apply_changes(report_data, json.loads(out_changes.read_text(encoding="utf-8")))
            self.assertEqual(reconciled["findings"][0]["evidence_status"], "CONFIRMED")
            self.assertEqual(reconciled["findings"][0]["verification"], "DYNAMIC_REPRODUCED")
            self.assertEqual(
                reconciled["findings"][0]["proof"][0]["sha256"],
                hashlib.sha256(b"F-001: PROVEN\n").hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
