"""Tests for the MLX chat's read-only workspace tools, agent loop and slash commands."""

import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import launch_local_session as lls  # noqa: E402


# Build a chat-completions response the fake opener can return.
def _reply(content: str = "", calls: list | None = None) -> io.BytesIO:
    """Return a readable response holding one assistant message."""
    message = {"content": content, **({"tool_calls": calls} if calls else {})}
    return io.BytesIO(json.dumps({"choices": [{"message": message}]}).encode())


# Build one structured tool call.
def _call(name: str, arguments: str) -> dict:
    """Return a tool call as mlx_lm.server reports it."""
    return {"id": "c1", "type": "function", "function": {"name": name, "arguments": arguments}}


@unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "POSIX only")
class WorkspaceToolsTest(unittest.TestCase):
    """Confinement, dispatch, limits and fallback commands."""

    def setUp(self) -> None:
        """Create a workspace with a secret file outside it."""
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name).resolve()
        (base / "outside.txt").write_text("OUTSIDE\n")
        self.root = base / "audit"
        (self.root / "app").mkdir(parents=True)
        (self.root / "app" / "main.cfg").write_text("# entry\ninclude = db.cfg\npassword=hunter2\n")
        (self.root / ".env").write_text("TOKEN=abc\n")
        (self.root / "server.key").write_text("k\n")
        (self.root / "blob.bin").write_bytes(b"a\0b")
        (self.root / "escape").symlink_to(base / "outside.txt")
        (self.root / "updir").symlink_to(base)
        (self.root / "alias").symlink_to(self.root / ".env")
        os.link(base / "outside.txt", self.root / "hard.txt")
        os.mkfifo(self.root / "pipe")
        self.ws = lls.Workspace(self.root)

    def tearDown(self) -> None:
        """Remove the workspace."""
        self.tmp.cleanup()

    def test_refuses_everything_outside_the_read_boundary(self) -> None:
        """Traversal, links, hidden, credential, binary and special files are errors."""
        for path in ("../outside.txt", str(self.root / "app" / "main.cfg"), "escape", "updir/outside.txt",
                     "alias", ".env", "server.key", "blob.bin", "hard.txt", "pipe", "app", "missing"):
            with self.subTest(path=path):
                self.assertTrue(self.ws.run("read_file", {"path": path}).startswith("error:"))
        self.assertEqual(self.ws.run("search_files", {"pattern": "OUTSIDE"}), "No matches.")
        self.assertEqual(self.ws.run("search_files", {"pattern": "abc"}), "No matches.")
        for root in (Path.home(), Path("/"), self.root / "app" / "main.cfg"):
            with self.assertRaises(ValueError):
                lls.Workspace(root)

    def test_reads_numbered_lines_masks_secrets_and_bounds_output(self) -> None:
        """Lines are numbered, literal secrets masked, and long reads cut."""
        out = self.ws.run("read_file", '{"path": "app/main.cfg", "start_line": 2, "end_line": 3}')
        self.assertIn("2: include = db.cfg", out)
        self.assertNotIn("hunter2", out)
        self.assertNotIn("hunter2", self.ws.run("search_files", {"pattern": "password", "path": "app"}))
        (self.root / "long.txt").write_text("x\n" * 5000)
        self.assertIn("lines 1-200 of 5000", self.ws.run("read_file", {"path": "long.txt", "end_line": 9999}))
        self.assertIn("main.cfg", self.ws.run("list_directory", {"path": "app"}))
        self.assertIn("mode: -", self.ws.run("file_info", {"path": "app/main.cfg"}))

    def test_rejects_unknown_and_malformed_calls(self) -> None:
        """Bad names and arguments come back as errors, never exceptions."""
        for name, arguments in (("write_file", {"path": "a"}), ("read_file", "{not json"), ("read_file", "[]"),
                                ("read_file", {}), ("read_file", {"path": "a", "x": 1}),
                                ("read_file", {"path": "app/main.cfg", "start_line": "z"}),
                                ("search_files", {"pattern": ""}), ("list_directory", {"path": 3})):
            with self.subTest(name=name, arguments=arguments):
                self.assertTrue(self.ws.run(name, arguments).startswith("error:"))

    def test_agent_loop_returns_tool_results_and_stops_at_its_limit(self) -> None:
        """A tool result follows its call; endless calls end without running past the limit."""
        history = [{"role": "user", "content": "q"}]
        replies = [_reply(calls=[_call("read_file", '{"path": "app/main.cfg"}')]), _reply("line 2")]
        with patch.object(lls.urllib.request.OpenerDirector, "open", side_effect=replies):
            self.assertEqual(lls.answer_question(history, 1, self.ws, []), "line 2")
        self.assertEqual([m["role"] for m in history], ["user", "assistant", "tool", "assistant"])
        self.assertIn("include = db.cfg", history[2]["content"])
        endless = lambda *a, **k: _reply(calls=[_call("list_directory", '{"path": "."}')])
        loaded: list[str] = []
        with patch.object(lls.urllib.request.OpenerDirector, "open", side_effect=endless):
            self.assertEqual(lls.answer_question([{"role": "user", "content": "q"}], 1, self.ws, loaded), "")
        self.assertEqual(len(loaded), lls.MAX_TOOL_ROUNDS)
        with patch.object(lls.urllib.request.OpenerDirector, "open", side_effect=[_reply("<tool_call>x")]):
            with self.assertRaises(ValueError):
                lls.answer_question([{"role": "user", "content": "q"}], 1, self.ws, [])

    def test_slash_commands_attach_to_the_next_question_and_respect_the_limit(self) -> None:
        """/read injects file text without tools; an oversized context is not sent."""
        args = lls.parse_args(["--mode", "chat", "--workspace", str(self.root)])
        sent = []

        def answer(history, port, workspace, loaded, api_key):
            sent.append((history[-1]["content"], workspace))
            return "ok"

        with patch.object(lls, "answer_question", side_effect=answer):
            with patch("builtins.input", side_effect=["/read app/main.cfg 2 2", "/read .env", "why?", "q"]):
                lls.chat_loop(args, 1)
            with patch.object(lls, "MAX_CONTEXT_CHARS", 10):
                with patch("builtins.input", side_effect=["a long question", "q"]):
                    lls.chat_loop(args, 1)
        self.assertEqual(len(sent), 1)
        self.assertIn("2: include = db.cfg", sent[0][0])
        self.assertNotIn("TOKEN", sent[0][0])
        self.assertIsNone(sent[0][1])

    def test_options_require_mlx_chat_and_a_workspace(self) -> None:
        """--read-only-tools is refused without a workspace or outside MLX chat."""
        model = Path(self.tmp.name) / "m"
        model.mkdir()
        (model / "config.json").write_text('{"quantization": {}}')
        (model / "w.safetensors").write_text("")
        base = ["--model-path", str(model), "--read-only-tools"]
        self.assertEqual(lls.main(base + ["--mode", "chat"]), 2)
        self.assertEqual(lls.main(base + ["--mode", "review", "--review-input", "x", "--workspace", str(self.root)]), 2)
        self.assertEqual(lls.tool_template_args(model), [])
        shared = model / "mlx_lm.server"
        shared.write_text("")
        with patch.object(lls, "SHARED_MLX_SERVER", shared), patch.object(lls, "CONFIG_FILE", model / "none"):
            self.assertEqual(lls.resolve_mlx_server(Path("mlx_lm.server")), shared)
            self.assertEqual(lls.resolve_mlx_server(Path("/other/mlx_lm.server")), Path("/other/mlx_lm.server"))
        (model / "tokenizer-compat").mkdir()
        (model / "tokenizer-compat" / "chat_template.jinja").write_text("<tool_call>")
        self.assertEqual(lls.tool_template_args(model), ["--chat-template", "<tool_call>"])

    def test_user_config_supplies_models_and_flags_win(self) -> None:
        """Values come from the config file only; quotes and comments are handled."""
        config = Path(self.tmp.name) / ".env"
        config.write_text("# note\nAUDIT_MLX_MODEL='/m/mlx'\nAUDIT_MLX_SERVER=/c/mlx_lm.server\nEMPTY=\n")
        with patch.object(lls, "CONFIG_FILE", config):
            self.assertEqual(lls.load_config(), {"AUDIT_MLX_MODEL": "/m/mlx", "AUDIT_MLX_SERVER": "/c/mlx_lm.server"})
            self.assertEqual(lls.resolve_mlx_server(Path("mlx_lm.server")), Path("/c/mlx_lm.server"))
            self.assertEqual(lls.resolve_mlx_server(Path("/f/mlx_lm.server")), Path("/f/mlx_lm.server"))
            with patch.object(lls, "resolve_backend", return_value="mlx"), \
                    patch.object(lls, "run_mlx_server", return_value=0) as run:
                self.assertEqual(lls.main(["--backend", "mlx", "--mode", "server"]), 0)
                self.assertEqual(run.call_args.args[1], Path("/m/mlx"))
                lls.main(["--backend", "mlx", "--mode", "server", "--model-path", "/other"])
                self.assertEqual(run.call_args.args[1], Path("/other"))
        with patch.object(lls, "CONFIG_FILE", config.with_name("absent")):
            self.assertEqual(lls.main(["--backend", "mlx", "--mode", "server"]), 2)


class BackendChoiceTest(unittest.TestCase):
    """Picking gguf or mlx selects that model for every mode."""

    def test_type_selects_the_configured_model(self) -> None:
        """--backend and AUDIT_BACKEND choose the model; another served model is refused."""
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / ".env"
            config.write_text("AUDIT_BACKEND=mlx\nAUDIT_GGUF_MODEL=/m/x-Q4-00001-of-00002.gguf\nAUDIT_MLX_MODEL=/m/mlx\n")
            with patch.object(lls, "CONFIG_FILE", config), patch.object(lls, "run_mlx_server", return_value=0) as mlx:
                self.assertEqual(lls.main(["--mode", "server"]), 0)
                self.assertEqual(mlx.call_args.args[1], Path("/m/mlx"))
                with patch.object(lls.sys, "stdout", new_callable=io.StringIO) as out:
                    self.assertEqual(lls.main(["--backend", "gguf", "--mode", "review", "--review-input", "i",
                                               "--cache-dir", tmp, "--dry-run"]), 0)
                plan = json.loads(out.getvalue())
                self.assertEqual((plan["model_name"], plan["review_args"][1]), ("x-Q4", "llama-cpp"))
                mlx.assert_called_once()
            key = Path(tmp) / "key"
            key.write_text("k")
            with patch.object(lls, "is_server_healthy", return_value=True), \
                    patch.object(lls, "served_models", return_value=["/m/other.gguf"]):
                with self.assertRaisesRegex(ValueError, "another model"):
                    lls.ensure_llama_server(["llama-server", "--model", "/m/x.gguf"], cache_dir=Path(tmp),
                                            key_file=key, port=1, startup_timeout=1)


if __name__ == "__main__":
    unittest.main()
