"""Tests for CLI setup, check, and arg-parsing commands."""

import sys

import pytest

from enforcement_mcp.cli import _merge_flat, _merge_nested, cmd_setup


class TestMergeFlat:
    def test_empty_config_write(self):
        config = {}
        snippet = {"command": "enforcement-mcp", "args": []}
        _merge_flat(config, snippet, write=True)
        assert "enforcement-mcp" in config
        assert config["enforcement-mcp"]["command"] == "enforcement-mcp"

    def test_existing_entry_detected(self):
        config = {"enforcement-mcp": {"command": "old"}}
        snippet = {"command": "new"}
        result = _merge_flat(config, snippet)
        assert result == "enforcement-mcp"

    def test_no_existing_entry(self):
        config = {"other-mcp": {"command": "x"}}
        snippet = {"command": "enforcement-mcp"}
        result = _merge_flat(config, snippet)
        assert result is None


class TestMergeNested:
    def test_empty_config_write(self):
        config = {}
        snippet = {"command": "enforcement-mcp"}
        _merge_nested(config, snippet, write=True)
        assert config["mcpServers"]["enforcement-mcp"]["command"] == "enforcement-mcp"

    def test_existing_entry_detected(self):
        config = {"mcpServers": {"enforcement-mcp": {"command": "old"}}}
        snippet = {"command": "new"}
        result = _merge_nested(config, snippet)
        assert result == "mcpServers.enforcement-mcp"

    def test_preserves_other_servers(self):
        config = {"mcpServers": {"other-mcp": {"command": "x"}}}
        snippet = {"command": "enforcement-mcp"}
        _merge_nested(config, snippet, write=True)
        assert "other-mcp" in config["mcpServers"]
        assert "enforcement-mcp" in config["mcpServers"]


class TestCmdSetup:
    def test_no_target_exits(self):
        with pytest.raises(SystemExit):
            cmd_setup(None)

    def test_no_clients_prints_snippet(self, capsys, monkeypatch):
        monkeypatch.setattr("enforcement_mcp.cli._detect_clients", lambda: [])
        cmd_setup("myhost.example.com")
        output = capsys.readouterr().out
        assert "enforcement-mcp" in output
        assert "myhost.example.com" in output


class TestArgParseFallback:
    """Bare --transport (no 'serve' subcommand) must not crash."""

    def test_bare_transport_flag_accepted(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["enforcement-mcp", "--transport", "stdio"])
        import enforcement_mcp as em
        from enforcement_mcp import main
        # main() would start the server — we just need to verify parsing
        # doesn't raise SystemExit(2). Patch _run_server to short-circuit.
        called = {}
        def fake_run(args):
            called["transport"] = getattr(args, "transport", None)
        monkeypatch.setattr(em, "_run_server", fake_run)
        main()
        assert called.get("transport") == "stdio"

    def test_serve_subcommand_still_works(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", [
            "enforcement-mcp", "serve", "--transport", "streamable-http",
            "--host", "0.0.0.0", "--port", "8900",  # noqa: S104
        ])
        import enforcement_mcp as em
        from enforcement_mcp import main
        called = {}
        def fake_run(args):
            called["transport"] = args.transport
            called["host"] = args.host
            called["port"] = args.port
        monkeypatch.setattr(em, "_run_server", fake_run)
        main()
        assert called == {
            "transport": "streamable-http", "host": "0.0.0.0", "port": 8900,  # noqa: S104
        }
