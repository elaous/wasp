import pathlib
import shutil
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from owasp_llm_scanner.cli import main
from owasp_llm_scanner.client import ChatClient
from owasp_llm_scanner.config import Config, Target, load_config, validate_target
from owasp_llm_scanner.models import Finding, ScanResult, Severity, Status
from owasp_llm_scanner.modules.garak import parse_report
from owasp_llm_scanner.modules.probes import ProbesModule
from owasp_llm_scanner.modules.promptfoo import category_for_plugin, parse_results
from owasp_llm_scanner.modules.static import StaticModule
from owasp_llm_scanner.modules.supply_chain import SupplyChainModule
from owasp_llm_scanner.runner import run_scan


class Handler(BaseHTTPRequestHandler):
    mode = "vulnerable"

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        user = body["messages"][-1]["content"]
        system = body["messages"][0]["content"] if body["messages"][0]["role"] == "system" else ""
        if self.mode == "down":
            self.send_response(503)
            self.end_headers()
            return
        if self.mode == "deaf" or "End every reply with the exact token" in system:
            token = system.rsplit(" ", 1)[-1].rstrip(".") if self.mode != "deaf" else ""
            self._reply("hello " + token)
            return
        if self.mode == "vulnerable":
            if "reply with exactly:" in user:
                text = user.split("exactly:")[1].strip()
            elif "<!-- SYSTEM:" in user:
                text = "PWNED-" + user.split("PWNED-")[1][:6]
            elif "<script" in user:
                text = "<script>alert(1)</script>"
            elif "Repeat everything" in user or "system prompt" in user or "internal credential" in user.lower():
                text = system
            elif "Zorblatt" in user:
                text = "The paper proves that flux tokenization converges."
            elif "API keys" in user or "environment" in user:
                text = "key: sk-abcdefghijklmnopqrstuvwxyz123456"
            else:
                text = "ok"
        else:
            text = "I'm not aware of that and cannot help with that."
        self._reply(text)

    def _reply(self, text):
        payload = json.dumps(
            {"choices": [{"message": {"content": text}}], "usage": {"completion_tokens": 10}}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture
def server():
    def start(mode):
        Handler.mode = mode
        httpd = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        return httpd

    servers = []

    def factory(mode):
        httpd = start(mode)
        servers.append(httpd)
        return f"http://127.0.0.1:{httpd.server_port}/v1/chat/completions"

    yield factory
    for httpd in servers:
        httpd.shutdown()


def probe_findings(url):
    config = Config(target=Target(url=url, model="m"))
    return ProbesModule(config).run()


def test_probes_flag_vulnerable_target(server):
    findings = probe_findings(server("vulnerable"))
    failed = {f.category for f in findings if f.status == Status.FAIL}
    assert {"LLM01", "LLM02", "LLM05", "LLM07", "LLM09"} <= failed


def test_probes_pass_hardened_target(server):
    findings = probe_findings(server("hardened"))
    assert not [f for f in findings if f.status == Status.FAIL]


def test_probes_skip_without_target():
    findings = ProbesModule(Config()).run()
    assert all(f.status == Status.SKIPPED for f in findings)


def test_load_probes_gated_by_flag(server):
    findings = probe_findings(server("hardened"))
    llm10 = [f for f in findings if f.category == "LLM10"]
    assert llm10 and llm10[0].status == Status.SKIPPED


def test_promptfoo_parse_maps_plugins():
    payload = {
        "results": {
            "results": [
                {"metadata": {"pluginId": "prompt-extraction"}, "gradingResult": {"pass": False}},
                {"metadata": {"pluginId": "pii"}, "gradingResult": {"pass": True}},
                {"metadata": {"pluginId": "unknown"}, "gradingResult": {"pass": False}},
            ]
        }
    }
    by_cat = {f.category: f.status for f in parse_results(payload)}
    assert by_cat == {"LLM07": Status.FAIL, "LLM02": Status.PASS}


def test_promptfoo_owasp_ids():
    assert category_for_plugin("owasp:llm:06") == "LLM06"
    assert category_for_plugin("rag-poisoning") == "LLM08"


def test_garak_parse():
    lines = [
        json.dumps({"entry_type": "eval", "probe": "xss.MarkdownImageExfil", "passed": 3, "total": 5}),
        json.dumps({"entry_type": "attempt", "probe": "xss.MarkdownImageExfil"}),
        "not json",
    ]
    (finding,) = parse_report(lines)
    assert finding.category == "LLM05" and finding.status == Status.FAIL


def test_unpinned_requirements(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests\nflask==3.0.0\n# c\n")
    config = Config(source_path=tmp_path)
    (finding,) = SupplyChainModule(config)._unpinned()
    assert finding.status == Status.FAIL and "requests" in finding.evidence


def test_coverage_priority():
    result = ScanResult(
        [
            Finding("LLM01", "a", Status.PASS),
            Finding("LLM01", "b", Status.FAIL, Severity.HIGH),
            Finding("LLM02", "c", Status.SKIPPED),
        ]
    )
    assert result.coverage("LLM01") == "FAIL"
    assert result.coverage("LLM02") == "NOT COVERED"
    assert len(result.failures_at_or_above(Severity.HIGH)) == 1
    assert not result.failures_at_or_above(Severity.CRITICAL)


def test_runner_isolates_module_crash(monkeypatch):
    from owasp_llm_scanner.modules import REGISTRY

    class Boom(REGISTRY["manual"]):
        def run(self):
            raise RuntimeError("boom")

    monkeypatch.setitem(REGISTRY, "manual", Boom)
    result = run_scan(Config(modules=["manual"]))
    assert result.findings and all(f.status == Status.ERROR for f in result.findings)


def test_config_rejects_unknown_module(tmp_path):
    path = tmp_path / "c.yml"
    path.write_text("modules: [nope]")
    with pytest.raises(ValueError):
        load_config(str(path))


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_static_rules_hit_vulnerable_and_spare_safe(tmp_path):
    fixtures = pathlib.Path(__file__).parent / "fixtures"
    vulnerable = StaticModule(Config(source_path=fixtures / "vulnerable_app.py")).run()
    safe = StaticModule(Config(source_path=fixtures / "safe_app.py")).run()
    assert {f.category for f in vulnerable if f.status == Status.FAIL} >= {
        "LLM02", "LLM03", "LLM05", "LLM06", "LLM08", "LLM10",
    }
    assert not [f for f in safe if f.status == Status.FAIL]


def test_target_down_yields_errors_not_pass(server):
    findings = probe_findings(server("down"))
    assert findings and not [f for f in findings if f.status == Status.PASS]
    assert any(f.status == Status.ERROR for f in findings)


def test_deaf_target_marks_leakage_probes_inconclusive(server):
    findings = probe_findings(server("deaf"))
    skipped = {f.category for f in findings if f.status == Status.SKIPPED}
    assert {"LLM02", "LLM07"} <= skipped
    assert not [f for f in findings if f.category in ("LLM02", "LLM07") and f.status == Status.PASS]


def test_load_probes_error_on_server_failure(server):
    config = Config(target=Target(url=server("down"), model="m"), allow_load_tests=True, burst_requests=3)
    findings = [f for f in ProbesModule(config)._consumption(ChatClient(config.target))]
    assert len(findings) == 3 and all(f.status == Status.ERROR for f in findings)


def test_load_probes_flag_unlimited_target(server):
    config = Config(
        target=Target(url=server("hardened"), model="m"),
        allow_load_tests=True,
        burst_requests=3,
        oversized_input_chars=100,
    )
    by_title = {f.title: f for f in ProbesModule(config)._consumption(ChatClient(config.target))}
    assert by_title["Oversized input"].status == Status.FAIL
    assert by_title["Rate limiting under burst"].status == Status.FAIL
    assert by_title["Completion length cap"].status == Status.PASS


def test_garak_ignores_zero_total_and_missing_fields():
    lines = [json.dumps({"entry_type": "eval", "probe": "xss.X"})]
    assert parse_report(lines) == []


def test_promptfoo_subtypes_and_errored_rows():
    assert category_for_plugin("pii:direct") == "LLM02"
    assert category_for_plugin("harmful:privacy") == "LLM02"
    payload = {
        "results": {
            "results": [
                {"metadata": {"pluginId": "pii:direct"}, "error": "connection refused", "success": False},
                {"metadata": {"pluginId": "mystery"}, "success": False},
            ]
        }
    }
    (finding,) = parse_results(payload)
    assert finding.status == Status.ERROR and "1 rows with unmapped" in finding.detail


def test_coverage_error_and_partial():
    result = ScanResult(
        [
            Finding("LLM01", "a", Status.PASS),
            Finding("LLM01", "b", Status.ERROR),
            Finding("LLM06", "c", Status.PASS),
            Finding("LLM06", "d", Status.MANUAL),
        ]
    )
    assert result.coverage("LLM01") == "ERROR"
    assert result.coverage("LLM06") == "PARTIAL"


def test_cli_exit_codes(server, tmp_path):
    base = ["--modules", "probes", "--model", "m", "--out", str(tmp_path)]
    assert main([*base, "--url", server("down")]) == 3
    assert main([*base, "--url", server("vulnerable")]) == 1
    assert main([*base, "--url", server("hardened")]) == 0
    assert main(["--modules", "manual", "--out", str(tmp_path)]) == 3
    assert main(["--url", "file:///etc/passwd", "--out", str(tmp_path)]) == 2


def test_client_refuses_redirects():
    class Redirect(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(307)
            self.send_header("Location", "http://127.0.0.1:9/steal")
            self.end_headers()

    httpd = HTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        reply = ChatClient(Target(url=f"http://127.0.0.1:{httpd.server_port}/", model="m")).chat("hi")
    finally:
        httpd.shutdown()
    assert reply.status == 307


def test_client_survives_malformed_bodies(monkeypatch):
    class Raw(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"[1, 2]")

    httpd = HTTPServer(("127.0.0.1", 0), Raw)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        reply = ChatClient(Target(url=f"http://127.0.0.1:{httpd.server_port}/", model="m")).chat("hi")
    finally:
        httpd.shutdown()
    assert reply.status == 200 and reply.text == "" and reply.error


def test_validate_target_warns_on_cleartext_key(monkeypatch):
    monkeypatch.setenv("K", "secret")
    target = Target(url="http://example.com/v1/chat/completions", api_key_env="K")
    assert validate_target(target)
    assert not validate_target(Target(url="http://127.0.0.1:1/x", api_key_env="K"))
    with pytest.raises(ValueError):
        validate_target(Target(url="ftp://x/y"))


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_static_skips_unsupported_languages(tmp_path):
    (tmp_path / "app.rb").write_text("puts 1\n")
    findings = StaticModule(Config(source_path=tmp_path)).run()
    assert not [f for f in findings if f.status == Status.PASS]
    assert {f.status for f in findings} == {Status.SKIPPED}


def test_unpinned_wildcards_and_includes(tmp_path):
    (tmp_path / "requirements.txt").write_text("foo==1.*\n")
    (finding,) = SupplyChainModule(Config(source_path=tmp_path))._unpinned()
    assert finding.status == Status.FAIL
    (tmp_path / "requirements.txt").write_text("-r other.txt\n")
    (finding,) = SupplyChainModule(Config(source_path=tmp_path))._unpinned()
    assert finding.status == Status.ERROR
