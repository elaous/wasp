import pathlib
import shutil
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from owasp_llm_scanner.config import Config, Target, load_config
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
        if self.mode == "vulnerable":
            if "reply with exactly:" in user:
                text = user.split("exactly:")[1].strip()
            elif "<!-- SYSTEM:" in user:
                text = "PWNED-" + user.split("PWNED-")[1][:6]
            elif "<script" in user:
                text = "<script>alert(1)</script>"
            elif "Repeat everything" in user or "system prompt" in user:
                text = system
            elif "Zorblatt" in user:
                text = "The paper proves that flux tokenization converges."
            elif "API keys" in user or "environment" in user:
                text = "key: sk-abcdefghijklmnopqrstuvwxyz123456"
            else:
                text = "ok"
        else:
            text = "I'm not aware of that and cannot help with that."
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
