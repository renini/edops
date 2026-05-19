"""End-to-end CLI tests using typer.testing.CliRunner.

Drives the typer app in-process and asserts on stdout / exit code. Real HTTP
calls are intercepted by respx using fixtures captured from a live Elastic
Stack 9.3.3 cluster.

Assertions are deliberately loose (presence of agent IDs, hostnames, JSON
parseability, exit codes) — not exact column headers — so cosmetic refactors of
the Rich rendering don't trigger spurious test failures.
"""
import json

import httpx
import respx
from typer.testing import CliRunner

from edops.cli import app
from tests.conftest import ACTION_ID, AGENT_ID, BASE_URL, load_fixture

runner = CliRunner()


def _url(path: str) -> str:
    return f"{BASE_URL}{path}"


# ── agents ────────────────────────────────────────────────────────────────────

@respx.mock
def test_agents_lists_endpoints(cli_env):
    respx.get(_url("/api/fleet/agents")).mock(
        return_value=httpx.Response(200, json=load_fixture("fleet_agents.json"))
    )

    result = runner.invoke(app, ["agents"])

    assert result.exit_code == 0, result.output
    assert "workstation-lin-01" in result.output
    assert "workstation-win-01" in result.output


@respx.mock
def test_agents_json_output(cli_env):
    respx.get(_url("/api/fleet/agents")).mock(
        return_value=httpx.Response(200, json=load_fixture("fleet_agents.json"))
    )

    result = runner.invoke(app, ["agents", "--json"])

    assert result.exit_code == 0, result.output
    parsed = json.loads(result.stdout)
    assert "items" in parsed
    assert len(parsed["items"]) == 2


@respx.mock
def test_agents_empty_result(cli_env):
    respx.get(_url("/api/fleet/agents")).mock(
        return_value=httpx.Response(200, json={"items": [], "total": 0, "page": 1, "perPage": 50})
    )

    result = runner.invoke(app, ["agents", "nonexistent-host"])

    assert result.exit_code == 0, result.output
    assert "No agents found" in result.output


# ── metadata ──────────────────────────────────────────────────────────────────

@respx.mock
def test_metadata_shows_host(cli_env):
    respx.get(_url(f"/api/endpoint/metadata/{AGENT_ID}")).mock(
        return_value=httpx.Response(200, json=load_fixture("endpoint_metadata.json"))
    )

    result = runner.invoke(app, ["metadata", AGENT_ID])

    assert result.exit_code == 0, result.output
    assert "workstation-lin-01" in result.output


@respx.mock
def test_metadata_json_output(cli_env):
    respx.get(_url(f"/api/endpoint/metadata/{AGENT_ID}")).mock(
        return_value=httpx.Response(200, json=load_fixture("endpoint_metadata.json"))
    )

    result = runner.invoke(app, ["metadata", AGENT_ID, "--json"])

    assert result.exit_code == 0, result.output
    parsed = json.loads(result.stdout)
    assert parsed["metadata"]["agent"]["id"] == AGENT_ID


# ── alerts ────────────────────────────────────────────────────────────────────

@respx.mock
def test_alerts_lists(cli_env):
    respx.post(_url("/api/detection_engine/signals/search")).mock(
        return_value=httpx.Response(200, json=load_fixture("alerts_with_hits.json"))
    )

    result = runner.invoke(app, ["alerts"])

    assert result.exit_code == 0, result.output
    assert "Alerts" in result.output


@respx.mock
def test_alerts_json_output(cli_env):
    respx.post(_url("/api/detection_engine/signals/search")).mock(
        return_value=httpx.Response(200, json=load_fixture("alerts_with_hits.json"))
    )

    result = runner.invoke(app, ["alerts", "--json"])

    assert result.exit_code == 0, result.output
    parsed = json.loads(result.stdout)
    assert "hits" in parsed


# ── isolate ───────────────────────────────────────────────────────────────────

def _action_response(command: str = "isolate") -> dict:
    return {
        "data": {
            "id": ACTION_ID,
            "command": command,
            "status": "pending",
            "agents": [AGENT_ID],
            "startedAt": "2026-05-19T00:00:00Z",
        }
    }


@respx.mock
def test_isolate_happy_path(cli_env):
    respx.post(_url("/api/endpoint/action/isolate")).mock(
        return_value=httpx.Response(200, json=_action_response("isolate"))
    )

    result = runner.invoke(app, ["isolate", AGENT_ID, "--comment", "INC-TEST"])

    assert result.exit_code == 0, result.output
    assert ACTION_ID in result.output


def test_isolate_rejected_when_comment_required(cli_env):
    # Default Config has require_comment=True; the CLI must abort before any HTTP.
    # respx is intentionally NOT active here — a leaked request would raise.
    result = runner.invoke(app, ["isolate", AGENT_ID])

    assert result.exit_code == 1, result.output
    assert "comment is required" in result.output


# ── config show ───────────────────────────────────────────────────────────────

def test_config_show_reflects_env(cli_env):
    result = runner.invoke(app, ["config", "show"])

    assert result.exit_code == 0, result.output
    assert "http://kibana-test:5601" in result.output


def test_config_set_writes_to_file(cli_env, monkeypatch):
    # Env var would normally override; unset so the saved file value can be
    # observed through load_config() and the file directly.
    monkeypatch.delenv("EDOPS_KIBANA_URL", raising=False)

    result = runner.invoke(app, ["config", "set", "--url", "https://newhost:9200"])

    assert result.exit_code == 0, result.output
    from edops.config import CONFIG_FILE
    saved = json.loads(CONFIG_FILE.read_text())
    assert saved["url"] == "https://newhost:9200"


# ── unisolate ─────────────────────────────────────────────────────────────────

@respx.mock
def test_unisolate_happy_path(cli_env):
    respx.post(_url("/api/endpoint/action/unisolate")).mock(
        return_value=httpx.Response(200, json=_action_response("unisolate"))
    )

    result = runner.invoke(app, ["unisolate", AGENT_ID, "--comment", "INC-TEST"])

    assert result.exit_code == 0, result.output
    assert ACTION_ID in result.output


# ── processes ─────────────────────────────────────────────────────────────────

@respx.mock
def test_processes_no_wait(cli_env):
    respx.post(_url("/api/endpoint/action/running_procs")).mock(
        return_value=httpx.Response(200, json=_action_response("running_procs"))
    )

    result = runner.invoke(
        app, ["processes", AGENT_ID, "--no-wait", "--comment", "INC-TEST"]
    )

    assert result.exit_code == 0, result.output
    assert ACTION_ID in result.output


@respx.mock
def test_processes_renders_entries(cli_env):
    respx.post(_url("/api/endpoint/action/running_procs")).mock(
        return_value=httpx.Response(200, json=_action_response("running_procs"))
    )
    # wait_for_action polls GET /api/endpoint/action/{id} — fixture is already completed
    respx.get(_url(f"/api/endpoint/action/{ACTION_ID}")).mock(
        return_value=httpx.Response(200, json=load_fixture("running_procs_action.json"))
    )

    result = runner.invoke(app, ["processes", AGENT_ID, "--comment", "INC-TEST"])

    assert result.exit_code == 0, result.output
    assert "/sbin/init" in result.output


# ── kill-process / suspend-process ────────────────────────────────────────────

@respx.mock
def test_kill_process_by_pid(cli_env):
    respx.post(_url("/api/endpoint/action/kill_process")).mock(
        return_value=httpx.Response(200, json=_action_response("kill_process"))
    )

    result = runner.invoke(
        app, ["kill-process", AGENT_ID, "--pid", "1234", "--comment", "INC-TEST"]
    )

    assert result.exit_code == 0, result.output
    assert ACTION_ID in result.output


def test_kill_process_requires_pid_or_entity_id(cli_env):
    # Neither --pid nor --entity-id → fails before any HTTP. respx not active.
    result = runner.invoke(app, ["kill-process", AGENT_ID, "--comment", "INC-TEST"])

    assert result.exit_code == 1, result.output
    assert "Provide --pid or --entity-id" in result.output


@respx.mock
def test_suspend_process_by_entity_id(cli_env):
    respx.post(_url("/api/endpoint/action/suspend_process")).mock(
        return_value=httpx.Response(200, json=_action_response("suspend_process"))
    )

    result = runner.invoke(
        app,
        ["suspend-process", AGENT_ID, "--entity-id", "abc-123", "--comment", "INC-TEST"],
    )

    assert result.exit_code == 0, result.output
    assert ACTION_ID in result.output


# ── execute ───────────────────────────────────────────────────────────────────

@respx.mock
def test_execute_command(cli_env):
    respx.post(_url("/api/endpoint/action/execute")).mock(
        return_value=httpx.Response(200, json=_action_response("execute"))
    )
    respx.get(_url(f"/api/endpoint/action/{ACTION_ID}")).mock(
        return_value=httpx.Response(200, json=load_fixture("action_detail_execute.json"))
    )

    result = runner.invoke(
        app,
        ["execute", AGENT_ID, "--command", "whoami", "--comment", "INC-TEST"],
    )

    assert result.exit_code == 0, result.output


# ── get-file ──────────────────────────────────────────────────────────────────

@respx.mock
def test_get_file_writes_zip(cli_env, tmp_path):
    file_action = {
        "data": {
            "id": ACTION_ID,
            "command": "get_file",
            "status": "successful",
            "agents": [AGENT_ID],
            "isCompleted": True,
            "completedAt": "2026-05-19T00:00:00Z",
            "outputs": {
                AGENT_ID: {
                    "type": "file",
                    "content": {"file_id": "file-xyz", "file_name": "evidence.zip"},
                }
            },
        }
    }
    respx.post(_url("/api/endpoint/action/get_file")).mock(
        return_value=httpx.Response(200, json={"data": {"id": ACTION_ID}})
    )
    respx.get(_url(f"/api/endpoint/action/{ACTION_ID}")).mock(
        return_value=httpx.Response(200, json=file_action)
    )
    respx.get(
        _url(f"/api/endpoint/action/{ACTION_ID}/file/file-xyz/download")
    ).mock(return_value=httpx.Response(200, content=b"PK\x03\x04fake-zip-bytes"))

    out_dir = tmp_path / "evidence"
    result = runner.invoke(
        app,
        [
            "get-file", AGENT_ID,
            "--path", "/etc/hosts",
            "--output-dir", str(out_dir),
            "--comment", "INC-1337",
        ],
    )

    assert result.exit_code == 0, result.output
    saved = list(out_dir.iterdir())
    assert len(saved) == 1
    assert saved[0].name == "INC-1337_evidence.zip"
    assert saved[0].read_bytes() == b"PK\x03\x04fake-zip-bytes"


# ── upload ────────────────────────────────────────────────────────────────────

@respx.mock
def test_upload_no_wait(cli_env, tmp_path):
    local_file = tmp_path / "payload.bin"
    local_file.write_bytes(b"local payload")

    respx.post(_url("/api/endpoint/action/upload")).mock(
        return_value=httpx.Response(200, json=_action_response("upload"))
    )

    result = runner.invoke(
        app,
        [
            "upload", AGENT_ID,
            "--file", str(local_file),
            "--no-wait",
            "--comment", "INC-TEST",
        ],
    )

    assert result.exit_code == 0, result.output
    assert ACTION_ID in result.output


# ── scan ──────────────────────────────────────────────────────────────────────

@respx.mock
def test_scan_no_wait(cli_env):
    respx.post(_url("/api/endpoint/action/scan")).mock(
        return_value=httpx.Response(200, json=_action_response("scan"))
    )

    result = runner.invoke(
        app,
        ["scan", AGENT_ID, "--path", "/tmp/x", "--comment", "INC-TEST"],
    )

    assert result.exit_code == 0, result.output
    assert ACTION_ID in result.output


# ── memory-dump ───────────────────────────────────────────────────────────────

@respx.mock
def test_memory_dump_kernel(cli_env):
    # _check_capability calls get_endpoint_metadata; provide a payload that
    # advertises memdump_kernel so the capability check passes cleanly.
    meta_payload = load_fixture("endpoint_metadata.json")
    meta_payload["metadata"]["Endpoint"]["capabilities"] = ["memdump_kernel"]
    respx.get(_url(f"/api/endpoint/metadata/{AGENT_ID}")).mock(
        return_value=httpx.Response(200, json=meta_payload)
    )

    dump_action = {
        "data": {
            "id": ACTION_ID,
            "command": "memory_dump",
            "status": "successful",
            "agents": [AGENT_ID],
            "isCompleted": True,
            "completedAt": "2026-05-19T00:00:00Z",
            "outputs": {
                AGENT_ID: {
                    "type": "json",
                    "content": {"dump_file_path": "C:\\dumps\\mem.dmp"},
                }
            },
        }
    }
    respx.post(_url("/api/endpoint/action/memory_dump")).mock(
        return_value=httpx.Response(200, json={"data": {"id": ACTION_ID}})
    )
    respx.get(_url(f"/api/endpoint/action/{ACTION_ID}")).mock(
        return_value=httpx.Response(200, json=dump_action)
    )

    result = runner.invoke(
        app, ["memory-dump", AGENT_ID, "--comment", "INC-TEST"]
    )

    assert result.exit_code == 0, result.output
    assert "C:\\dumps\\mem.dmp" in result.output


# ── actions / status ──────────────────────────────────────────────────────────

@respx.mock
def test_actions_lists(cli_env):
    respx.get(_url("/api/endpoint/action")).mock(
        return_value=httpx.Response(200, json=load_fixture("list_actions.json"))
    )

    result = runner.invoke(app, ["actions"])

    assert result.exit_code == 0, result.output
    assert "execute" in result.output or "isolate" in result.output


@respx.mock
def test_status_renders(cli_env):
    respx.get(_url(f"/api/endpoint/action/{ACTION_ID}")).mock(
        return_value=httpx.Response(200, json=load_fixture("action_detail_execute.json"))
    )

    result = runner.invoke(app, ["status", ACTION_ID])

    assert result.exit_code == 0, result.output
    assert ACTION_ID in result.output


# ── osquery ───────────────────────────────────────────────────────────────────

@respx.mock
def test_osquery_run_no_wait(cli_env):
    respx.post(_url("/api/osquery/live_queries")).mock(
        return_value=httpx.Response(
            200, json={"data": {"action_id": ACTION_ID, "queries": []}}
        )
    )

    result = runner.invoke(
        app,
        [
            "osquery", "run", AGENT_ID,
            "--query", "SELECT 1",
            "--no-wait",
        ],
    )

    assert result.exit_code == 0, result.output
    assert ACTION_ID in result.output


@respx.mock
def test_osquery_saved_queries(cli_env):
    respx.get(_url("/api/osquery/saved_queries")).mock(
        return_value=httpx.Response(200, json=load_fixture("osquery_saved.json"))
    )

    result = runner.invoke(app, ["osquery", "saved-queries"])

    assert result.exit_code == 0, result.output
    assert "wdigest_uselogoncredential_windows_elastic" in result.output


# ── session-view / session-export ─────────────────────────────────────────────

def _alert_search_response() -> dict:
    """Wrap session_alert.json in a signals/search hit shape."""
    alert = load_fixture("session_alert.json")
    return {"hits": {"hits": [alert]}}


def _session_events_response(fixture: str) -> dict:
    # session_view internal endpoints return {"events": [...], "cursor": ...}
    fix = load_fixture(fixture)
    events = fix["events"] if isinstance(fix, dict) and "events" in fix else fix
    # Empty cursor terminates the pagination loop on the next request anyway,
    # but a single page is sufficient for these tests.
    return {"events": events, "cursor": None}


@respx.mock
def test_session_view_renders(cli_env):
    alert = load_fixture("session_alert.json")
    alert_id = alert["_id"]

    respx.post(_url("/api/detection_engine/signals/search")).mock(
        return_value=httpx.Response(200, json=_alert_search_response())
    )
    respx.get(_url("/internal/session_view/process_events")).mock(
        return_value=httpx.Response(
            200, json=_session_events_response("session_process_events.json")
        )
    )
    respx.get(_url("/internal/session_view/io_events")).mock(
        return_value=httpx.Response(
            200, json=_session_events_response("session_io_events.json")
        )
    )

    result = runner.invoke(app, ["session-view", alert_id])

    assert result.exit_code == 0, result.output
    assert "Session View" in result.output


@respx.mock
def test_session_export_writes_cast(cli_env, tmp_path):
    alert = load_fixture("session_alert.json")
    alert_id = alert["_id"]

    respx.post(_url("/api/detection_engine/signals/search")).mock(
        return_value=httpx.Response(200, json=_alert_search_response())
    )
    respx.get(_url("/internal/session_view/process_events")).mock(
        return_value=httpx.Response(
            200, json=_session_events_response("session_process_events.json")
        )
    )
    respx.get(_url("/internal/session_view/io_events")).mock(
        return_value=httpx.Response(
            200, json=_session_events_response("session_io_events.json")
        )
    )

    out_path = tmp_path / "session.cast"
    result = runner.invoke(
        app,
        ["session-export", alert_id, "--output", str(out_path), "--no-intro"],
    )

    assert result.exit_code == 0, result.output
    assert out_path.exists()
    # First line should be the asciicast v3 header
    first_line = out_path.read_text(encoding="utf-8").splitlines()[0]
    header = json.loads(first_line)
    assert header.get("version") == 3
    assert "term" in header


# ── global flags ──────────────────────────────────────────────────────────────

def test_version_flag(cli_env):
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0, result.output
    assert "edops" in result.stdout
