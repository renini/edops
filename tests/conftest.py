import json
from pathlib import Path

import pytest

from edops.client import KibanaClient
from edops.config import Config

FIXTURES_DIR = Path(__file__).parent / "fixtures"

AGENT_ID  = "aaaa0001-0000-0000-0000-000000000001"
AGENT_ID2 = "aaaa0002-0000-0000-0000-000000000002"
ACTION_ID = "bbbb0001-0000-0000-0000-000000000001"
BASE_URL  = "http://kibana-test:5601"


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_text())


@pytest.fixture
def kibana_client():
    cfg = Config(url=BASE_URL, api_key="dGVzdDp0ZXN0")
    return KibanaClient(cfg)


@pytest.fixture
def cli_env(monkeypatch, tmp_path):
    """Isolate CLI tests from the developer's real environment.

    - Points CONFIG_FILE at a tmp path so ~/.config/edops/config.json isn't read
    - Sets EDOPS_KIBANA_URL / EDOPS_KIBANA_API_KEY so credentials resolve
    - Chdirs to tmp_path so a stray .env in the runner's cwd is ignored
    """
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    monkeypatch.setattr("edops.config.CONFIG_DIR", config_dir)
    monkeypatch.setattr("edops.config.CONFIG_FILE", config_dir / "config.json")
    monkeypatch.setenv("EDOPS_KIBANA_URL", BASE_URL)
    monkeypatch.setenv("EDOPS_KIBANA_API_KEY", "dGVzdDp0ZXN0")
    # CliRunner has no TTY → Rich falls back to ~38 cols and truncates table
    # content out of existence. Pin a wide render so column values are visible.
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.chdir(tmp_path)
    yield
