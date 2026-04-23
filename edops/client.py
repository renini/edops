from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Optional

import httpx

from .config import Config


class EDRError(Exception):
    pass


class KibanaClient:
    def __init__(self, cfg: Config) -> None:
        if not cfg.url:
            raise EDRError("Kibana URL not configured. Run: edr config set --url <url>")
        if not cfg.api_key and not (cfg.username and cfg.password):
            raise EDRError(
                "No credentials configured. Run: edr config set --api-key <key>"
            )

        self._base = cfg.url.rstrip("/")
        self._space = cfg.space_id

        headers: dict[str, str] = {"kbn-xsrf": "true"}
        auth: Any = None

        if cfg.api_key:
            headers["Authorization"] = f"ApiKey {cfg.api_key}"
        elif cfg.username and cfg.password:
            auth = (cfg.username, cfg.password)

        verify: Any = cfg.ca_cert if cfg.ca_cert else cfg.verify_ssl

        self._http = httpx.Client(
            headers=headers,
            auth=auth,
            verify=verify,
            timeout=60.0,
        )

    # ── internal helpers ──────────────────────────────────────────────────────

    def _path(self, api: str) -> str:
        if self._space and self._space != "default":
            return f"/s/{self._space}{api}"
        return api

    def _req(self, method: str, api: str, **kw: Any) -> dict:
        url = self._base + self._path(api)
        try:
            resp = self._http.request(method, url, **kw)
        except httpx.ConnectError as exc:
            raise EDRError(f"Cannot connect to {self._base}: {exc}") from exc
        except httpx.TimeoutException as exc:
            raise EDRError(f"Request timed out: {exc}") from exc

        if not resp.is_success:
            try:
                body = resp.json()
                msg = body.get("message") or body.get("error") or resp.text
            except Exception:
                msg = resp.text
            raise EDRError(f"HTTP {resp.status_code}: {msg}")

        return resp.json()

    # ── response actions ──────────────────────────────────────────────────────

    def submit_action(
        self,
        action: str,
        endpoint_ids: list[str],
        parameters: Optional[dict] = None,
        comment: Optional[str] = None,
    ) -> dict:
        body: dict[str, Any] = {"agent_type": "endpoint", "endpoint_ids": endpoint_ids}
        if parameters:
            body["parameters"] = parameters
        if comment:
            body["comment"] = comment
        return self._req("POST", f"/api/endpoint/action/{action}", json=body)

    def upload_file(
        self,
        endpoint_ids: list[str],
        file_path: str,
        overwrite: bool = False,
        comment: Optional[str] = None,
    ) -> dict:
        p = Path(file_path)
        if not p.exists():
            raise EDRError(f"File not found: {file_path}")

        # multipart/form-data — parameters encoded as JSON string per Elastic spec
        data: dict[str, Any] = {
            "endpoint_ids": json.dumps(endpoint_ids),
            "parameters": json.dumps({"overwrite": overwrite}),
        }
        if comment:
            data["comment"] = comment

        url = self._base + self._path("/api/endpoint/action/upload")
        with p.open("rb") as fh:
            try:
                resp = self._http.post(url, data=data, files={"file": (p.name, fh)})
            except httpx.TimeoutException as exc:
                raise EDRError(f"Upload timed out: {exc}") from exc

        if not resp.is_success:
            try:
                msg = resp.json().get("message") or resp.text
            except Exception:
                msg = resp.text
            raise EDRError(f"HTTP {resp.status_code}: {msg}")
        return resp.json()

    # ── endpoint metadata ─────────────────────────────────────────────────────

    def get_endpoint_metadata(self, endpoint_id: str) -> dict:
        return self._req("GET", f"/api/endpoint/metadata/{endpoint_id}")

    def list_endpoints(
        self,
        kuery: Optional[str] = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict:
        params: dict[str, Any] = {"page": page, "pageSize": page_size}
        if kuery:
            params["kuery"] = kuery
        return self._req("GET", "/api/endpoint/metadata", params=params)

    def search_fleet_agents(
        self,
        kuery: str,
        page: int = 1,
        page_size: int = 50,
    ) -> dict:
        params: dict[str, Any] = {
            "page": page,
            "perPage": page_size,
            "showInactive": "true",
            "kuery": kuery,
        }
        return self._req("GET", "/api/fleet/agents", params=params)

    # ── action status & results ───────────────────────────────────────────────

    def get_action(self, action_id: str) -> dict:
        return self._req("GET", f"/api/endpoint/action/{action_id}")

    def list_actions(
        self,
        endpoint_ids: Optional[list[str]] = None,
        commands: Optional[list[str]] = None,
        page: int = 1,
        page_size: int = 20,
    ) -> dict:
        params: dict[str, Any] = {"page": page, "pageSize": page_size}
        if endpoint_ids:
            params["agentIds"] = endpoint_ids
        if commands:
            params["commands"] = commands
        return self._req("GET", "/api/endpoint/action", params=params)

    def download_file(self, action_id: str, file_id: str) -> bytes:
        """Download a file result (zip, password: 'elastic')."""
        url = self._base + self._path(
            f"/api/endpoint/action/{action_id}/file/{file_id}/download"
        )
        try:
            resp = self._http.get(url, timeout=120.0)
        except httpx.TimeoutException as exc:
            raise EDRError(f"Download timed out: {exc}") from exc
        if not resp.is_success:
            raise EDRError(f"Download failed HTTP {resp.status_code}")
        return resp.content

    # ── polling helper ────────────────────────────────────────────────────────

    def wait_for_action(
        self,
        action_id: str,
        timeout: int = 120,
        poll_interval: int = 3,
        wait_for_outputs: bool = False,
    ) -> dict:
        """Poll until the action is complete.

        When wait_for_outputs=True, keep polling after isCompleted until the
        outputs dict is populated — Elastic stages file results asynchronously
        after marking the action complete.
        """
        deadline = time.monotonic() + timeout
        result: dict = {}
        completed = False

        while True:
            result = self.get_action(action_id)
            data = result.get("data", {})

            if not completed:
                completed = bool(data.get("isCompleted") or data.get("completedAt"))

            if completed:
                if not wait_for_outputs or data.get("outputs"):
                    return result

            if time.monotonic() >= deadline:
                raise EDRError(
                    f"Timed out waiting for action {action_id} after {timeout}s"
                )
            time.sleep(poll_interval)
