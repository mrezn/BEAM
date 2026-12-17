from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from typing import Any

import yaml


SUPPORTED_EXECUTABLE_ACTIONS = [
    "observe",
    "quarantine_sensor",
    "rate_limit",
    "reroute_traffic",
    "release_sensor",
    "rotate_address",
    "harden_node",
]


def _project_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _workspace_root() -> Path:
    return _project_root().parent


def load_env_file(env_path: Path | None) -> None:
    if env_path is None or not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", maxsplit=1)
        os.environ.setdefault(key.strip(), value.strip())


def load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Config file must be a mapping: {path}")
    return data


def resolve_path(project_root: Path, value: str | Path | None) -> Path | None:
    if value in (None, ""):
        return None
    candidate = Path(value)
    if candidate.is_absolute():
        return candidate
    return (project_root / candidate).resolve()


@dataclass(slots=True)
class ResolvedConfig:
    project_root: Path
    workspace_root: Path
    config_path: Path
    config: dict[str, Any]
    output_root: Path
    run_id: str
    run_dir: Path
    configuration_fingerprint: str
    environment_overrides: dict[str, dict[str, str]]
    raw_output_dir: Path
    summaries_output_dir: Path
    figures_output_dir: Path
    traces_output_dir: Path

    @classmethod
    def from_model_config(
        cls,
        model_config_path: str | Path,
        env_path: str | Path | None = None,
        output_root: str | Path | None = None,
        run_dir: str | Path | None = None,
    ) -> "ResolvedConfig":
        project_root = _project_root()
        workspace_root = _workspace_root()
        env_file = resolve_path(project_root, env_path) if env_path else project_root / ".env"
        load_env_file(env_file)

        config_path = resolve_path(project_root, model_config_path)
        if config_path is None:
            raise ValueError("model_config_path is required")
        config = load_yaml(config_path)

        allow_environment_override = bool(config.get("allow_environment_override", False))
        yaml_output = config.get("output_dir")
        env_output = os.environ.get("LLM_MTD_EVAL_OUTPUT_DIR")
        selected_output = output_root or yaml_output or env_output or "outputs"
        output_dir = resolve_path(project_root, selected_output)
        if output_dir is None:
            raise ValueError("Could not resolve output directory")
        output_dir.mkdir(parents=True, exist_ok=True)

        config_fingerprint = hashlib.sha256(
            json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        git_revision = _git_revision(project_root)
        git_worktree = _git_worktree_state(project_root)
        requested_run_dir = Path(run_dir).resolve() if run_dir else None
        if requested_run_dir is not None:
            run_dir = requested_run_dir
            existing_manifest = run_dir / "manifest.json"
            if not existing_manifest.is_file():
                raise ValueError(f"--run-dir must be an existing initialized run directory: {run_dir}")
        else:
            timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            base_run_id = f"{timestamp}-{git_revision[:8]}"
            run_dir = output_dir / "runs" / base_run_id
            suffix = 1
            while run_dir.exists():
                suffix += 1
                run_dir = output_dir / "runs" / f"{base_run_id}-{suffix}"
            run_dir.mkdir(parents=True, exist_ok=False)

        raw_output_dir = run_dir / "raw"
        summaries_output_dir = run_dir / "summaries"
        figures_output_dir = run_dir / "figures"
        traces_output_dir = run_dir / "traces"
        for path in (
            raw_output_dir,
            summaries_output_dir,
            figures_output_dir,
            traces_output_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)

        resolved = cls(
            project_root=project_root,
            workspace_root=workspace_root,
            config_path=config_path,
            config=config,
            output_root=output_dir,
            run_id=run_dir.name,
            run_dir=run_dir,
            configuration_fingerprint=config_fingerprint,
            environment_overrides={},
            raw_output_dir=raw_output_dir,
            summaries_output_dir=summaries_output_dir,
            figures_output_dir=figures_output_dir,
            traces_output_dir=traces_output_dir,
        )
        manifest_path = run_dir / "manifest.json"
        if not manifest_path.exists():
            manifest = {
                "schema_version": "llm-mtd-run-manifest-v3",
                "run_id": resolved.run_id,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "git_revision": git_revision,
                "git_worktree": git_worktree,
                "configuration_fingerprint": config_fingerprint,
                "config_path": str(config_path),
                "software": {"python": sys.version, "platform": platform.platform()},
                "environment_overrides": {},
                "configuration_copies": [],
            }
        else:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        copies = list(manifest.get("configuration_copies") or [])
        configs_dir = run_dir / "configurations"
        configs_dir.mkdir(exist_ok=True)
        copy_name = f"{config_path.stem}-{config_fingerprint[:12]}{config_path.suffix}"
        copy_path = configs_dir / copy_name
        if not copy_path.exists():
            copy_path.write_text(config_path.read_text(encoding="utf-8"), encoding="utf-8")
        if str(copy_path) not in copies:
            copies.append(str(copy_path))
        manifest["configuration_copies"] = copies
        _tmp_manifest = manifest_path.with_name("manifest.json.tmp")
        _tmp_manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(_tmp_manifest, manifest_path)  # atomic: a full disk cannot leave it empty
        return resolved

    def model_name(self) -> str:
        return str((self.config.get("model") or {}).get("name", "llm_only"))

    def model_mode(self) -> str:
        mode = str((self.config.get("model") or {}).get("mode", "egt_llm")).strip().lower()
        return {
            "game_only": "egt",
            "baseline_game": "egt",
            "rule_only": "rule",
            "baseline_rule": "rule",
            "hybrid_game_llm": "egt_llm",
            # Keep the ablation identifiable in raw records and reports.  The
            # old mapping merged it into the hybrid arm even though its prompt
            # intentionally withholds the game prior.
            "llm_only": "llm_only",
            # Journal conditions: the game decides with an attack-class belief.
            "game_llm_belief": "egt_llm_belief",
            "game_keyword_belief": "egt_keyword_belief",
            "game_oracle_belief": "egt_oracle_belief",
        }.get(mode, mode)

    def _resolved_mapping(self, configured: dict[str, Any], overrides: dict[str, str | None], section: str) -> dict[str, Any]:
        """YAML is authoritative; environment values fill blanks unless explicitly enabled."""
        result = dict(configured)
        allow = bool(self.config.get("allow_environment_override", False))
        for key, value in overrides.items():
            if value in (None, ""):
                continue
            yaml_value = result.get(key)
            if yaml_value in (None, "") or allow:
                if yaml_value not in (None, "") and str(yaml_value) != str(value):
                    self.environment_overrides[f"{section}.{key}"] = {
                        "yaml": str(yaml_value), "environment": str(value)
                    }
                result[key] = value
        self._write_manifest_overrides()
        return result

    def _write_manifest_overrides(self) -> None:
        manifest_path = self.run_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["environment_overrides"] = self.environment_overrides
        manifest["environment_override_allowed"] = bool(self.config.get("allow_environment_override", False))
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

    def llm_config(self) -> dict[str, Any]:
        llm = dict(self.config.get("llm") or {})
        overrides = {
            "provider": os.environ.get("LLM_PROVIDER"),
            "model_name": os.environ.get("LLM_MODEL_NAME"),
            "base_url": os.environ.get("LLM_BASE_URL") or os.environ.get("OLLAMA_BASE_URL"),
            "temperature": os.environ.get("LLM_TEMPERATURE"),
            "timeout_seconds": os.environ.get("LLM_TIMEOUT_SECONDS"),
            "max_retries": os.environ.get("LLM_MAX_RETRIES"),
            "strict_json": os.environ.get("LLM_STRICT_JSON"),
        }
        return self._resolved_mapping(llm, overrides, "llm")

    def trial_config(self) -> dict[str, Any]:
        return dict(self.config.get("trial") or {})

    def emulator_config(self) -> dict[str, Any]:
        emulator = dict(self.config.get("emulator") or {})
        overrides = {
            "core_url": os.environ.get("LLM_MTD_EVAL_CORE_URL"),
            "experiment_summary_url": os.environ.get("LLM_MTD_EVAL_EXPERIMENT_SUMMARY_URL"),
            "ryu_status_url": os.environ.get("LLM_MTD_EVAL_RYU_STATUS_URL"),
            "ryu_metrics_url": os.environ.get("LLM_MTD_EVAL_RYU_METRICS_URL"),
            "ryu_action_url": os.environ.get("LLM_MTD_EVAL_RYU_ACTION_URL"),
            "cloud_policy_url": os.environ.get("LLM_MTD_EVAL_CLOUD_POLICY_URL"),
            "cloud_logger_url": os.environ.get("LLM_MTD_EVAL_CLOUD_LOGGER_URL"),
        }
        return self._resolved_mapping(emulator, overrides, "emulator")

    def data_paths(self) -> dict[str, Path | None]:
        data = dict(self.config.get("data") or {})
        data = self._resolved_mapping(data, {
            "scenario_registry": os.environ.get("LLM_MTD_EVAL_SCENARIO_REGISTRY"),
            "mulval_policy": os.environ.get("LLM_MTD_EVAL_MULVAL_POLICY"),
        }, "data")
        scenario_registry = data.get("scenario_registry")
        mulval_policy = data.get("mulval_policy")
        return {
            "scenario_registry": resolve_path(self.project_root, scenario_registry),
            "mulval_policy": resolve_path(self.project_root, mulval_policy),
        }

    def prompt_paths(self) -> dict[str, Path | None]:
        prompts = dict(self.config.get("prompts") or {})
        return {
            key: resolve_path(self.project_root, value)
            for key, value in prompts.items()
        }

    def schema_paths(self) -> dict[str, Path | None]:
        schemas = dict(self.config.get("schemas") or {})
        return {
            key: resolve_path(self.project_root, value)
            for key, value in schemas.items()
        }

    def active_pool_config(self) -> dict[str, Any]:
        return dict(self.config.get("active_pool") or {})


def _git_revision(project_root: Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short=12", "HEAD"], cwd=project_root, text=True, stderr=subprocess.DEVNULL
        ).strip() or "nogit"
    except (OSError, subprocess.CalledProcessError):
        return "nogit"


def _git_worktree_state(project_root: Path) -> dict[str, Any]:
    """Capture reproducibility state without modifying user-owned changes."""
    try:
        status = subprocess.check_output(
            ["git", "status", "--porcelain=v1", "--untracked-files=all"],
            cwd=project_root,
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError):
        return {"available": False, "clean": False, "status_sha256": "", "changed_path_count": None}
    lines = [line for line in status.splitlines() if line.strip()]
    return {
        "available": True,
        "clean": not lines,
        "status_sha256": hashlib.sha256(status.encode("utf-8")).hexdigest(),
        "changed_path_count": len(lines),
    }
