from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any

from eval.types import LLMResponseTrace, NormalizedState

# Bump when the defender prompt/schema changes, so archived traces are replayable
# against the exact prompt contract that produced them.
DEFENDER_PROMPT_VERSION = "defender_prompt_v4_2026_11_20_claude"

#: Providers that talk to Anthropic's Claude models.
#:  - ``claude_cli``: the Claude Code CLI in headless mode (``claude -p``),
#:    authenticated with the subscription OAuth token in
#:    ``CLAUDE_CODE_OAUTH_TOKEN`` (create it with ``claude setup-token``).
#:  - ``anthropic``: the Anthropic Messages API with ``ANTHROPIC_API_KEY``
#:    (supports temperature=0 and exact model pinning).
CLAUDE_PROVIDERS = frozenset({"claude_cli", "anthropic"})
SUPPORTED_PROVIDERS = frozenset({"mock", "ollama"}) | CLAUDE_PROVIDERS


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in ("", "0", "false", "no", "off")


# HTTP statuses that a retry cannot fix: the request or the model name is wrong.
NON_RETRYABLE_HTTP_STATUSES = frozenset({400, 401, 403, 404, 405, 422})


def _utc_now_iso() -> str:
    import datetime as _dt

    return _dt.datetime.now(_dt.timezone.utc).isoformat()


class LLMPreflightError(RuntimeError):
    """Raised when the configured LLM endpoint or model is unusable."""


class LLMClient:
    def __init__(self, config: dict[str, Any]) -> None:
        self.provider = str(config.get("provider", "mock"))
        self.model_name = str(config.get("model_name", "mock-defender-v1"))
        self.timeout_seconds = float(config.get("timeout_seconds", 10.0))
        self.max_retries = int(config.get("max_retries", 2))
        self.temperature = float(config.get("temperature", 0.0))
        self.base_url = str(config.get("base_url", "http://127.0.0.1:11434")).rstrip("/")
        self.strict_json = _as_bool(config.get("strict_json", False))
        self.keep_alive = str(config.get("ollama_keep_alive", config.get("keep_alive", "30m")))
        self._model_digest = ""
        # Claude-specific settings (ignored by mock/ollama).
        self.cli_path = str(config.get("cli_path") or os.environ.get("CLAUDE_CLI_PATH") or "claude")
        self.effort = str(config.get("effort") or "").strip()
        self.max_tokens = int(config.get("max_tokens", 1500) or 1500)
        self.json_schema = config.get("json_schema") if isinstance(config.get("json_schema"), dict) else None
        self.fallback_model = str(config.get("fallback_model") or "").strip()
        self.last_usage: dict[str, Any] = {}
        # CLI flags rejected by the installed Claude Code version are dropped
        # once and the call is retried (older CLIs lack e.g. --tools/--effort).
        self._dropped_flags: set[str] = set()
        # Subscription usage / rate limits: wait and retry instead of failing.
        self.rate_limit_max_wait = float(
            config.get("rate_limit_max_wait_seconds", os.environ.get("LLM_RATE_LIMIT_MAX_WAIT_SECONDS", 3 * 3600))
        )
        self._rate_limit_waited = 0.0
        self.last_error = ""
        # Structured output needs extra agent turns when the first answer does
        # not validate; 8 leaves room without allowing runaway sessions.
        self.cli_max_turns = int(config.get("cli_max_turns", os.environ.get("LLM_CLI_MAX_TURNS", 8)))
        self._schema_off_for_call = False

    def model_digest(self, timeout_seconds: float = 5.0) -> str:
        """Return the actual Ollama content digest, never the model label."""
        if self.provider in CLAUDE_PROVIDERS:
            # Filled with the resolved model id after the first completion.
            return self._model_digest or f"alias:{self.model_name}"
        if self.provider != "ollama":
            return "unavailable:non-ollama-provider"
        if self._model_digest:
            return self._model_digest
        request = urllib.request.Request(f"{self.base_url}/api/tags", method="GET")
        try:
            with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
                parsed = json.loads(response.read().decode("utf-8", errors="replace") or "{}")
            base = self.model_name.split(":", 1)[0]
            for entry in parsed.get("models") or []:
                if not isinstance(entry, dict):
                    continue
                name = str(entry.get("name") or entry.get("model") or "")
                if name == self.model_name or name.split(":", 1)[0] == base:
                    digest = str(entry.get("digest") or "").strip()
                    self._model_digest = digest or "unavailable:not-reported-by-server"
                    return self._model_digest
        except Exception:
            return "unavailable:model-metadata-request-failed"
        return "unavailable:model-not-listed"

    # ------------------------------------------------------------------ preflight
    def available_models(self, timeout_seconds: float = 5.0) -> list[str]:
        """Return the model tags the Ollama server currently serves."""
        request = urllib.request.Request(f"{self.base_url}/api/tags", method="GET")
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            parsed = json.loads(response.read().decode("utf-8", errors="replace") or "{}")
        names: list[str] = []
        for entry in parsed.get("models") or []:
            if isinstance(entry, dict):
                name = str(entry.get("name") or entry.get("model") or "").strip()
                if name:
                    names.append(name)
        return names

    def preflight(self, timeout_seconds: float = 5.0) -> dict[str, Any]:
        """Check the endpoint and the model *before* a run consumes stages.

        Never raises: returns a structured result so the caller decides whether
        an unusable LLM should abort the run or degrade to the EGT fallback.
        """
        result: dict[str, Any] = {
            "provider": self.provider,
            "model_name": self.model_name,
            "base_url": self.base_url,
            "reachable": False,
            "model_present": False,
            "available_models": [],
            "ok": False,
            "error": "",
            "model_digest": "unavailable:not-checked",
        }
        if self.provider == "mock":
            result.update(reachable=True, model_present=True, ok=True)
            return result
        if self.provider == "claude_cli":
            return self._preflight_claude_cli(result, timeout_seconds)
        if self.provider == "anthropic":
            return self._preflight_anthropic(result)
        if self.provider != "ollama":
            result["error"] = f"Unsupported LLM provider: {self.provider}"
            return result
        try:
            names = self.available_models(timeout_seconds=timeout_seconds)
        except Exception as error:  # connection refused, DNS, timeout, bad JSON
            result["error"] = f"{type(error).__name__}:{error}"
            return result
        result["reachable"] = True
        result["available_models"] = names
        # Ollama accepts an implicit ":latest" tag, so compare both forms.
        wanted = {self.model_name, f"{self.model_name}:latest"}
        base = self.model_name.split(":", 1)[0]
        result["model_present"] = any(
            name in wanted or name.split(":", 1)[0] == base for name in names
        )
        if not result["model_present"]:
            result["error"] = (
                f"model {self.model_name!r} is not installed on {self.base_url}; "
                f"available: {names or '[]'}. Run: ollama pull {self.model_name}"
            )
            return result
        result["model_digest"] = self.model_digest(timeout_seconds=timeout_seconds)
        result["ok"] = True
        return result

    def complete_json(
        self,
        system_prompt: str,
        user_prompt: str,
        state: NormalizedState | None = None,
    ) -> LLMResponseTrace:
        started_at = time.monotonic()
        if self.provider == "mock":
            raw_text = json.dumps(self._mock_decision(state), sort_keys=True)
            return LLMResponseTrace(
                provider=self.provider,
                model_name=self.model_name,
                raw_text=raw_text,
                latency_ms=(time.monotonic() - started_at) * 1000,
                retries_used=0,
                prompt_preview=user_prompt[:240],
                system_prompt=system_prompt,
                prompt_full=user_prompt,
                prompt_version=DEFENDER_PROMPT_VERSION,
                model_digest="unavailable:non-ollama-provider",
                created_at=_utc_now_iso(),
            )

        if self.provider == "ollama":
            prompt = f"{system_prompt}\n\n{user_prompt}"
            last_error = ""
            for attempt in range(self.max_retries + 1):
                try:
                    payload = {
                        "model": self.model_name,
                        "prompt": prompt,
                        "stream": False,
                        "options": {"temperature": self.temperature},
                        "keep_alive": self.keep_alive,
                    }
                    if self.strict_json:
                        payload["format"] = "json"
                    body = json.dumps(payload).encode("utf-8")
                    request = urllib.request.Request(
                        f"{self.base_url}/api/generate",
                        data=body,
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                        response_body = response.read().decode("utf-8", errors="replace")
                        parsed = json.loads(response_body or "{}")
                        return LLMResponseTrace(
                            provider=self.provider,
                            model_name=self.model_name,
                            raw_text=str(parsed.get("response", "")),
                            latency_ms=(time.monotonic() - started_at) * 1000,
                            retries_used=attempt,
                            prompt_preview=user_prompt[:240],
                            system_prompt=system_prompt,
                            prompt_full=user_prompt,
                            prompt_version=DEFENDER_PROMPT_VERSION,
                            model_digest=self.model_digest(),
                            created_at=_utc_now_iso(),
                        )
                except urllib.error.HTTPError as error:
                    # Ollama puts the actionable message in the response body,
                    # e.g. {"error":"model 'x' not found, try pulling it first"}.
                    detail = ""
                    try:
                        raw_detail = error.read().decode("utf-8", errors="replace")
                        parsed_detail = json.loads(raw_detail or "{}")
                        detail = str(parsed_detail.get("error") or raw_detail).strip()
                    except Exception:
                        detail = ""
                    last_error = f"HTTP {error.code} {error.reason}" + (f": {detail}" if detail else "")
                    if error.code in NON_RETRYABLE_HTTP_STATUSES:
                        # Retrying a wrong model name or a bad request only
                        # wastes stages, so fail immediately with a hint.
                        hint = ""
                        if error.code == 404:
                            try:
                                names = self.available_models()
                            except Exception:
                                names = []
                            hint = (
                                f" model={self.model_name!r} available={names or '[]'}"
                                f" (run: ollama pull {self.model_name})"
                            )
                        raise RuntimeError(f"Ollama completion failed: {last_error}.{hint}") from error
                    if attempt >= self.max_retries:
                        break
                except Exception as error:
                    last_error = str(error)
                    if attempt >= self.max_retries:
                        break
            raise RuntimeError(f"Ollama completion failed: {last_error}")

        if self.provider == "claude_cli":
            return self._complete_claude_cli(system_prompt, user_prompt, started_at)
        if self.provider == "anthropic":
            return self._complete_anthropic(system_prompt, user_prompt, started_at)

        raise ValueError(f"Unsupported LLM provider: {self.provider}")

    # ------------------------------------------------------------------ Claude
    def _claude_env(self) -> dict[str, str]:
        """Environment for the ``claude`` subprocess.

        ``ANTHROPIC_API_KEY`` outranks ``CLAUDE_CODE_OAUTH_TOKEN`` in ``-p``
        mode, so it is removed to guarantee subscription (OAuth) billing.
        """
        env = dict(os.environ)
        for key in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
            env.pop(key, None)
        return env

    def _resolve_cli(self) -> str:
        found = shutil.which(self.cli_path)
        if found:
            return found
        if os.path.isfile(self.cli_path) and os.access(self.cli_path, os.X_OK):
            return self.cli_path
        raise RuntimeError(
            f"claude CLI not found ({self.cli_path!r}). Install Claude Code on this node "
            "(see DEPLOY_JOURNAL_RUNS.md) or set llm.cli_path / CLAUDE_CLI_PATH."
        )

    def _preflight_claude_cli(self, result: dict[str, Any], timeout_seconds: float) -> dict[str, Any]:
        try:
            exe = self._resolve_cli()
        except RuntimeError as error:
            result["error"] = str(error)
            return result
        if not os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
            result["error"] = "CLAUDE_CODE_OAUTH_TOKEN is not set (create it with: claude setup-token)"
            return result
        try:
            completed = subprocess.run(
                [exe, "auth", "status"],
                capture_output=True,
                text=True,
                timeout=max(float(timeout_seconds), 15.0),
                env=self._claude_env(),
            )
            status = json.loads(completed.stdout or "{}")
        except Exception as error:  # timeout, bad JSON, missing binary
            result["error"] = f"claude auth status failed: {type(error).__name__}:{error}"
            return result
        method = str(status.get("authMethod") or "")
        result["reachable"] = True
        result["model_present"] = True
        result["available_models"] = [self.model_name]
        result["auth_method"] = method
        result["model_digest"] = f"alias:{self.model_name}"
        if method != "oauth_token":
            result["error"] = (
                f"expected authMethod=oauth_token, got {method!r}. Export CLAUDE_CODE_OAUTH_TOKEN "
                "and unset ANTHROPIC_API_KEY."
            )
            return result
        result["ok"] = True
        return result

    def _preflight_anthropic(self, result: dict[str, Any]) -> dict[str, Any]:
        try:
            import anthropic  # noqa: F401
        except Exception:
            result["error"] = "python package 'anthropic' is not installed (pip install anthropic)"
            return result
        if not os.environ.get("ANTHROPIC_API_KEY"):
            result["error"] = "ANTHROPIC_API_KEY is not set"
            return result
        result.update(reachable=True, model_present=True, ok=True, available_models=[self.model_name])
        result["model_digest"] = f"pinned:{self.model_name}"
        return result

    OPTIONAL_CLI_FLAGS = ("--tools", "--disallowedTools", "--no-session-persistence", "--effort",
                          "--fallback-model", "--json-schema")

    def _claude_command(self, exe: str, system_prompt_file: str) -> list[str]:
        command = [
            exe,
            "-p",
            "Decide using only the JSON incident record provided on standard input.",
            "--output-format", "json",
            "--model", self.model_name,
            "--system-prompt-file", system_prompt_file,
            "--max-turns", str(self.cli_max_turns),
        ]
        optional: list[tuple[str, list[str]]] = [
            # No tools: the model must answer from the prompt alone; it cannot
            # read files, run commands or reach the controller.
            ("--tools", [""]),
            ("--disallowedTools", ["mcp__*"]),
            ("--no-session-persistence", []),
        ]
        if self.json_schema and not self._schema_off_for_call:
            optional.append(("--json-schema", [json.dumps(self.json_schema, sort_keys=True)]))
        if self.effort:
            optional.append(("--effort", [self.effort]))
        if self.fallback_model:
            optional.append(("--fallback-model", [self.fallback_model]))
        for flag, values in optional:
            if flag not in self._dropped_flags:
                command += [flag, *values]
        return command

    @staticmethod
    def _is_rate_limited(message: str) -> bool:
        lowered = message.lower()
        return any(token in lowered for token in (
            "usage limit", "rate limit", "rate_limit", "limit reached", "limit will reset", "resets at",
            "too many requests", "429", "overloaded", "529", "quota",
        ))

    def _unsupported_flag(self, message: str) -> str:
        lowered = message.lower()
        if not any(token in lowered for token in ("unknown option", "unrecognized", "not supported", "invalid option", "unknown argument")):
            return ""
        for flag in self.OPTIONAL_CLI_FLAGS:
            if flag.lower() in lowered and flag not in self._dropped_flags:
                return flag
        return ""

    def _complete_claude_cli(self, system_prompt: str, user_prompt: str, started_at: float) -> LLMResponseTrace:
        exe = self._resolve_cli()
        last_error = ""
        for attempt in range(self.max_retries + 1):
            envelope: dict[str, Any] = {}
            # Empty working directory: no CLAUDE.md, project settings or hooks
            # from the repository can influence the decision.
            with tempfile.TemporaryDirectory(prefix="llm_mtd_claude_") as workdir:
                system_file = os.path.join(workdir, "system_prompt.txt")
                with open(system_file, "w", encoding="utf-8") as handle:
                    handle.write(system_prompt)
                try:
                    completed = subprocess.run(
                        self._claude_command(exe, system_file),
                        input=user_prompt,
                        capture_output=True,
                        text=True,
                        timeout=self.timeout_seconds,
                        env=self._claude_env(),
                        cwd=workdir,
                    )
                except subprocess.TimeoutExpired:
                    last_error = f"timed out after {self.timeout_seconds:.0f}s"
                    continue
                except Exception as error:
                    last_error = f"{type(error).__name__}:{error}"
                    continue
            try:
                envelope = json.loads(completed.stdout or "{}")
            except json.JSONDecodeError:
                last_error = f"non-JSON CLI output: {(completed.stdout or completed.stderr)[:300]}"
                unsupported = self._unsupported_flag(f"{completed.stdout} {completed.stderr}")
                if unsupported:
                    self._dropped_flags.add(unsupported)
                    return self._complete_claude_cli(system_prompt, user_prompt, started_at)
                continue
            if completed.returncode != 0 or envelope.get("is_error"):
                subtype = str(envelope.get("subtype") or "")
                detail = str(envelope.get("result") or completed.stderr or "").strip()
                errors = envelope.get("errors")
                if not detail and errors:
                    detail = json.dumps(errors)[:300]
                last_error = (f"[{subtype}] " if subtype else "") + (detail or f"claude -p failed (exit {completed.returncode})")
                last_error = last_error[:400]
                self.last_error = last_error
                # The structured-output loop can run out of turns when an answer
                # does not validate against the schema: retry this call once
                # without the schema and parse the JSON from the text answer.
                if self.json_schema and not self._schema_off_for_call and (
                    "max_turns" in subtype or "structured" in last_error.lower() or not detail
                ):
                    self._schema_off_for_call = True
                    try:
                        return self._complete_claude_cli(system_prompt, user_prompt, started_at)
                    finally:
                        self._schema_off_for_call = False
                if self._is_rate_limited(f"{last_error} {completed.stderr}") and self._rate_limit_waited < self.rate_limit_max_wait:
                    delay = min(max(60.0, self._rate_limit_waited), 900.0, self.rate_limit_max_wait - self._rate_limit_waited)
                    print(f"[llm] Claude usage/rate limit reached; waiting {delay:.0f}s "
                          f"(waited {self._rate_limit_waited:.0f}s of {self.rate_limit_max_wait:.0f}s): {last_error[:160]}",
                          flush=True)
                    time.sleep(delay)
                    self._rate_limit_waited += delay
                    return self._complete_claude_cli(system_prompt, user_prompt, started_at)
                unsupported = self._unsupported_flag(f"{last_error} {completed.stderr}")
                if unsupported:
                    self._dropped_flags.add(unsupported)
                    return self._complete_claude_cli(system_prompt, user_prompt, started_at)
                lowered = last_error.lower()
                if any(token in lowered for token in ("invalid api key", "authentication", "401", "403")):
                    raise RuntimeError(f"Claude CLI authentication failed: {last_error}")
                continue
            structured = envelope.get("structured_output")
            raw_text = (
                json.dumps(structured, sort_keys=True)
                if isinstance(structured, (dict, list))
                else str(envelope.get("result") or "")
            )
            model_usage = envelope.get("modelUsage") if isinstance(envelope.get("modelUsage"), dict) else {}
            resolved = ",".join(sorted(model_usage.keys())) or f"alias:{self.model_name}"
            self._model_digest = resolved
            self.last_usage = {
                "total_cost_usd": envelope.get("total_cost_usd"),
                "duration_ms": envelope.get("duration_ms"),
                "duration_api_ms": envelope.get("duration_api_ms"),
                "num_turns": envelope.get("num_turns"),
                "usage": envelope.get("usage"),
                "model_usage": model_usage,
                "structured_output_present": structured is not None,
            }
            return LLMResponseTrace(
                provider=self.provider,
                model_name=self.model_name,
                raw_text=raw_text,
                latency_ms=(time.monotonic() - started_at) * 1000,
                retries_used=attempt,
                prompt_preview=user_prompt[:240],
                system_prompt=system_prompt,
                prompt_full=user_prompt,
                prompt_version=DEFENDER_PROMPT_VERSION,
                model_digest=resolved,
                created_at=_utc_now_iso(),
            )
        self.last_error = last_error
        raise RuntimeError(f"Claude CLI completion failed: {last_error}")

    def _complete_anthropic(self, system_prompt: str, user_prompt: str, started_at: float) -> LLMResponseTrace:
        try:
            import anthropic
        except Exception as error:
            raise RuntimeError("python package 'anthropic' is not installed (pip install anthropic)") from error
        client = anthropic.Anthropic(timeout=self.timeout_seconds, max_retries=self.max_retries)
        prompt = user_prompt
        if self.json_schema:
            prompt += (
                "\n\nReturn one JSON object that validates against this JSON Schema, and nothing else:\n"
                + json.dumps(self.json_schema, sort_keys=True)
            )
        message = client.messages.create(
            model=self.model_name,
            max_tokens=self.max_tokens,
            temperature=self.temperature,
            system=system_prompt,
            messages=[{"role": "user", "content": prompt}],
        )
        raw_text = "".join(getattr(block, "text", "") for block in message.content if getattr(block, "type", "") == "text")
        self._model_digest = str(getattr(message, "model", "") or self.model_name)
        usage = getattr(message, "usage", None)
        self.last_usage = {
            "input_tokens": getattr(usage, "input_tokens", None),
            "output_tokens": getattr(usage, "output_tokens", None),
        }
        return LLMResponseTrace(
            provider=self.provider,
            model_name=self.model_name,
            raw_text=raw_text,
            latency_ms=(time.monotonic() - started_at) * 1000,
            retries_used=0,
            prompt_preview=user_prompt[:240],
            system_prompt=system_prompt,
            prompt_full=prompt,
            prompt_version=DEFENDER_PROMPT_VERSION,
            model_digest=self._model_digest,
            created_at=_utc_now_iso(),
        )

    def _mock_decision(self, state: NormalizedState | None) -> dict[str, Any]:
        if state is None:
            return {
                "selected_defender_strategy": "observe",
                "target": "",
                "parameters": {},
                "confidence": 0.5,
                "reasoning_summary": "No state was provided, so observe is the safe fallback.",
                "expected_security_gain": 0.1,
                "expected_qos_impact": 0.0,
                "active_pool_update": {"enabled": False, "promote": [], "demote": []},
            }

        security = state.security_context
        qos = state.qos_context
        if security.cloud_seen or security.attack_effect_success:
            action = "quarantine_sensor"
            target = state.entry_node
            parameters: dict[str, Any] = {}
            reason = "Attack indicators reached a high-severity stage, so isolation is preferred."
            security_gain = 0.82
            qos_impact = 0.62
        elif qos.queue_length >= 5 or qos.message_loss_rate > 0.05:
            action = "rate_limit"
            target = state.entry_node
            parameters = {"kbps": 128}
            reason = "Queue or loss pressure suggests throttling traffic before full isolation."
            security_gain = 0.58
            qos_impact = 0.32
        elif state.entry_node == "sen6":
            action = "reroute_traffic"
            target = "sen6"
            parameters = {"via": "s_edge2"}
            reason = "The dual-homed sensor can be steered toward the preferred edge path."
            security_gain = 0.44
            qos_impact = 0.18
        else:
            action = "observe"
            target = ""
            parameters = {}
            reason = "Current indicators do not justify an active intervention yet."
            security_gain = 0.12
            qos_impact = 0.03

        return {
            "selected_defender_strategy": action,
            "target": target,
            "parameters": parameters,
            "confidence": 0.78,
            "reasoning_summary": reason,
            "expected_security_gain": security_gain,
            "expected_qos_impact": qos_impact,
            "active_pool_update": {"enabled": False, "promote": [], "demote": []},
        }
