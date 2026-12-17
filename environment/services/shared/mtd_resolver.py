"""Client-side resolver for the MTD address directory.

This is the piece that makes IP shuffling *asymmetric*: the defender rotates a
service's address, the attacker's hardcoded target goes dark, but legitimate
traffic keeps flowing because every mission service resolves its destinations
through the controller's directory before it sends.

Design notes
------------

* The directory is served by the Ryu controller at ``GET /mtd/addresses`` on the
  **host-mapped** port (``http://172.17.0.1:8080`` by default).  That address is
  outside the rotated ``10.0.x.x`` space -- exactly like the Caldera C2 channel
  at ``172.17.0.1:8888`` -- so the control plane is never shuffled out from
  under either side.
* Lookups are served from a small TTL cache refreshed by a background thread, so
  a rotation costs one HTTP round trip per ``MTD_RESOLVER_TTL_SECONDS``, not one
  per telemetry message.
* **Fail open.**  If the directory is unreachable the resolver returns the last
  known mapping, and if it never saw one it returns the original address.  A
  broken directory must degrade to "pre-MTD behaviour", never to an outage.
* The resolver is a no-op unless ``MTD_DIRECTORY_URL`` is set, so an unmodified
  deployment behaves exactly as before.

Counters exported on each service's ``/metrics`` and reported to
``cloud-metrics`` (``resolutions_total``, ``rewrites_total``,
``directory_errors_total``, ``last_epoch``) are what let a run show that the
mission followed the rotation while the attacker did not.
"""

import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


DEFAULT_DIRECTORY_URL = ""
DEFAULT_TTL_SECONDS = 2.0
DEFAULT_TIMEOUT_SECONDS = 1.0


def _env(name, default=""):
    return os.environ.get(name, default)


def _env_float(name, default):
    raw = os.environ.get(name)
    if raw in (None, ""):
        return float(default)
    try:
        return float(raw)
    except ValueError:
        return float(default)


class MtdAddressResolver:
    """Resolve real service addresses to their current virtual address."""

    def __init__(
        self,
        directory_url=None,
        ttl_seconds=None,
        timeout_seconds=None,
        node_id="",
        auto_refresh=True,
    ):
        self.directory_url = (
            directory_url
            if directory_url is not None
            else _env("MTD_DIRECTORY_URL", DEFAULT_DIRECTORY_URL)
        ).strip()
        self.ttl_seconds = (
            float(ttl_seconds)
            if ttl_seconds is not None
            else _env_float("MTD_RESOLVER_TTL_SECONDS", DEFAULT_TTL_SECONDS)
        )
        self.timeout_seconds = (
            float(timeout_seconds)
            if timeout_seconds is not None
            else _env_float("MTD_RESOLVER_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)
        )
        self.node_id = node_id or _env("MTD_NODE_ID", "")

        self._lock = threading.RLock()
        self._map = {}          # real IP -> current virtual IP
        self._epoch = 0
        self._fetched_at = 0.0
        self._thread = None
        self._stop = threading.Event()
        self.counters = {
            "resolutions_total": 0,
            "rewrites_total": 0,
            "passthrough_total": 0,
            "refreshes_total": 0,
            "directory_errors_total": 0,
            "last_epoch": 0,
            "last_refresh_age_seconds": 0.0,
            "last_error": "",
        }

        if self.enabled and auto_refresh:
            self.refresh()
            self.start()

    # ------------------------------------------------------------------

    @property
    def enabled(self):
        return bool(self.directory_url)

    def start(self):
        if not self.enabled or self._thread is not None:
            return
        self._thread = threading.Thread(target=self._refresh_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _refresh_loop(self):
        while not self._stop.wait(max(self.ttl_seconds, 0.2)):
            self.refresh()

    # ------------------------------------------------------------------

    def refresh(self):
        """Fetch the directory once.  Never raises -- failures fail open."""
        if not self.enabled:
            return False
        request = urllib.request.Request(self.directory_url, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8") or "{}")
        except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError) as error:
            with self._lock:
                self.counters["directory_errors_total"] += 1
                self.counters["last_error"] = str(error)
            return False

        mapping = ((payload or {}).get("map") or {}).get("real_to_virtual") or {}
        if not isinstance(mapping, dict):
            mapping = {}

        with self._lock:
            # Keep only string->string entries; a malformed directory must not
            # be able to poison the mission's destination table.
            self._map = {
                str(real): str(virtual)
                for real, virtual in mapping.items()
                if real and virtual
            }
            self._epoch = int((payload or {}).get("epoch", 0) or 0)
            self._fetched_at = time.monotonic()
            self.counters["refreshes_total"] += 1
            self.counters["last_epoch"] = self._epoch
            self.counters["last_error"] = ""
        return True

    def _maybe_refresh(self):
        if not self.enabled:
            return
        with self._lock:
            age = time.monotonic() - self._fetched_at if self._fetched_at else None
        if age is None or age > self.ttl_seconds:
            self.refresh()

    # ------------------------------------------------------------------

    def resolve_host(self, host):
        """Return the address to actually dial for ``host``."""
        host = str(host or "")
        if not self.enabled or not host:
            return host
        self._maybe_refresh()
        with self._lock:
            self.counters["resolutions_total"] += 1
            virtual = self._map.get(host)
            if virtual and virtual != host:
                self.counters["rewrites_total"] += 1
                return virtual
            self.counters["passthrough_total"] += 1
            return host

    def resolve_url(self, url):
        """Rewrite the host part of ``url`` to the current virtual address.

        Anything that is not a plain IPv4 host in the managed space is returned
        untouched, so the cloud logger, the metrics sink and any host-mapped
        control URL are never rewritten.
        """
        url = str(url or "")
        if not self.enabled or not url:
            return url
        try:
            parts = urllib.parse.urlsplit(url)
            hostname = parts.hostname
            # SplitResult.port raises ValueError for a non-numeric / out-of-range
            # port, so it must be read inside the try: the resolver fails OPEN on
            # any parse error, never closed.
            port = parts.port
        except ValueError:
            return url
        if not hostname:
            return url

        resolved = self.resolve_host(hostname)
        if resolved == hostname:
            return url

        netloc = resolved
        if port:
            netloc = f"{resolved}:{port}"
        if parts.username:
            credentials = parts.username
            if parts.password:
                credentials = f"{credentials}:{parts.password}"
            netloc = f"{credentials}@{netloc}"
        return urllib.parse.urlunsplit(
            (parts.scheme, netloc, parts.path, parts.query, parts.fragment)
        )

    def resolve_urls(self, urls):
        return [self.resolve_url(url) for url in (urls or [])]

    # ------------------------------------------------------------------

    def snapshot(self):
        with self._lock:
            age = (time.monotonic() - self._fetched_at) if self._fetched_at else -1.0
            counters = dict(self.counters)
            counters["last_refresh_age_seconds"] = round(age, 3)
            return {
                "enabled": self.enabled,
                "directory_url": self.directory_url,
                "ttl_seconds": self.ttl_seconds,
                "node_id": self.node_id,
                "epoch": self._epoch,
                "known_rotations": dict(self._map),
                "counters": counters,
            }

    def metric_lines(self, metric_line, labels=None):
        """Prometheus lines for the calling service's ``/metrics``."""
        labels = dict(labels or {})
        snapshot = self.snapshot()
        counters = snapshot["counters"]
        return [
            metric_line("mtd_resolver_enabled", 1 if snapshot["enabled"] else 0, labels),
            metric_line("mtd_resolver_epoch", snapshot["epoch"], labels),
            metric_line("mtd_resolver_resolutions_total", counters["resolutions_total"], labels),
            metric_line("mtd_resolver_rewrites_total", counters["rewrites_total"], labels),
            metric_line("mtd_resolver_refreshes_total", counters["refreshes_total"], labels),
            metric_line(
                "mtd_resolver_directory_errors_total",
                counters["directory_errors_total"],
                labels,
            ),
            metric_line(
                "mtd_resolver_last_refresh_age_seconds",
                counters["last_refresh_age_seconds"],
                labels,
            ),
        ]


_SHARED_RESOLVER = None
_SHARED_LOCK = threading.Lock()


def shared_resolver(node_id=""):
    """Process-wide resolver, created from the environment on first use."""
    global _SHARED_RESOLVER
    with _SHARED_LOCK:
        if _SHARED_RESOLVER is None:
            _SHARED_RESOLVER = MtdAddressResolver(node_id=node_id)
        return _SHARED_RESOLVER


def reset_shared_resolver():
    """Test hook -- drop the process-wide resolver."""
    global _SHARED_RESOLVER
    with _SHARED_LOCK:
        if _SHARED_RESOLVER is not None:
            _SHARED_RESOLVER.stop()
        _SHARED_RESOLVER = None
