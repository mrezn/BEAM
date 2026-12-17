"""The resolver is what keeps the mission alive while addresses shuffle."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

SHARED = Path(__file__).resolve().parents[1] / "environment" / "services" / "shared"
if str(SHARED) not in sys.path:
    sys.path.insert(0, str(SHARED))

from mtd_resolver import MtdAddressResolver, reset_shared_resolver, shared_resolver  # noqa: E402


class DirectoryServer:
    """Stands in for ``GET /mtd/addresses`` on the Ryu controller."""

    def __init__(self, payload):
        self.payload = payload
        self.requests = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_GET(self):
                outer.requests += 1
                body = json.dumps(outer.payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self):
        host, port = self.server.server_address
        return f"http://{host}:{port}/mtd/addresses"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()


def directory(real_to_virtual, epoch=1):
    return {
        "schema_version": "llm-mtd-address-directory-v1",
        "epoch": epoch,
        "map": {
            "real_to_virtual": real_to_virtual,
            "virtual_to_real": {v: k for k, v in real_to_virtual.items()},
        },
    }


@pytest.fixture(autouse=True)
def _clean_shared_resolver():
    reset_shared_resolver()
    yield
    reset_shared_resolver()


def test_disabled_without_a_directory_url_so_old_deployments_are_unchanged():
    resolver = MtdAddressResolver(directory_url="", auto_refresh=False)
    assert resolver.enabled is False
    url = "http://10.0.2.1:8000/telemetry"
    assert resolver.resolve_url(url) == url
    assert resolver.resolve_host("10.0.2.1") == "10.0.2.1"


def test_rewrites_a_rotated_destination_and_keeps_the_port_and_path():
    with DirectoryServer(directory({"10.0.2.1": "10.0.2.91"})) as server:
        resolver = MtdAddressResolver(directory_url=server.url, ttl_seconds=60, auto_refresh=False)
        assert resolver.refresh() is True
        assert (
            resolver.resolve_url("http://10.0.2.1:8000/telemetry")
            == "http://10.0.2.91:8000/telemetry"
        )
        assert resolver.resolve_host("10.0.2.1") == "10.0.2.91"


def test_unrotated_hosts_are_left_alone():
    """The logger and metrics sink must never be rewritten out from under us."""
    with DirectoryServer(directory({"10.0.2.1": "10.0.2.91"})) as server:
        resolver = MtdAddressResolver(directory_url=server.url, ttl_seconds=60, auto_refresh=False)
        resolver.refresh()
        for url in (
            "http://10.0.10.14:8000/attack/event",
            "http://172.17.0.1:8888/beacon",
            "http://cloud-metrics:8000/metrics",
        ):
            assert resolver.resolve_url(url) == url


def test_fails_open_when_the_directory_is_unreachable():
    resolver = MtdAddressResolver(
        directory_url="http://127.0.0.1:1/mtd/addresses",
        ttl_seconds=60,
        timeout_seconds=0.2,
        auto_refresh=False,
    )
    assert resolver.refresh() is False
    # A broken directory must degrade to pre-MTD behaviour, never to an outage.
    assert (
        resolver.resolve_url("http://10.0.2.1:8000/telemetry")
        == "http://10.0.2.1:8000/telemetry"
    )
    assert resolver.snapshot()["counters"]["directory_errors_total"] >= 1


def test_keeps_the_last_known_mapping_when_the_directory_goes_away():
    with DirectoryServer(directory({"10.0.2.1": "10.0.2.91"})) as server:
        resolver = MtdAddressResolver(directory_url=server.url, ttl_seconds=60, auto_refresh=False)
        resolver.refresh()
    # server is now down; the cached mapping must survive
    resolver.timeout_seconds = 0.2
    assert resolver.resolve_host("10.0.2.1") == "10.0.2.91"


def test_ttl_controls_how_often_the_directory_is_polled():
    with DirectoryServer(directory({"10.0.2.1": "10.0.2.91"})) as server:
        resolver = MtdAddressResolver(directory_url=server.url, ttl_seconds=60, auto_refresh=False)
        resolver.refresh()
        before = server.requests
        for _ in range(20):
            resolver.resolve_host("10.0.2.1")
        assert server.requests == before, "a long TTL must not poll per message"

        resolver.ttl_seconds = 0.0
        resolver.resolve_host("10.0.2.1")
        assert server.requests > before, "an expired TTL must refresh"


def test_a_new_epoch_moves_traffic_to_the_new_address():
    payload = directory({"10.0.2.1": "10.0.2.91"}, epoch=1)
    with DirectoryServer(payload) as server:
        resolver = MtdAddressResolver(directory_url=server.url, ttl_seconds=0.0, auto_refresh=False)
        resolver.refresh()
        assert resolver.resolve_host("10.0.2.1") == "10.0.2.91"

        server.payload = directory({"10.0.2.1": "10.0.2.188"}, epoch=2)
        assert resolver.resolve_host("10.0.2.1") == "10.0.2.188"
        assert resolver.snapshot()["epoch"] == 2


def test_a_malformed_directory_cannot_poison_the_destination_table():
    with DirectoryServer({"map": {"real_to_virtual": "not-a-dict"}}) as server:
        resolver = MtdAddressResolver(directory_url=server.url, ttl_seconds=60, auto_refresh=False)
        assert resolver.refresh() is True
        assert resolver.resolve_host("10.0.2.1") == "10.0.2.1"

    with DirectoryServer({"map": {"real_to_virtual": {"10.0.2.1": ""}}}) as server:
        resolver = MtdAddressResolver(directory_url=server.url, ttl_seconds=60, auto_refresh=False)
        resolver.refresh()
        assert resolver.resolve_host("10.0.2.1") == "10.0.2.1"


def test_counters_show_the_mission_followed_the_rotation():
    with DirectoryServer(directory({"10.0.2.1": "10.0.2.91"})) as server:
        resolver = MtdAddressResolver(directory_url=server.url, ttl_seconds=60, auto_refresh=False)
        resolver.refresh()
        resolver.resolve_url("http://10.0.2.1:8000/telemetry")
        resolver.resolve_url("http://10.0.10.14:8000/attack/event")

        counters = resolver.snapshot()["counters"]
        assert counters["rewrites_total"] == 1
        assert counters["passthrough_total"] == 1
        assert counters["resolutions_total"] == 2

        from mtd_common import metric_line

        lines = "\n".join(resolver.metric_lines(metric_line, {"service": "sensor_node"}))
        assert 'mtd_resolver_rewrites_total{service="sensor_node"} 1' in lines
        assert "mtd_resolver_epoch" in lines


def test_post_json_resolves_the_destination():
    """Every mission service goes through post_json, so this is the hinge."""
    import mtd_common

    with DirectoryServer(directory({"10.0.2.1": "10.0.2.91"})) as server:
        resolver = MtdAddressResolver(directory_url=server.url, ttl_seconds=60, auto_refresh=False)
        resolver.refresh()
        import mtd_resolver

        mtd_resolver._SHARED_RESOLVER = resolver

        assert (
            mtd_common.resolve_url("http://10.0.2.1:8000/telemetry")
            == "http://10.0.2.91:8000/telemetry"
        )
        result = mtd_common.post_json("http://10.0.2.1:8000/telemetry", {"x": 1}, timeout=0.2)
        assert result["requested_url"] == "http://10.0.2.1:8000/telemetry"
        assert result["resolved_url"] == "http://10.0.2.91:8000/telemetry"


def test_malformed_port_on_a_managed_host_fails_open_not_closed():
    """Regression: SplitResult.port raises on a bad port; the resolver must
    return the original URL, never propagate the exception into the mission."""
    with DirectoryServer(directory({"10.0.2.5": "10.0.2.99"})) as server:
        resolver = MtdAddressResolver(directory_url=server.url, ttl_seconds=60, auto_refresh=False)
        resolver.refresh()
        for bad in ("http://10.0.2.5:99999/telemetry", "http://10.0.2.5:PORT/telemetry"):
            # must not raise, and must return the original untouched
            assert resolver.resolve_url(bad) == bad
        # a well-formed port on the same host still rewrites
        assert resolver.resolve_url("http://10.0.2.5:8000/x") == "http://10.0.2.99:8000/x"


def test_shared_resolver_is_process_wide():
    first = shared_resolver("sen4")
    assert shared_resolver("sen4") is first
    reset_shared_resolver()
    assert shared_resolver("sen4") is not first
