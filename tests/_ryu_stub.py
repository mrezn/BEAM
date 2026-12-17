"""Minimal Ryu / webob stand-ins so ``controller_app`` is importable in tests.

Ryu pins eventlet and an old Python, so it cannot be installed in the same
environment as the rest of the test suite.  Rather than leave the controller
untested, this module injects just enough of the Ryu surface into
``sys.modules`` for ``environment/sdn/controller_app.py`` to import and run, and
records every OpenFlow message the app would have sent so tests can assert on
them.

Nothing here emulates OpenFlow semantics -- it is a recorder, not a switch.  The
rotation *policy* is tested directly in ``tests/test_address_rotation.py``; this
stub covers the translation from policy to messages.
"""

from __future__ import annotations

import sys
import types
from typing import Any, Dict, List


# --------------------------------------------------------------------------
# recorded OpenFlow messages
# --------------------------------------------------------------------------


class RecordedMessage:
    def __init__(self, kind: str, **fields: Any) -> None:
        self.kind = kind
        self.fields = fields

    def __getattr__(self, name: str) -> Any:
        try:
            return self.fields[name]
        except KeyError as error:  # pragma: no cover - defensive
            raise AttributeError(name) from error

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<{self.kind} {self.fields}>"


class FakeOFProto:
    OFP_VERSION = 0x04
    OFP_NO_BUFFER = 0xFFFFFFFF
    OFPP_CONTROLLER = 0xFFFFFFFD
    OFPP_FLOOD = 0xFFFFFFFB
    OFPP_ANY = 0xFFFFFFFF
    OFPG_ANY = 0xFFFFFFFF
    OFPCML_NO_BUFFER = 0xFFFF
    OFPIT_APPLY_ACTIONS = 4
    OFPIT_METER = 6
    OFPFC_DELETE = 3
    OFPMC_ADD = 0
    OFPMC_DELETE = 1
    OFPMF_KBPS = 1
    OFPM_ALL = 0xFFFFFFFF


class FakeParser:
    """Every constructor returns a :class:`RecordedMessage`."""

    @staticmethod
    def OFPMatch(**kwargs: Any) -> Dict[str, Any]:
        return dict(kwargs)

    @staticmethod
    def OFPActionOutput(port: int, max_len: int = 0) -> RecordedMessage:
        return RecordedMessage("OFPActionOutput", port=port, max_len=max_len)

    @staticmethod
    def OFPActionSetField(**kwargs: Any) -> RecordedMessage:
        return RecordedMessage("OFPActionSetField", **kwargs)

    @staticmethod
    def OFPInstructionActions(instruction_type: int, actions: Any) -> RecordedMessage:
        return RecordedMessage(
            "OFPInstructionActions", type=instruction_type, actions=list(actions)
        )

    @staticmethod
    def OFPInstructionGotoTable(table_id: int) -> RecordedMessage:
        return RecordedMessage("OFPInstructionGotoTable", table_id=table_id)

    @staticmethod
    def OFPInstructionMeter(meter_id: int, instruction_type: int = 0) -> RecordedMessage:
        return RecordedMessage("OFPInstructionMeter", meter_id=meter_id, type=instruction_type)

    @staticmethod
    def OFPFlowMod(**kwargs: Any) -> RecordedMessage:
        return RecordedMessage("OFPFlowMod", **kwargs)

    @staticmethod
    def OFPMeterMod(**kwargs: Any) -> RecordedMessage:
        return RecordedMessage("OFPMeterMod", **kwargs)

    @staticmethod
    def OFPMeterBandDrop(**kwargs: Any) -> RecordedMessage:
        return RecordedMessage("OFPMeterBandDrop", **kwargs)

    @staticmethod
    def OFPPacketOut(**kwargs: Any) -> RecordedMessage:
        return RecordedMessage("OFPPacketOut", **kwargs)

    @staticmethod
    def OFPMeterStatsRequest(datapath: Any, flags: int, meter_id: int) -> RecordedMessage:
        return RecordedMessage("OFPMeterStatsRequest", meter_id=meter_id)

    @staticmethod
    def OFPFlowStatsRequest(*args: Any, **kwargs: Any) -> RecordedMessage:
        return RecordedMessage("OFPFlowStatsRequest", args=args, kwargs=kwargs)


class FakeDatapath:
    def __init__(self, dpid: int) -> None:
        self.id = dpid
        self.ofproto = FakeOFProto
        self.ofproto_parser = FakeParser
        self.sent: List[RecordedMessage] = []

    def send_msg(self, message: RecordedMessage) -> None:
        self.sent.append(message)

    # convenience for assertions -------------------------------------------

    def flow_mods(self) -> List[RecordedMessage]:
        return [m for m in self.sent if m.kind == "OFPFlowMod"]

    def clear(self) -> None:
        self.sent.clear()


# --------------------------------------------------------------------------
# module injection
# --------------------------------------------------------------------------


def _module(name: str, **attributes: Any) -> types.ModuleType:
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    sys.modules[name] = module
    return module


class _RyuApp:
    OFP_VERSIONS: List[int] = []
    _CONTEXTS: Dict[str, Any] = {}

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        import logging

        self.logger = logging.getLogger("ryu-stub")


class _ControllerBase:
    def __init__(self, req: Any, link: Any, data: Any, **_config: Any) -> None:
        self.req = req
        self.link = link
        self.data = data


class _WSGIApplication:
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        self.registered: List[Any] = []

    def register(self, controller: Any, data: Any = None) -> None:
        self.registered.append((controller, data))


def _route(*_args: Any, **_kwargs: Any):
    def decorator(function):
        return function

    return decorator


def _set_ev_cls(*_args: Any, **_kwargs: Any):
    def decorator(function):
        return function

    return decorator


class _Hub:
    """``hub.spawn`` must not actually start a thread in tests."""

    spawned: List[Any] = []

    @classmethod
    def spawn(cls, function: Any, *args: Any, **kwargs: Any) -> Any:
        cls.spawned.append((function, args, kwargs))
        return function

    @staticmethod
    def sleep(_seconds: float) -> None:  # pragma: no cover - never reached
        raise RuntimeError("hub.sleep must not run inside the test stub")


class _Packet:
    def __init__(self, data: Any = None) -> None:
        self.data = data
        self.protocols: List[Any] = []

    def add_protocol(self, protocol: Any) -> None:
        self.protocols.append(protocol)

    def get_protocol(self, protocol_class: Any) -> Any:
        for protocol in self.protocols:
            if isinstance(protocol, protocol_class):
                return protocol
        return None

    def serialize(self) -> None:
        self.data = b"serialised"


class _Ethernet:
    def __init__(self, ethertype: int = 0, dst: str = "", src: str = "") -> None:
        self.ethertype = ethertype
        self.dst = dst
        self.src = src


class _Arp:
    def __init__(
        self,
        opcode: int = 1,
        src_mac: str = "",
        src_ip: str = "",
        dst_mac: str = "",
        dst_ip: str = "",
    ) -> None:
        self.opcode = opcode
        self.src_mac = src_mac
        self.src_ip = src_ip
        self.dst_mac = dst_mac
        self.dst_ip = dst_ip


class _Ipv4:
    def __init__(self, src: str = "", dst: str = "") -> None:
        self.src = src
        self.dst = dst


class _Response:
    def __init__(self, content_type: str = "", body: bytes = b"", status: int = 200) -> None:
        self.content_type = content_type
        self.body = body
        self.status = status

    def json(self) -> Any:
        import json

        return json.loads(self.body.decode("utf-8"))


_INSTALLED = False


def install() -> None:
    """Inject the stub modules.  Safe to call repeatedly."""
    global _INSTALLED
    if _INSTALLED:
        return

    _module("ryu")
    _module("ryu.app")
    _module(
        "ryu.app.wsgi",
        ControllerBase=_ControllerBase,
        WSGIApplication=_WSGIApplication,
        route=_route,
    )
    _module("ryu.base")
    _module("ryu.base.app_manager", RyuApp=_RyuApp)
    _module("ryu.controller")

    event_names = (
        "EventOFPSwitchFeatures",
        "EventOFPStateChange",
        "EventOFPPacketIn",
        "EventOFPMeterStatsReply",
        "EventOFPFlowStatsReply",
    )
    _module("ryu.controller.ofp_event", **{name: type(name, (), {}) for name in event_names})
    _module(
        "ryu.controller.handler",
        CONFIG_DISPATCHER="config",
        DEAD_DISPATCHER="dead",
        MAIN_DISPATCHER="main",
        set_ev_cls=_set_ev_cls,
    )

    _module("ryu.lib", hub=_Hub)
    _module("ryu.lib.hub", spawn=_Hub.spawn, sleep=_Hub.sleep)

    ether_types = types.SimpleNamespace(
        ETH_TYPE_IP=0x0800, ETH_TYPE_ARP=0x0806, ETH_TYPE_LLDP=0x88CC
    )
    arp_module = _module("ryu.lib.packet.arp", arp=_Arp, ARP_REQUEST=1, ARP_REPLY=2)
    ethernet_module = _module("ryu.lib.packet.ethernet", ethernet=_Ethernet)
    ipv4_module = _module("ryu.lib.packet.ipv4", ipv4=_Ipv4)
    packet_module = _module("ryu.lib.packet.packet", Packet=_Packet)
    _module("ryu.lib.packet.ether_types", **vars(ether_types))
    _module(
        "ryu.lib.packet",
        arp=arp_module,
        ethernet=ethernet_module,
        ipv4=ipv4_module,
        packet=packet_module,
        ether_types=ether_types,
    )

    _module("ryu.ofproto")
    _module("ryu.ofproto.ofproto_v1_3", OFP_VERSION=FakeOFProto.OFP_VERSION)

    topology_event = _module(
        "ryu.topology.event",
        EventSwitchEnter=type("EventSwitchEnter", (), {}),
        EventSwitchLeave=type("EventSwitchLeave", (), {}),
        EventLinkAdd=type("EventLinkAdd", (), {}),
        EventLinkDelete=type("EventLinkDelete", (), {}),
        EventHostAdd=type("EventHostAdd", (), {}),
    )
    _module("ryu.topology", event=topology_event)
    _module(
        "ryu.topology.api",
        get_link=lambda *_args, **_kwargs: [],
        get_switch=lambda *_args, **_kwargs: [],
    )

    if "webob" not in sys.modules:
        _module("webob", Response=_Response)

    _INSTALLED = True


def make_controller(switch_names=("s_edge1", "s_edge2", "s_edge3", "s_core", "s_cloud")):
    """Build a ``LlmMtdController`` wired to fake datapaths."""
    install()
    from environment.network.network_model import DPID_BY_SWITCH_NAME
    from environment.sdn import controller_app

    app = controller_app.LlmMtdController(wsgi=_WSGIApplication())
    for name in switch_names:
        dpid = DPID_BY_SWITCH_NAME[name]
        app.datapaths[dpid] = FakeDatapath(dpid)
    return app


def datapath_for(app, switch_name: str) -> FakeDatapath:
    from environment.network.network_model import DPID_BY_SWITCH_NAME

    return app.datapaths[DPID_BY_SWITCH_NAME[switch_name]]


def clear_all(app) -> None:
    for datapath in app.datapaths.values():
        datapath.clear()
