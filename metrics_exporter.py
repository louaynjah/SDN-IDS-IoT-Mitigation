#!/usr/bin/env python3
"""Prometheus metrics exporter for the Ryu SDN IDS controller.

The controller runs this exporter as an in-process HTTP server so that every
metric is scraped straight from the control plane, with no extra daemon:

    ryu-manager ryu_ids_controller.py  -->  http://<host>:9101/metrics  -->  Prometheus  -->  Grafana

Exposed series (all prefixed with ``sdn_ids_``):

Collecte / normalisation des donnees (telemetrie OpenFlow par flux) :
    flow_feature{src_ip,dst_ip,feature}   Latest value of each of the 7 model
                                          features (packet_count, byte_count,
                                          duration_sec, packets_per_sec,
                                          bytes_per_sec, protocol, dst_port).
    flows_evaluated{switch}               IPv4 flows present in the last poll.
    poll_duration_seconds                 Time spent handling one flow-stats batch.

Detection :
    predictions_total{result}             Per-flow ML classifications (5 classes).
    alerts_total{attack}                  Confirmed attacks that triggered mitigation.
    inference_latency_seconds             Single-flow scikit-learn predict() latency.
    protected_server_skips_total          Reply traffic from srv1 deliberately ignored.

Mitigation / etat du plan de controle :
    mitigations_total{switch}             DROP rules installed, per switch.
    active_blocks{switch}                 (src, dst) pairs currently blocked per switch.
    connected_switches                    Datapaths registered with the controller.

Configuration (environment variables):
    SDN_IDS_METRICS_ADDR   bind address (default: 0.0.0.0, reachable by Docker)
    SDN_IDS_METRICS_PORT   bind port (default: 9101)
"""

from __future__ import annotations

import os
import threading
from typing import Dict
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server
from socketserver import ThreadingMixIn

from prometheus_client import Counter, Gauge, Histogram, make_wsgi_app

DEFAULT_PORT = 9101  # 8000 is already used by `traffic_sim.py server` on srv1
DEFAULT_ADDR = "0.0.0.0"

FEATURE_NAMES = (
    "packet_count",
    "byte_count",
    "duration_sec",
    "packets_per_second",
    "bytes_per_second",
    "protocol",
    "dst_port",
)

FLOW_FEATURE = Gauge(
    "sdn_ids_flow_feature",
    "Latest OpenFlow-derived feature value per flow pair (model input telemetry).",
    ["src_ip", "dst_ip", "feature"],
)
FLOWS_EVALUATED = Gauge(
    "sdn_ids_flows_evaluated",
    "IPv4 flows inspected during the last flow-stats poll.",
    ["switch"],
)
POLL_DURATION = Histogram(
    "sdn_ids_poll_duration_seconds",
    "Time spent handling one EventOFPFlowStatsReply batch.",
    buckets=(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0),
)

PREDICTIONS = Counter(
    "sdn_ids_predictions_total",
    "Per-flow ML classifications emitted by the IDS.",
    ["result"],
)
ALERTS = Counter(
    "sdn_ids_alerts_total",
    "Attacks confirmed by the IDS, by predicted class.",
    ["attack"],
)
INFERENCE_LATENCY = Histogram(
    "sdn_ids_inference_latency_seconds",
    "Latency of a single scikit-learn predict() call.",
    buckets=(0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05),
)
PROTECTED_SERVER_SKIPS = Counter(
    "sdn_ids_protected_server_skips_total",
    "Reply flows from the protected server intentionally not blocked.",
)

MITIGATIONS = Counter(
    "sdn_ids_mitigations_total",
    "OpenFlow priority=100 DROP rules installed, per switch.",
    ["switch"],
)
ACTIVE_BLOCKS = Gauge(
    "sdn_ids_active_blocks",
    "Mitigated (ipv4_src, ipv4_dst) pairs currently active per switch.",
    ["switch"],
)
CONNECTED_SWITCHES = Gauge(
    "sdn_ids_connected_switches",
    "Number of OpenFlow datapaths registered with the controller.",
)


def switch_label(dpid: int) -> str:
    """Stable switch label matching the controller logs (zero-padded dpid hex)."""
    return f"{dpid:016x}"


def record_flow_features(src_ip: str, dst_ip: str, features: Dict[str, float]) -> None:
    """Publish the 7 model features for one flow pair."""
    for name in FEATURE_NAMES:
        if name in features:
            FLOW_FEATURE.labels(src_ip=src_ip, dst_ip=dst_ip, feature=name).set(features[name])


def clear_flow_features(src_ip: str, dst_ip: str) -> None:
    """Drop a flow pair's series once the flow has expired in the data plane."""
    for name in FEATURE_NAMES:
        try:
            FLOW_FEATURE.remove(src_ip, dst_ip, name)
        except KeyError:  # series already gone
            pass


def record_poll(dpid: int, duration_seconds: float, evaluated_flows: int, active_blocks: int) -> None:
    """Publish per-poll gauges and the batch handling latency."""
    sw = switch_label(dpid)
    FLOWS_EVALUATED.labels(switch=sw).set(evaluated_flows)
    ACTIVE_BLOCKS.labels(switch=sw).set(active_blocks)
    POLL_DURATION.observe(duration_seconds)


class _ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    """Threaded WSGI server so a slow scrape cannot block the controller."""

    daemon_threads = True


class _QuietRequestHandler(WSGIRequestHandler):
    """Keep Ryu's console free of one access-log line per scrape."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        pass


def start_exporter(port: int | None = None, addr: str | None = None) -> tuple[str, int]:
    """Start the Prometheus HTTP endpoint in a daemon thread and return (addr, port).

    ``prometheus_client.start_http_server`` is intentionally not used: it probes
    ``socket.getaddrinfo(..., type=...)``, which fails under the eventlet socket
    monkey-patching that Ryu enables at startup.
    """
    bind_addr = addr or os.environ.get("SDN_IDS_METRICS_ADDR", DEFAULT_ADDR)
    bind_port = (
        int(os.environ["SDN_IDS_METRICS_PORT"])
        if port is None and "SDN_IDS_METRICS_PORT" in os.environ
        else (DEFAULT_PORT if port is None else int(port))
    )
    server = make_server(
        bind_addr,
        bind_port,
        make_wsgi_app(),
        server_class=_ThreadingWSGIServer,
        handler_class=_QuietRequestHandler,
    )
    threading.Thread(
        target=server.serve_forever,
        name="prometheus-exporter",
        daemon=True,
    ).start()
    return bind_addr, bind_port
