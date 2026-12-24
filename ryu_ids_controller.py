#!/usr/bin/env python3
"""Ryu OpenFlow 1.3 SDN Controller with Live ML Intrusion Detection & Auto-Mitigation.

Features:
- L2 learning switch with L3/L4-aware IPv4 flow installation (priority=1,
  idle_timeout=20, hard_timeout=60) so OpenFlow flow stats expose the exact
  7 features expected by the trained ML model.
- Background hub thread polling OFPFlowStatsRequest every 3 seconds.
- Real-time multi-class inference via `models/best_sdn_ids.joblib` and
  `models/label_encoder.joblib`.
- Automatic mitigation: installs a high-priority pair-specific drop rule
  (priority=100, idle_timeout=30, empty instructions list) matching the
  malicious `(ipv4_src, ipv4_dst)` pair while legitimate hosts continue
  communicating uninterrupted.

Prometheus telemetry (see metrics_exporter.py) is served on
http://0.0.0.0:9101/metrics while the controller runs.

Run with:
    sudo ./venv/bin/ryu-manager ryu_ids_controller.py
"""

from __future__ import annotations

import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Set, Tuple

import joblib
import numpy as np
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (
    CONFIG_DISPATCHER,
    DEAD_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls,
)
from ryu.lib import hub
from ryu.lib.packet import ethernet, ether_types, ipv4, packet, tcp, udp
from ryu.ofproto import ofproto_v1_3

import metrics_exporter as ids_metrics


BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "best_sdn_ids.joblib"
ENCODER_PATH = BASE_DIR / "models" / "label_encoder.joblib"


class SDNIDSController(app_manager.RyuApp):
    """OpenFlow 1.3 learning switch with live ML-based IDS and auto-blocking."""

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    POLL_INTERVAL_SEC = 3
    FLOW_PRIORITY = 1
    FLOW_IDLE_TIMEOUT = 20
    FLOW_HARD_TIMEOUT = 60
    MITIGATION_PRIORITY = 100
    MITIGATION_IDLE_TIMEOUT = 30
    MIN_PACKETS_FOR_INFERENCE = 10
    PROBE_UNIQUE_PORTS_THRESHOLD = 15
    PROTECTED_SERVER_IPS: Set[str] = {"10.0.0.5"}
    SERVER_FLOOD_PPS_THRESHOLD = 50.0

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.mac_to_port: Dict[int, Dict[str, int]] = {}
        self.datapaths: Dict[int, Any] = {}

        self.model = None
        self.label_encoder = None
        self._load_ml_artifacts()

        # (ipv4_src, ipv4_dst) pairs currently published as Prometheus flow gauges, per dpid
        self._metered_pairs: Dict[int, Set[Tuple[str, str]]] = {}

        self._running = True
        self.monitor_thread = hub.spawn(self._monitor)
        self.logger.info(
            "SDNIDSController initialized (poll interval=%ds, block priority=%d, block idle_timeout=%ds)",
            self.POLL_INTERVAL_SEC,
            self.MITIGATION_PRIORITY,
            self.MITIGATION_IDLE_TIMEOUT,
        )

        metrics_addr, metrics_port = ids_metrics.start_exporter()
        self.logger.info("Prometheus metrics exporter listening on http://%s:%d/metrics", metrics_addr, metrics_port)

    def _load_ml_artifacts(self) -> None:
        """Load the trained scikit-learn pipeline and label encoder."""
        if not MODEL_PATH.exists() or not ENCODER_PATH.exists():
            raise FileNotFoundError(
                f"Missing ML artifacts ({MODEL_PATH} or {ENCODER_PATH}). "
                "Run `./venv/bin/python train_model.py` first."
            )

        self.model = joblib.load(MODEL_PATH)
        self.label_encoder = joblib.load(ENCODER_PATH)
        classes = list(self.label_encoder.classes_)
        self.logger.info("Loaded IDS model from %s (classes=%s)", MODEL_PATH, classes)

    # ------------------------------------------------------------------
    # Switch Lifecycle & Table-Miss Setup
    # ------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev: Any) -> None:
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Install table-miss flow entry (priority=0)
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, priority=0, match=match, actions=actions)
        self.logger.info("Switch s%s (dpid=%016x) connected; table-miss rule installed.", datapath.id, datapath.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev: Any) -> None:
        datapath = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            if datapath.id not in self.datapaths:
                self.logger.info("Registering datapath %016x for flow monitoring.", datapath.id)
                self.datapaths[datapath.id] = datapath
        elif ev.state == DEAD_DISPATCHER:
            if datapath.id in self.datapaths:
                self.logger.info("Unregistering datapath %016x.", datapath.id)
                del self.datapaths[datapath.id]
        ids_metrics.CONNECTED_SWITCHES.set(len(self.datapaths))

    def add_flow(
        self,
        datapath: Any,
        priority: int,
        match: Any,
        actions: list,
        buffer_id: Any = None,
        idle_timeout: int = 0,
        hard_timeout: int = 0,
    ) -> None:
        """Push an OpenFlow 1.3 FlowMod rule to the switch."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        instructions = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        if buffer_id is not None and buffer_id != ofproto.OFP_NO_BUFFER:
            mod = parser.OFPFlowMod(
                datapath=datapath,
                buffer_id=buffer_id,
                priority=priority,
                idle_timeout=idle_timeout,
                hard_timeout=hard_timeout,
                match=match,
                instructions=instructions,
            )
        else:
            mod = parser.OFPFlowMod(
                datapath=datapath,
                priority=priority,
                idle_timeout=idle_timeout,
                hard_timeout=hard_timeout,
                match=match,
                instructions=instructions,
            )
        datapath.send_msg(mod)

    def block_flow_pair(self, datapath: Any, src_ip: str, dst_ip: str) -> None:
        """Install a high-priority OpenFlow 1.3 DROP rule matching malicious (ipv4_src, ipv4_dst)."""
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP,
            ipv4_src=src_ip,
            ipv4_dst=dst_ip,
        )
        # Empty instructions list => OpenFlow 1.3 implicit DROP
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=self.MITIGATION_PRIORITY,
            idle_timeout=self.MITIGATION_IDLE_TIMEOUT,
            match=match,
            instructions=[],
        )
        datapath.send_msg(mod)
        ids_metrics.MITIGATIONS.labels(switch=ids_metrics.switch_label(datapath.id)).inc()
        self.logger.warning(
            "[MITIGATION] Installed DROP rule on dpid=%016x | ipv4_src=%s -> ipv4_dst=%s | "
            "priority=%d | idle_timeout=%ds",
            datapath.id,
            src_ip,
            dst_ip,
            self.MITIGATION_PRIORITY,
            self.MITIGATION_IDLE_TIMEOUT,
        )

    # ------------------------------------------------------------------
    # L2 Learning Switch + L3/L4-Aware IPv4 Flow Installation
    # ------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev: Any) -> None:
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dst = eth.dst
        src = eth.src
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        # Learn source MAC -> switch port
        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # Install flow rule when destination port is known
        if out_port != ofproto.OFPP_FLOOD:
            match = self._build_flow_match(parser, in_port, eth, pkt)
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(
                    datapath=datapath,
                    priority=self.FLOW_PRIORITY,
                    match=match,
                    actions=actions,
                    buffer_id=msg.buffer_id,
                    idle_timeout=self.FLOW_IDLE_TIMEOUT,
                    hard_timeout=self.FLOW_HARD_TIMEOUT,
                )
                return
            self.add_flow(
                datapath=datapath,
                priority=self.FLOW_PRIORITY,
                match=match,
                actions=actions,
                idle_timeout=self.FLOW_IDLE_TIMEOUT,
                hard_timeout=self.FLOW_HARD_TIMEOUT,
            )

        data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(out)

    @staticmethod
    def _build_flow_match(parser: Any, in_port: int, eth: Any, pkt: Any) -> Any:
        """Build an L3/L4 match for IPv4 flows (for 7-feature IDS stats) or L2 match otherwise."""
        if eth.ethertype == ether_types.ETH_TYPE_IP:
            ip_pkt = pkt.get_protocol(ipv4.ipv4)
            if ip_pkt is not None:
                match_kwargs: Dict[str, Any] = {
                    "in_port": in_port,
                    "eth_dst": eth.dst,
                    "eth_type": ether_types.ETH_TYPE_IP,
                    "ipv4_src": ip_pkt.src,
                    "ipv4_dst": ip_pkt.dst,
                    "ip_proto": ip_pkt.proto,
                }
                if ip_pkt.proto == 6:  # TCP
                    tcp_pkt = pkt.get_protocol(tcp.tcp)
                    if tcp_pkt is not None:
                        match_kwargs["tcp_dst"] = tcp_pkt.dst_port
                elif ip_pkt.proto == 17:  # UDP
                    udp_pkt = pkt.get_protocol(udp.udp)
                    if udp_pkt is not None:
                        match_kwargs["udp_dst"] = udp_pkt.dst_port
                return parser.OFPMatch(**match_kwargs)

        return parser.OFPMatch(in_port=in_port, eth_dst=eth.dst, eth_src=eth.src)

    # ------------------------------------------------------------------
    # Background Flow Stats Polling & Live IDS Inference
    # ------------------------------------------------------------------

    def close(self) -> None:
        """Stop the background flow-stats monitor cleanly on controller shutdown."""
        self._running = False
        super().close()

    def _monitor(self) -> None:
        """Background thread polling OFPFlowStatsRequest every 3 seconds."""
        while self._running:
            for dp in list(self.datapaths.values()):
                self._request_stats(dp)
            hub.sleep(self.POLL_INTERVAL_SEC)

    def _request_stats(self, datapath: Any) -> None:
        parser = datapath.ofproto_parser
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev: Any) -> None:
        """Extract 7 features per active IPv4 flow, run ML inference, and auto-block attacks."""
        body = ev.msg.body
        datapath = ev.msg.datapath
        batch_t0 = time.perf_counter()

        # Identify (ipv4_src, ipv4_dst) pairs already mitigated on this switch (priority >= 100)
        active_blocked_pairs: Set[Tuple[str, str]] = set()
        for stat in body:
            if stat.priority >= self.MITIGATION_PRIORITY:
                blocked_src = stat.match.get("ipv4_src")
                blocked_dst = stat.match.get("ipv4_dst")
                if blocked_src and blocked_dst:
                    active_blocked_pairs.add((str(blocked_src), str(blocked_dst)))

        # Aggregate distinct destination ports per (ipv4_src, ipv4_dst) to catch
        # low-packet multi-port scans (e.g., nmap) without disabling the micro-flow ML guard
        scan_t0 = time.perf_counter()
        dst_ports_by_pair: Dict[Tuple[str, str], Set[int]] = defaultdict(set)
        for stat in body:
            if stat.priority == 0 or stat.priority >= self.MITIGATION_PRIORITY:
                continue

            src_ip = stat.match.get("ipv4_src")
            dst_ip = stat.match.get("ipv4_dst")
            if not src_ip or not dst_ip:
                continue

            src_str = str(src_ip)
            dst_str = str(dst_ip)
            if src_str in self.PROTECTED_SERVER_IPS:
                continue

            dst_port = int(stat.match.get("tcp_dst", stat.match.get("udp_dst", 0)))
            if dst_port == 0:
                continue

            dst_ports_by_pair[(src_str, dst_str)].add(dst_port)

        for (src_str, dst_str), ports in dst_ports_by_pair.items():
            if len(ports) >= self.PROBE_UNIQUE_PORTS_THRESHOLD and (src_str, dst_str) not in active_blocked_pairs:
                scan_latency_ms = (time.perf_counter() - scan_t0) * 1000.0
                ids_metrics.ALERTS.labels(attack="Probe").inc()
                self.logger.warning(
                    "[IDS ALERT] Attack=Probe | src=%s -> dst=%s | unique_ports=%d | latency=%.3f ms",
                    src_str,
                    dst_str,
                    len(ports),
                    scan_latency_ms,
                )
                self.block_flow_pair(datapath, src_str, dst_str)
                active_blocked_pairs.add((src_str, dst_str))

        normal_count = 0
        evaluated = 0
        metered_pairs: Set[Tuple[str, str]] = set()
        for stat in body:
            # Skip table-miss (priority == 0) and mitigation drop rules (priority >= 100)
            if stat.priority == 0 or stat.priority >= self.MITIGATION_PRIORITY:
                continue

            src_ip = stat.match.get("ipv4_src")
            dst_ip = stat.match.get("ipv4_dst")
            protocol = stat.match.get("ip_proto")

            # Skip non-IPv4 flows (e.g., ARP) and micro-flows (< 10 packets) such as brief
            # TCP handshakes/replies so they do not trigger false-positive Probe alerts
            if not src_ip or not dst_ip or protocol is None or stat.packet_count < self.MIN_PACKETS_FOR_INFERENCE:
                continue

            src_str = str(src_ip)
            dst_str = str(dst_ip)
            flow_pair = (src_str, dst_str)

            # Avoid re-alerting on stale priority=1 flows for an already-blocked pair
            if flow_pair in active_blocked_pairs:
                continue

            dst_port = stat.match.get("tcp_dst", stat.match.get("udp_dst", 0))
            duration = max(stat.duration_sec + stat.duration_nsec / 1e9, 0.001)
            packet_count = float(stat.packet_count)
            byte_count = float(stat.byte_count)
            packets_per_sec = packet_count / duration
            bytes_per_sec = byte_count / duration

            # Publish the collected telemetry (the model's 7 input features) for Grafana
            evaluated += 1
            metered_pairs.add(flow_pair)
            ids_metrics.record_flow_features(
                src_str,
                dst_str,
                {
                    "packet_count": packet_count,
                    "byte_count": byte_count,
                    "duration_sec": duration,
                    "packets_per_second": packets_per_sec,
                    "bytes_per_second": bytes_per_sec,
                    "protocol": float(protocol),
                    "dst_port": float(dst_port),
                },
            )

            # Exact 7-feature vector matching train_model.py FEATURE_COLUMNS:
            # ["packet_count", "byte_count", "duration_sec", "packets_per_sec",
            #  "bytes_per_sec", "protocol", "dst_port"]
            features = np.array(
                [
                    [
                        packet_count,
                        byte_count,
                        duration,
                        packets_per_sec,
                        bytes_per_sec,
                        float(protocol),
                        float(dst_port),
                    ]
                ],
                dtype=np.float64,
            )

            t0 = time.perf_counter()
            pred_idx = self.model.predict(features)[0]
            pred_label = str(self.label_encoder.inverse_transform([pred_idx])[0])
            latency_ms = (time.perf_counter() - t0) * 1000.0
            ids_metrics.INFERENCE_LATENCY.observe(latency_ms / 1000.0)
            ids_metrics.PREDICTIONS.labels(result=pred_label).inc()

            if pred_label == "Normal":
                normal_count += 1
                continue

            # Prevent self-blocking target server srv1 (10.0.0.5) on reply traffic unless
            # it actually initiates a high-rate flood (> 50 pps)
            if (
                str(src_ip) in self.PROTECTED_SERVER_IPS
                and packets_per_sec <= self.SERVER_FLOOD_PPS_THRESHOLD
            ):
                ids_metrics.PROTECTED_SERVER_SKIPS.inc()
                self.logger.info(
                    "[IDS SKIP] Protected server %s -> %s classified as %s (pkts=%d, pps=%.1f <= %.1f); "
                    "not blocking.",
                    src_ip,
                    dst_ip,
                    pred_label,
                    int(packet_count),
                    packets_per_sec,
                    self.SERVER_FLOOD_PPS_THRESHOLD,
                )
                continue

            ids_metrics.ALERTS.labels(attack=pred_label).inc()
            self.logger.warning(
                "[IDS ALERT] Attack=%s | src=%s -> dst=%s | proto=%s dst_port=%s | "
                "pkts=%d bytes=%d pps=%.1f bps=%.1f | latency=%.3f ms",
                pred_label,
                src_ip,
                dst_ip,
                protocol,
                dst_port,
                int(packet_count),
                int(byte_count),
                packets_per_sec,
                bytes_per_sec,
                latency_ms,
            )
            self.block_flow_pair(datapath, str(src_ip), str(dst_ip))
            active_blocked_pairs.add(flow_pair)

        if normal_count > 0:
            self.logger.info(
                "[IDS MONITOR] dpid=%016x | Normal flows=%d | Active blocks=%d",
                datapath.id,
                normal_count,
                len(active_blocked_pairs),
            )

        # Forget flow gauges whose flows expired in the data plane
        for stale_src, stale_dst in self._metered_pairs.get(datapath.id, set()) - metered_pairs:
            ids_metrics.clear_flow_features(stale_src, stale_dst)
        self._metered_pairs[datapath.id] = metered_pairs

        ids_metrics.record_poll(
            dpid=datapath.id,
            duration_seconds=time.perf_counter() - batch_t0,
            evaluated_flows=evaluated,
            active_blocks=len(active_blocked_pairs),
        )
