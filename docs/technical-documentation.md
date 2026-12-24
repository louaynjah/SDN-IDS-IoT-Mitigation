# Technical Documentation — Observability Layer for the SDN IoT IDS

**Component:** Prometheus metrics collection + Grafana visualization
**Project:** SDN-based IoT intrusion detection and auto-mitigation (Ryu + OpenFlow 1.3 + Mininet)
**Document version:** 1.0 — 24 December 2026
**Scope:** the observability work added on top of the existing controller, ML model and testbed. It covers what is collected, how it is normalized, how it is scraped, what is displayed, how it was verified, and what its limits are.

---

## 1. Objective

The IDS originally emitted its telemetry only as console lines (`[IDS ALERT]`, `[IDS MONITOR]`, `[MITIGATION]`). That is enough to prove detection works once, but not enough to observe a system over time: no history, no aggregation, no way to compare a flow's rate against the detection threshold, and no shared view.

This work adds a measurement layer with three goals:

| Goal | Implementation |
| :-- | :-- |
| **Collect** the data plane telemetry already gathered by the controller | Per-flow gauges for the 7 model features, per-switch counters/gauges |
| **Normalize** it into a stable, typed metric contract | Fixed `sdn_ids_*` names, label schema, units and Prometheus types (counter/gauge/histogram) |
| **Visualize** detections and their effects | Provisioned Grafana dashboard (12 panels) + PromQL views in Prometheus |

A deliberate constraint: **no duplication of instrumentation**. The exporter reads the same values the ML pipeline consumes, so the dashboard is a view of the detection input, not a parallel estimate of it.

---

## 2. Architecture

```text
┌──────────────────────────────────────────────┐
│ Mininet testbed (s1, s2, s3 — OpenFlow 1.3)  │
│  h1/h2/att1 ──► srv1 10.0.0.5                │
└───────────────────┬──────────────────────────┘
                    │ OFPFlowStatsReply every 3 s
┌───────────────────▼──────────────────────────┐
│ ryu_ids_controller.py (Ryu 4.34)             │
│  ├─ flow stats → 7 features → ML predict     │
│  ├─ Probe aggregation (unique dst ports)     │
│  ├─ mitigation: priority=100 DROP (30 s idle)│
│  └─ metrics_exporter.py  (:9101/metrics)     │
└───────────────────┬──────────────────────────┘
                    │ HTTP pull, scrape_interval: 2 s
┌───────────────────▼──────────────────────────┐
│ Prometheus v2.55.1 (:9090, retention 7 d)    │
└───────────────────┬──────────────────────────┘
                    │ PromQL datasource (uid: prometheus)
┌───────────────────▼──────────────────────────┐
│ Grafana 11.3.0 (:3000)                       │
│  folder "SDN IDS" → dashboard sdn-ids-overview│
└──────────────────────────────────────────────┘
```

### 2.1 Components

| Component | Location | Role |
| :-- | :-- | :-- |
| Exporter | `metrics_exporter.py` (177 lines) | Registers the metric families, serves `/metrics`, cleans up stale flow series |
| Instrumentation | `ryu_ids_controller.py` (+54 lines) | Calls the exporter at the exact points where telemetry, predictions and mitigations happen |
| Prometheus | `monitoring/prometheus/prometheus.yml` | Pulls the exporter every 2 s, stores 7 days, attaches `component`/`testbed` labels |
| Grafana | `monitoring/grafana/*` | Datasource + dashboard provisioning, dashboard JSON |
| Stack definition | `monitoring/docker-compose.yml` | Pinned images, ports, named volumes, `host.docker.internal` mapping |

### 2.2 Ports

| Port | Service | Binding |
| :-- | :-- | :-- |
| `9101` | Ryu exporter | `0.0.0.0` (must be reachable from the Docker bridge) |
| `9090` | Prometheus | `127.0.0.1:9090` via compose port mapping |
| `3000` | Grafana | `127.0.0.1:3000`, credentials `admin` / `admin` |
| `6653` | OpenFlow controller | unchanged, not part of this work |

`9101` was chosen because `8000` is already bound by `traffic_sim.py server`, which runs inside the `srv1` namespace.

---

## 3. Design decisions

1. **In-process exporter instead of a sidecar/Pushgateway.**
   The controller already holds every value (features, predictions, latencies). A separate process would need IPC or duplication, and a push model would add another failure point. With a pull model, Prometheus itself tells us whether the control plane is alive (`up`) — a free liveness probe for the controller.

2. **A dedicated module, not inline metrics.**
   `metrics_exporter.py` owns the registry, names, units and docstrings; the controller only calls semantic helpers (`record_flow_features`, `record_poll`). This keeps the detection logic readable and lets the metric contract be reviewed in one place.

3. **Expose the 7 model features as gauges, keyed by `(src_ip, dst_ip, feature)`.**
   This normalizes the data plane into exactly the model's input space, so a dashboard panel and the ML decision are guaranteed to describe the same numbers. Rate features are computed once (in the controller) and published as values — Prometheus does not recompute pps/bps, avoiding two slightly different definitions.

4. **Bounded cardinality with explicit cleanup.**
   Per-flow series would otherwise accumulate forever after flows expire. The controller tracks the pairs it metered in the last poll per datapath and calls `clear_flow_features()` for the difference, so Grafana shows only live flow pairs.

5. **`docker run`-independent WSGI server (important compatibility detail).**
   `prometheus_client.start_http_server()` calls `socket.getaddrinfo(..., type=socket.SOCK_STREAM)`. Ryu monkey-patches sockets through eventlet, whose `getaddrinfo` does not accept the `type` keyword, so the standard helper crashes with `TypeError: getaddrinfo() got an unexpected keyword argument 'type'`. The exporter therefore serves `make_wsgi_app()` from a plain threaded `wsgiref` server (`_ThreadingWSGIServer`, `daemon_threads=True`), started in a daemon thread. This is version-independent and keeps a slow scrape from blocking the controller.

6. **Configuration as code for Grafana.**
   Datasource and dashboard are provisioned from files mounted read-only, so a fresh clone reproduces the exact same view with no manual clicks; the dashboard remains editable in the UI for exploration.

7. **2 s scrape interval against a 3 s poll.**
   Each poll batch is sampled at least once, and the exporter endpoint itself is cheap (~3 ms), so the dashboard follows the controller's own cadence instead of smoothing it away.

---

## 4. Metric contract

All series share the prefix `sdn_ids_` and the target labels `job="sdn-ids-ryu"`, `component="ryu-controller"`, `testbed="mininet-3switch"`, `instance="host.docker.internal:9101"`.

### 4.1 Families

| Metric | Type | Labels | Semantics |
| :-- | :-- | :-- | :-- |
| `sdn_ids_flow_feature` | gauge | `src_ip`, `dst_ip`, `feature` | Latest value of each of the 7 model features for a flow pair: `packet_count`, `byte_count`, `duration_sec`, `packets_per_second`, `bytes_per_second`, `protocol`, `dst_port`. Removed when the pair disappears from flow stats. |
| `sdn_ids_flows_evaluated` | gauge | `switch` | IPv4 flows inspected in the **last** poll, per datapath (set, not accumulated). |
| `sdn_ids_poll_duration_seconds` | histogram | — | Wall time to process one `EventOFPFlowStatsReply` batch (buckets 0.5 ms → 1 s). |
| `sdn_ids_predictions_total` | counter | `result` | ML classifications emitted, per class (`Normal`, `DoS`, `DDoS`, `Probe`, `BruteForce`). Incremented per flow **per poll**. |
| `sdn_ids_alerts_total` | counter | `attack` | Confirmed attacks that actually triggered a mitigation. One increment per blocked pair (Probe included). |
| `sdn_ids_inference_latency_seconds` | histogram | — | Single `model.predict()` call latency (buckets 0.1 ms → 50 ms). |
| `sdn_ids_protected_server_skips_total` | counter | — | `srv1` reply flows deliberately **not** blocked (false-positive guard). |
| `sdn_ids_mitigations_total` | counter | `switch` | `priority=100` DROP rules installed, per switch. |
| `sdn_ids_active_blocks` | gauge | `switch` | `(ipv4_src, ipv4_dst)` pairs blocked at the end of the last poll. |
| `sdn_ids_connected_switches` | gauge | — | Datapaths registered with the controller (3 with the full topology). |

The registry also exposes the default Python/process collectors (`python_gc_*`, `process_cpu_seconds_total`, …), which is why `/metrics` returns more families than the table above.

### 4.2 Label schema notes

- `switch` uses zero-padded 16-hex-digit dpids (`0000000000000001`), identical to the `[IDS ALERT] ... dpid=` format, so log lines and dashboard legends can be matched by eye.
- `src_ip`/`dst_ip` are the mitigation key: the DROP rule itself matches `(ipv4_src, ipv4_dst)`. If several concurrent flows share a pair (e.g. different destination ports), the pair's gauge holds the most recent observation — consistent with mitigation granularity.
- Cardinality is proportional to active flow pairs × 7, plus 3 switches; measured 93 series during an attack run (§7.4).

---

## 5. Implementation

### 5.1 Exporter (`metrics_exporter.py`)

- `FEATURE_NAMES` is the single source of truth for the 7 features, mirroring `train_model.py`'s `FEATURE_COLUMNS`.
- `record_flow_features()` sets the 7 gauges for a pair; `clear_flow_features()` removes them, tolerating already-removed series (`KeyError`).
- `record_poll()` sets `flows_evaluated`/`active_blocks` for a switch and observes the batch duration.
- `start_exporter()` resolves `SDN_IDS_METRICS_ADDR` / `SDN_IDS_METRICS_PORT`, starts the threaded WSGI server, and returns the bound `(addr, port)` so the controller can log where it listens.

```python
server = make_server(
    bind_addr, bind_port, make_wsgi_app(),
    server_class=_ThreadingWSGIServer, handler_class=_QuietRequestHandler,
)
threading.Thread(target=server.serve_forever, name="prometheus-exporter", daemon=True).start()
```

### 5.2 Controller hooks (`ryu_ids_controller.py`)

| Hook | Instrumentation |
| :-- | :-- |
| `__init__` | `self._metered_pairs` bookkeeping per dpid; `start_exporter()` + log line |
| `_state_change_handler` | `CONNECTED_SWITCHES.set(len(self.datapaths))` on connect **and** disconnect |
| `add_flow` (mitigation path) | `MITIGATIONS.labels(switch=...).inc()` after `send_msg` |
| `_flow_stats_reply_handler` — Probe branch | `ALERTS.labels(attack="Probe").inc()` |
| `_flow_stats_reply_handler` — per flow | `record_flow_features(...)` before inference, so the dashboard shows the exact vector being classified |
| `_flow_stats_reply_handler` — per prediction | `INFERENCE_LATENCY.observe()` and `PREDICTIONS.labels(result=...).inc()` |
| `_flow_stats_reply_handler` — protected server skip | `PROTECTED_SERVER_SKIPS.inc()` |
| `_flow_stats_reply_handler` — attack branch | `ALERTS.labels(attack=pred_label).inc()` |
| `_flow_stats_reply_handler` — end of batch | stale-pair cleanup, `record_poll(...)` |

The block that closes a batch:

```python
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
```

### 5.3 Scrape configuration

```yaml
global:
  scrape_interval: 2s
  evaluation_interval: 2s

scrape_configs:
  - job_name: sdn-ids-ryu
    static_configs:
      - targets: ["host.docker.internal:9101"]
        labels:
          component: ryu-controller
          testbed: mininet-3switch
```

`host.docker.internal` is resolved to the Docker bridge gateway by `extra_hosts: ["host.docker.internal:host-gateway"]` in the compose file, so Prometheus (bridged) can reach the exporter bound on the host's `0.0.0.0:9101`.

### 5.4 Grafana provisioning

- Datasource: name `Prometheus`, **uid `prometheus`**, `access: proxy`, URL `http://prometheus:9090` (compose service DNS), `timeInterval: 2s`, default datasource.
- Dashboard provider: folder `SDN IDS`, file provider reading `/var/lib/grafana/dashboards`, refresh `30s`, `allowUiUpdates: true`.
- Dashboard: uid `sdn-ids-overview`, default range `now-15m`, auto-refresh `5s`, timezone `browser`.

### 5.5 Dashboard panels

| # | Panel | PromQL | Unit |
| :-: | :-- | :-- | :-- |
| 1 | Débit par flux — paquets/s | `sdn_ids_flow_feature{feature="packets_per_second"}` | pps |
| 2 | Débit par flux — octets/s | `sdn_ids_flow_feature{feature="bytes_per_second"}` | Bps |
| 3 | Classifications ML par seconde | `sum by (result) (rate(sdn_ids_predictions_total[$__rate_interval]))` | short |
| 4 | Attaques confirmées par classe | `sum by (attack) (rate(sdn_ids_alerts_total[$__rate_interval]))` | short |
| 5 | Blocages actifs | `sum(sdn_ids_active_blocks)` | short |
| 6 | Règles DROP installées | `sum(sdn_ids_mitigations_total)` | short |
| 7 | Flux inspectés (dernier poll) | `sum(sdn_ids_flows_evaluated)` | short |
| 8 | Switches connectés | `sdn_ids_connected_switches` | short |
| 9 | Latence d'inférence ML (p50 / p95) | `histogram_quantile(0.95 \| 0.50, sum by (le) (rate(sdn_ids_inference_latency_seconds_bucket[$__rate_interval])))` | s |
| 10 | Temps de traitement d'un poll (p95) | `histogram_quantile(0.95, sum by (le) (rate(sdn_ids_poll_duration_seconds_bucket[$__rate_interval])))` | s |
| 11 | Flux IPv4 inspectés par switch | `sdn_ids_flows_evaluated` | short |
| 12 | Blocages actifs par switch | `sdn_ids_active_blocks` | short |

Panels 1–2 use `legendFormat` `{{src_ip}} → {{dst_ip}}` so a series is readable without a Prometheus query.

---

## 6. End-to-end data flow (attack timeline)

1. `att1` starts a SYN/UDP flood toward `srv1` (`10.0.0.5`).
2. Switch `s1` reports the flow in the next `OFPFlowStatsReply` (≤ 3 s).
3. The controller extracts packet/byte counters, duration, protocol, destination port, derives pps/bps, and publishes the 7-figure gauge set (`sdn_ids_flow_feature`).
4. The same vector is passed to the RandomForest pipeline; the prediction increments `sdn_ids_predictions_total{result=...}` and observes `sdn_ids_inference_latency_seconds`.
5. A non-`Normal` class (outside the `srv1` guard) increments `sdn_ids_alerts_total{attack=...}`, the DROP rule is installed and `sdn_ids_mitigations_total{switch=...}` increments.
6. The next poll sees the `priority=100` entry, so `sdn_ids_active_blocks{switch=...}` becomes `1`; the DROP rule itself counts the dropped packets in flow stats until its 30 s idle timeout expires.
7. Prometheus has scraped all of this within 2 s; Grafana (5 s refresh) shows the spike in panels 3–4, the counter in 6, the gauge in 5, and the per-switch breakdown in 12.

---

## 7. Verification evidence

### 7.1 Screenshots

![Grafana dashboard with live IDS telemetry](screenshots/grafana-dashboard.png)

**Figure 1 — Grafana dashboard over the real attack window (12:50 → 13:32).**
Flow rates (panel 1/2) spike for `10.0.0.6 → 10.0.0.5` at **735 pps / 39.7 kB/s** while the benign pair `10.0.0.1 → 10.0.0.5` stays at 73 pps; classifications and confirmed alerts spike at the same instant; `Règles DROP installées = 6`, `Switches connectés = 3`, inference p50/p95 = 37.5/48.8 ms, poll p95 = 475 µs. The `Flux inspectés (dernier poll)` stat reads 0 because it reflects the *last* poll only, after the attack traffic stopped — by design.

![Prometheus targets page showing the Ryu exporter UP](screenshots/prometheus-targets.png)

**Figure 2 — Prometheus target health.**
`sdn-ids-ryu (1/1 up)`, endpoint `http://host.docker.internal:9101/metrics`, last scrape 1.7 s earlier, scrape duration **3.374 ms**, no errors. This is the proof that container → host pull works and that the exporter is responsive.

![Prometheus table of alerts by attack class](screenshots/prometheus-alerts-total.png)

**Figure 3 — Confirmed detections in Prometheus.**
`sum by (attack) (sdn_ids_alerts_total)` returns `DoS = 4` and `BruteForce = 2`, matching the mitigation count shown by Grafana for the same run.

![Prometheus TSDB status showing series and label cardinality](screenshots/prometheus-tsdb.png)

**Figure 4 — Storage / cardinality.**
TSDB head stats: **93 series**, 81 label pairs; `feature` has exactly **7** values (the model features), `src_ip` 3, `attack` 2; the largest family is `sdn_ids_flow_feature` with 21 series. Confirms normalization is bounded as designed.

### 7.2 Functional checks already run

| Check | Method | Result |
| :-- | :-- | :-- |
| Exporter starts inside Ryu | `timeout ./venv/bin/ryu-manager ryu_ids_controller.py` | log: `Prometheus metrics exporter listening on http://0.0.0.0:9101/metrics`; `curl :9101/metrics` returns HTTP 200 |
| Counter/gauge updates | Fake `EventOFPFlowStatsReply` batches (normal flow, flood, 20-port scan) | `Normal/DoS` predictions, `Probe` alert, 2 mitigations, 2 active blocks |
| Stale series removal | Second batch without the normal flow | its 7 series are gone; no leak |
| Switch gauge | 3 fake `MAIN_DISPATCHER` events, then 1 dead | `3.0` → `2.0` |
| Prometheus config | `docker exec sdn-ids-prometheus promtool check config ...` | `SUCCESS` |
| Datasource | `GET /api/datasources/uid/prometheus/health` | `Successfully queried the Prometheus API` |
| Dashboard provisioning | `GET /api/dashboards/uid/sdn-ids-overview` | dashboard found, 12 panels |
| End-to-end | real Mininet run + attack (user session) | Figures 1–4 |

### 7.3 Observed overhead

| Measurement | Observed | Context |
| :-- | :-- | :-- |
| Scrape duration | 3.4 ms | per 2 s scrape, `up` latency included |
| Poll handling (p95) | 475 µs | per 3 s `OFPFlowStatsReply` batch |
| Inference (p50 / p95) | 37.5 / 48.8 ms | per inspected flow |
| Stored series | 93 | 3 switches, during an attack with ~3 pairs metered |

None of these are bottlenecks relative to the 3 s polling period; the exporter thread does not share the eventlet loop.

---

## 8. Operation

### 8.1 Start / stop

```bash
# controller (exporter comes with it)
sudo ./venv/bin/ryu-manager ryu_ids_controller.py

# observability stack
docker compose -f monitoring/docker-compose.yml up -d
docker compose -f monitoring/docker-compose.yml down      # keeps the volumes
```

### 8.2 Configuration

| Variable | Default | Effect |
| :-- | :-- | :-- |
| `SDN_IDS_METRICS_ADDR` | `0.0.0.0` | Exporter bind address |
| `SDN_IDS_METRICS_PORT` | `9101` | Exporter port |

Changing the port requires editing the target in `monitoring/prometheus/prometheus.yml`, then `curl -X POST http://localhost:9090/-/reload` (enabled by `--web.enable-lifecycle` in the compose command).

Prometheus itself keeps 7 days (`--storage.tsdb.retention.time=7d`) in the `prometheus-data` volume; Grafana state lives in `grafana-data`.

### 8.3 Health checks

```bash
curl -s localhost:9101/metrics | grep -c '^sdn_ids_'          # exporter alive
curl -s localhost:9090/api/v1/targets | grep -o '"health":"[a-z]*"'   # "up"
curl -s -u admin:admin localhost:3000/api/health              # database ok
docker exec sdn-ids-prometheus promtool check config /etc/prometheus/prometheus.yml
```

---

## 9. Failure modes

| Symptom | Likely cause | Fix |
| :-- | :-- | :-- |
| Target `DOWN`, `connection refused` | Ryu controller not running / exporter crashed | start controller; check log for the exporter line |
| Target `DOWN`, `no route to host` | exporter bound to `127.0.0.1` | keep `SDN_IDS_METRICS_ADDR=0.0.0.0`; ensure port 9101 is not blocked |
| Target up, all dashboards empty | no qualifying traffic (IPv4 TCP/UDP, ≥ 10 packets) or controller has no datapaths | run the playbook; check `sdn_ids_connected_switches` |
| `connected_switches` stays 0 | switches not attached / stale OVS state | `sudo mn -c`, restart topology |
| `active_blocks` stuck at 1 | DROP rule still alive (idle 30 s) or traffic keeps matching it | wait 30 s after traffic stops, or `sudo mn -c` |
| Dashboard "No data" but Prometheus has data | dashboard time range excludes the run | widen to last 15 min / last 1 h |
| `/alerts` page empty | no alerting rules are shipped by design | use panels or add rule files (§10) |

---

## 10. Limitations and next steps

1. **No alerting rules.** `/alerts` is empty because only scraping/visualization were in scope. Natural additions: `sdn_ids_alerts_total` increased in the last minute, an active block older than N minutes, or `up{job="sdn-ids-ryu"} == 0` for 2 scrapes.
2. **Metrics live and die with the controller.** In-process design means a controller crash also removes the metrics endpoint; `up` detects this but no history is written while it is down.
3. **Label cardinality grows with hosts.** `src_ip`/`dst_ip` are unbounded in principle; fine for a 4-host lab, but a large deployment would need aggregation or relabeling.
4. **Per-pair, not per-flow, feature gauges.** Multiple destinations ports between the same pair collapse to the latest observation, matching the mitigation key but hiding per-port detail.
5. **`predictions_total` counts observations, not unique flows** — expect a steady rise while traffic flows (documented in the panel title "par seconde" via `rate()`).
6. **No TLS/auth on the exporter.** Acceptable on a lab bridge; bind to loopback or front it with a reverse proxy if the host is exposed.
7. **Docker requirement.** Grafana/Prometheus need the compose plugin (`docker-compose-v2`); the controller side has no new runtime dependency beyond `prometheus-client==0.21.1`.

---

## 11. Appendix — file inventory

| File | Lines | Purpose |
| :-- | --: | :-- |
| `metrics_exporter.py` | 177 | Registry, metric contract, WSGI endpoint, cleanup helpers |
| `ryu_ids_controller.py` | 497 | Detection logic (+54 lines of instrumentation) |
| `monitoring/docker-compose.yml` | 47 | Prometheus + Grafana stack, volumes, `host-gateway` |
| `monitoring/prometheus/prometheus.yml` | 12 | Scrape job and labels |
| `monitoring/grafana/provisioning/datasources/prometheus.yml` | 11 | Datasource `prometheus` |
| `monitoring/grafana/provisioning/dashboards/dashboards.yml` | 13 | File-based dashboard provider, folder `SDN IDS` |
| `monitoring/grafana/dashboards/sdn-ids.json` | 330 | 12-panel dashboard, uid `sdn-ids-overview` |
| `requirements.txt` | +3 | `prometheus-client==0.21.1` |
| `README.md` | +89 | Operator-facing usage, metric table, PromQL reference |

### Reproduction of the figures

The screenshots come from the live run of 24 December 2026 (12:50–13:32), captured with headless Chromium against the same stack, dashboard opened read-only with an explicit `from`/`to` covering the attack window.
