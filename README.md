# SDN-Based IoT Intrusion Detection & Auto-Mitigation System

An end-to-end Software-Defined Networking (SDN) Intrusion Detection and Automated Mitigation testbed for segmented enterprise/IoT networks, built with **Mininet**, **Open vSwitch (OpenFlow 1.3)**, **Ryu**, and **scikit-learn**.

## Project Overview

This project integrates real-time OpenFlow 1.3 flow telemetry with a hybrid detection engine in the SDN control plane:

- **Live OpenFlow 1.3 Flow Statistics Polling:** The Ryu controller (`ryu_ids_controller.py`) installs L3/L4-aware IPv4 forwarding rules (`priority=1`, `idle_timeout=20s`, `hard_timeout=60s`) and polls every connected switch every **3 seconds** via `OFPFlowStatsRequest`.
- **Multi-Class Machine Learning Classification:** Extracts a 7-feature vector per active flow (`packet_count`, `byte_count`, `duration_sec`, `packets_per_sec`, `bytes_per_sec`, `protocol`, `dst_port`) and classifies traffic into 5 classes: **`BruteForce`**, **`DDoS`**, **`DoS`**, **`Normal`**, and **`Probe`** using a trained scikit-learn pipeline (`models/best_sdn_ids.joblib`).
- **Hybrid Stealth Scan Detection (`Probe`):** Aggregates distinct `tcp_dst` / `udp_dst` destination ports per `(ipv4_src, ipv4_dst)` pair within each `EventOFPFlowStatsReply` batch. Any source hitting `>= 15` unique destination ports is flagged as `Probe` in `< 1 ms`, catching low-packet `nmap -sS` scans without weakening the micro-flow guard.
- **False-Positive Safeguards & Selective Auto-Mitigation:**
  - Ignores micro-flows (`packet_count < 10`) during per-flow ML inference so brief TCP handshakes and server replies do not trigger false alerts.
  - Protects the core server `srv1` (`10.0.0.5`) from self-blocking on reply traffic unless it initiates a high-rate flood (`packets_per_sec > 50`).
  - Installs **pair-specific** high-priority `OFPFlowMod` `DROP` rules (`priority=100`, `idle_timeout=30s`, empty instructions list) matching both `ipv4_src` and `ipv4_dst`, isolating attackers at the edge/core switches while legitimate hosts continue uninterrupted.
- **Prometheus Metrics Collection & Grafana Visualization:** An in-process exporter (`metrics_exporter.py`, `:9101/metrics`) publishes the collected OpenFlow telemetry — the exact 7 features fed to the model — plus per-class predictions, detections, mitigation and latency metrics. A Docker Compose stack (`monitoring/`) runs Prometheus and a pre-provisioned Grafana dashboard.

---

## Architecture & Topology

![SDN-Based IoT Intrusion Detection and Mitigation System Architecture](assets/architecture.jpeg)

### Control Plane (`ryu_ids_controller.py`)
- **Controller Endpoint:** `127.0.0.1:6653` (OpenFlow 1.3).
- **Flow Polling:** Background Ryu `hub` thread sends `OFPFlowStatsRequest` to all registered datapaths (`s1`, `s2`, `s3`) every **3 seconds**.
- **Inference & Mitigation:** Runs ML inference + multi-port `Probe` aggregation; on attack detection, logs `[IDS ALERT]` with latency and immediately pushes a `priority=100` `DROP` rule (`idle_timeout=30s`) matching `(ipv4_src, ipv4_dst)`. When benign traffic is observed, logs `[IDS MONITOR] dpid=... | Normal flows=... | Active blocks=...`.
- **Observability:** Serves Prometheus metrics on `0.0.0.0:9101` (`metrics_exporter.py`) for the `sdn_ids_*` series described in [Monitoring](#monitoring-with-prometheus--grafana).

### Data Plane (`topology.py`)
A **loop-free 3-switch hierarchical tree** rooted at `s1` (`s2 <-> s1 <-> s3`, with no `s2 <-> s3` cross-link), verified automatically by `verify_loop_free()`. All switches run `OVSSwitch` with `protocols='OpenFlow13'`:

| Switch | Zone / Role | Uplink | Connected Hosts | IP Address | MAC Address |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`s1`** | Core Switch | — | `srv1` (Target Server: HTTP `:8000`, MQTT `:1883`) | `10.0.0.5/24` | `00:00:00:00:00:05` |
| **`s2`** | User / Attacker LAN | `s1` | `h1` (Legitimate User 1) | `10.0.0.1/24` | `00:00:00:00:00:01` |
| **`s2`** | User / Attacker LAN | `s1` | `h2` (Legitimate User 2 / Secondary DDoS Node) | `10.0.0.2/24` | `00:00:00:00:00:02` |
| **`s2`** | User / Attacker LAN | `s1` | `att1` (Attacker Host) | `10.0.0.6/24` | `00:00:00:00:00:06` |
| **`s3`** | IoT Zone | `s1` | `iot1` (Simulated IoT Device 1) | `10.0.0.3/24` | `00:00:00:00:00:03` |
| **`s3`** | IoT Zone | `s1` | `iot2` (Simulated IoT Device 2) | `10.0.0.4/24` | `00:00:00:00:00:04` |

### Repository Structure

```text
sdn-ids-project/
├── assets/
│   └── architecture.jpeg        # Control-plane & 3-switch data-plane architecture diagram
├── data/
│   └── sdn_flows.csv            # 15,000-row 7-feature SDN/IoT flow dataset (InSDN-compatible)
├── models/
│   ├── best_sdn_ids.joblib      # Pre-trained Random Forest IDS pipeline (scikit-learn 1.6.1)
│   └── label_encoder.joblib     # Canonical 5-class LabelEncoder mapping
├── ryu_ids_controller.py        # Ryu OpenFlow 1.3 controller + hybrid ML/Probe IDS + auto-blocker
├── metrics_exporter.py          # Prometheus exporter embedded in the controller (:9101/metrics)
├── topology.py                  # Loop-free 3-switch hierarchical Mininet OpenFlow 1.3 testbed
├── train_model.py               # InSDN loader / synthetic generator + 4-model ML benchmark
├── traffic_sim.py               # Server listeners + benign & throttled attack traffic simulator
├── monitoring/
│   ├── docker-compose.yml       # Prometheus + Grafana stack
│   ├── prometheus/prometheus.yml
│   └── grafana/
│       ├── provisioning/        # Datasource + dashboard provider (auto-loaded)
│       └── dashboards/sdn-ids.json
├── requirements.txt             # Python 3.9 dependencies for ./venv
├── .gitignore
└── README.md
```

### 7-Feature Schema (1:1 Alignment Between Training & Ryu OpenFlow Stats)

| # | Feature | OpenFlow 1.3 Derivation |
| :-: | :--- | :--- |
| 1 | `packet_count` | `float(stat.packet_count)` |
| 2 | `byte_count` | `float(stat.byte_count)` |
| 3 | `duration_sec` | `max(stat.duration_sec + stat.duration_nsec / 1e9, 0.001)` |
| 4 | `packets_per_sec` | `packet_count / duration_sec` |
| 5 | `bytes_per_sec` | `byte_count / duration_sec` |
| 6 | `protocol` | `stat.match["ip_proto"]` (`ICMP=1`, `TCP=6`, `UDP=17`) |
| 7 | `dst_port` | `stat.match.get("tcp_dst", stat.match.get("udp_dst", 0))` |

---

## Prerequisites & Installation

### 1. OS & System Packages
Tested on **Kali Linux** and **Ubuntu (22.04 / 24.04)** with Python 3.9+:

```bash
sudo apt update
sudo apt install -y mininet openvswitch-switch hping3 nmap
```

### 2. Isolated Python 3.9 Virtual Environment (`./venv`)
Upstream `ryu==4.34` requires **Python 3.9** with `eventlet==0.30.2` and `greenlet==2.0.2`. Create `./venv` using either `uv` (recommended on Kali/Ubuntu systems with newer system Python) or `python3.9`:

**Option A — Using `uv` (recommended):**
```bash
git clone https://github.com/medamine-2003/sdn-ids-iot-mitigation.git
cd sdn-ids-iot-mitigation

uv venv --python 3.9 venv
uv pip install --python ./venv/bin/python -r requirements.txt
```

**Option B — Using `python3.9`:**
```bash
python3.9 -m venv venv
./venv/bin/pip install --upgrade pip
./venv/bin/pip install -r requirements.txt
```

> **Dual-Python Execution Model:**
> - **Ryu Controller, ML Training, and Traffic Simulator** run inside the isolated Python 3.9 virtual environment (`sudo ./venv/bin/ryu-manager ryu_ids_controller.py`, `./venv/bin/python train_model.py`, `./venv/bin/python traffic_sim.py`).
> - **Mininet Topology** runs via the **system** `python3` (`sudo python3 topology.py`) where the APT `mininet` package is installed.

### 3. (Optional) Docker for the Monitoring Stack
Prometheus and Grafana run as containers:

```bash
sudo apt install -y docker.io docker-compose-v2
sudo systemctl enable --now docker
sudo usermod -aG docker $USER   # log out/in, or prefix the commands below with sudo
```

### 4. (Optional) Retrain the ML Model
Pre-trained artifacts (`models/best_sdn_ids.joblib` and `models/label_encoder.joblib`) are already included. To retrain—or train on real **InSDN** CSV files by dropping them into `data/`—run:

```bash
./venv/bin/python train_model.py
```

---

## Step-by-Step Deployment Guide

Run all commands from the repository root directory.

### 1. Reset Mininet & Start Open vSwitch
```bash
sudo mn -c && sudo systemctl start openvswitch-switch
```

### 2. Launch the Ryu IDS Controller (**Terminal 1**)
```bash
sudo ./venv/bin/ryu-manager ryu_ids_controller.py
```
Wait for confirmation in the console:
```text
Loaded IDS model from .../models/best_sdn_ids.joblib (classes=['BruteForce', 'DDoS', 'DoS', 'Normal', 'Probe'])
SDNIDSController initialized (poll interval=3s, block priority=100, block idle_timeout=30s)
```

### 3. Launch the 3-Switch Topology (**Terminal 2**)
```bash
sudo python3 topology.py
```
Confirm all 3 switches (`s1`, `s2`, `s3`) connect in **Terminal 1**, then verify full baseline reachability in the Mininet CLI:
```text
mininet> pingall
```
Expected result: `*** Results: 0% dropped (30/30 received)`.

### 4. Start Background Normal Traffic (**Terminal 2**)
Start the target HTTP/MQTT server on `srv1` (`10.0.0.5`) and continuous benign traffic from `h1` (User LAN) and `iot2` (IoT Zone):

```text
mininet> srv1 ./venv/bin/python traffic_sim.py server &
mininet> h1 ping -i 0.5 10.0.0.5 > /tmp/h1_ping.log 2>&1 &
mininet> iot2 ping -i 0.5 10.0.0.5 > /tmp/iot2_ping.log 2>&1 &
```
*(You can also run benign HTTP/MQTT flows via `h1 ./venv/bin/python traffic_sim.py normal --mode http --target 10.0.0.5 &` and `iot1 ./venv/bin/python traffic_sim.py normal --mode mqtt-udp --target 10.0.0.5 &`.)*

After ~5–8 seconds (`packet_count >= 10`), **Terminal 1** logs normal telemetry with zero false positives:
```text
[IDS MONITOR] dpid=0000000000000001 | Normal flows=4 | Active blocks=0
[IDS MONITOR] dpid=0000000000000002 | Normal flows=2 | Active blocks=0
[IDS MONITOR] dpid=0000000000000003 | Normal flows=2 | Active blocks=0
```

---

## Monitoring with Prometheus & Grafana

The controller embeds a Prometheus exporter, so the monitoring stack needs no extra agent:

> Full design, metric contract, verification evidence and screenshots: [`docs/technical-documentation.md`](docs/technical-documentation.md).

```text
ryu_ids_controller.py ──► :9101/metrics ──► Prometheus (:9090) ──► Grafana (:3000)
```

### 1. Start the monitoring stack
```bash
docker compose -f monitoring/docker-compose.yml up -d
```
The compose file mounts `monitoring/prometheus/prometheus.yml` and the Grafana provisioning (datasource `Prometheus` + dashboard `SDN IDS — IoT Detection & Mitigation`). Prometheus scrapes `host.docker.internal:9101` every **2 s**, i.e. twice per controller poll, so each metric reflects the latest flow-stats batch.

### 2. Open the UIs
| Service | URL | Credentials |
| :--- | :--- | :--- |
| **Grafana** | <http://localhost:3000> | `admin` / `admin` (folder **SDN IDS**) |
| **Prometheus** | <http://localhost:9090> | — (check *Status → Targets*: `sdn-ids-ryu` must be **UP**) |

The target is `DOWN` until the Ryu controller is running; start it as described in **Step 2** of the deployment guide.

### Exported metrics

| Metric | Type | Description |
| :--- | :--- | :--- |
| `sdn_ids_flow_feature{src_ip,dst_ip,feature}` | gauge | Latest value of each of the **7 model features** per flow pair (`packet_count`, `byte_count`, `duration_sec`, `packets_per_second`, `bytes_per_second`, `protocol`, `dst_port`). Series are removed when the flow expires. |
| `sdn_ids_flows_evaluated{switch}` | gauge | IPv4 flows inspected in the last poll, per switch. |
| `sdn_ids_poll_duration_seconds` | histogram | Time spent processing one `EventOFPFlowStatsReply` batch. |
| `sdn_ids_predictions_total{result}` | counter | Per-flow classifications by class (`Normal`, `DoS`, `DDoS`, `Probe`, `BruteForce`). |
| `sdn_ids_alerts_total{attack}` | counter | Confirmed attacks that triggered a mitigation. |
| `sdn_ids_inference_latency_seconds` | histogram | Latency of a single `model.predict()` call. |
| `sdn_ids_protected_server_skips_total` | counter | `srv1` reply flows deliberately not blocked (false-positive guard). |
| `sdn_ids_mitigations_total{switch}` | counter | `priority=100` DROP rules installed. |
| `sdn_ids_active_blocks{switch}` | gauge | `(ipv4_src, ipv4_dst)` pairs currently blocked per switch. |
| `sdn_ids_connected_switches` | gauge | Datapaths registered with the controller (3 when the topology is up). |

### Dashboard

| Panel | Query |
| :--- | :--- |
| Débit par flux — paquets/s, octets/s | `sdn_ids_flow_feature{feature="packets_per_second"}` / `"bytes_per_second"` |
| Classifications ML par seconde | `sum by (result) (rate(sdn_ids_predictions_total[$__rate_interval]))` |
| Attaques confirmées par classe | `sum by (attack) (rate(sdn_ids_alerts_total[$__rate_interval]))` |
| Blocages actifs / règles DROP / flux / switches | `sum(sdn_ids_active_blocks)`, `sum(sdn_ids_mitigations_total)`, `sum(sdn_ids_flows_evaluated)`, `sdn_ids_connected_switches` |
| Latence d'inférence (p50/p95) | `histogram_quantile(0.95, sum by (le) (rate(sdn_ids_inference_latency_seconds_bucket[$__rate_interval])))` |
| Temps de traitement d'un poll (p95) | `histogram_quantile(0.95, sum by (le) (rate(sdn_ids_poll_duration_seconds_bucket[$__rate_interval])))` |
| Flux inspectés / blocages par switch | `sdn_ids_flows_evaluated`, `sdn_ids_active_blocks` |

While an attack scenario runs, the corresponding class line rises in **Classifications ML**, `sdn_ids_alerts_total` increments once, and **Blocages actifs** goes to `1` (or more for multi-source DDoS) on the switch that installed the DROP rule.

### Configuration

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SDN_IDS_METRICS_ADDR` | `0.0.0.0` | Exporter bind address (must stay reachable from the containers). |
| `SDN_IDS_METRICS_PORT` | `9101` | Exporter port (`8000` is already used by the `traffic_sim.py` HTTP server). |

If you change the port, update the target in `monitoring/prometheus/prometheus.yml` and reload:
```bash
curl -X POST http://localhost:9090/-/reload
```

---

## Attack & Mitigation Testing Playbook

Wait 30 seconds between tests (or clear rules) if reusing the same `(src, dst)` pair so previous `idle_timeout=30s` drop rules expire naturally.

### Scenario 1 — Cross-Zone IoT UDP/MQTT Flood (`att1` → `iot1` on Port `1883`)
Simulates a compromised host on the User LAN (`s2`) flooding an IoT sensor in the IoT Zone (`s3`) across the core (`s1`):
```text
mininet> att1 ./venv/bin/python traffic_sim.py attack --type udp-flood --target 10.0.0.3 --port 1883 --duration 15
```
*(Or directly with `hping3`: `mininet> att1 hping3 --udp -p 1883 -i u2500 -c 4000 10.0.0.3`.)*

### Scenario 2 — ICMP Volumetric Flood (`att1` → `srv1`)
```text
mininet> att1 ./venv/bin/python traffic_sim.py attack --type icmp-flood --target 10.0.0.5 --duration 15
```

### Scenario 3 — Multi-Source DDoS (`att1` + `h2` → `srv1`)
Launches coordinated volumetric floods from both `att1` (`10.0.0.6`) and `h2` (`10.0.0.2`) toward `srv1` (`10.0.0.5`):
```text
mininet> att1 ./venv/bin/python traffic_sim.py attack --type syn-flood --target 10.0.0.5 --duration 15 &
mininet> h2 ./venv/bin/python traffic_sim.py attack --type udp-flood --target 10.0.0.5 --duration 15
```

### Scenario 4 — Stealth SYN Port Scan (`Probe` via Unique Port Aggregation)
Runs a low-packet TCP SYN scan across ports `1–1024`; caught in `< 1 ms` once `>= 15` distinct destination ports appear for `(10.0.0.6, 10.0.0.5)`:
```text
mininet> att1 nmap -sS -T3 -p 1-1024 --max-rate 150 10.0.0.5
```
*(Or via the simulator: `mininet> att1 ./venv/bin/python traffic_sim.py attack --type port-scan --target 10.0.0.5 --duration 20`.)*

### Live Data-Plane Verification (**Terminal 3** + **Terminal 2**)

1. **Inspect OpenFlow 1.3 mitigation rules on edge switch `s2` (and `s1`/`s3`) in Terminal 3:**
   ```bash
   sudo ovs-ofctl -O OpenFlow13 dump-flows s2 | grep drop
   ```
   Expected output (pair-specific `priority=100` drop entry with incrementing `n_packets`):
   ```text
   cookie=0x0, duration=..., table=0, n_packets=..., n_bytes=..., idle_timeout=30, priority=100,ip,nw_src=10.0.0.6,nw_dst=10.0.0.5 actions=drop
   ```

2. **Verify selective host isolation in Terminal 2 (`mininet>`):**
   ```text
   mininet> att1 ping -c 3 10.0.0.5   # 100% packet loss (mitigated)
   mininet> h1 ping -c 3 10.0.0.5     # 0% packet loss (unaffected)
   mininet> iot1 ping -c 3 10.0.0.5   # 0% packet loss (unaffected)
   ```
   After `att1` remains silent for **30 seconds**, the `idle_timeout=30` rule expires automatically and connectivity restores.

### Clean Teardown
1. In **Terminal 2** (`mininet>`), stop background host jobs and exit Mininet:
   ```text
   mininet> sh pkill -f traffic_sim.py || true
   mininet> exit
   ```
2. In **Terminal 1**, press `Ctrl+C` to stop `ryu-manager`.
3. Clean up any residual OVS bridges or virtual interfaces:
   ```bash
   sudo mn -c
   ```
4. Stop the monitoring stack (dashboards and configuration are kept in Docker volumes):
   ```bash
   docker compose -f monitoring/docker-compose.yml down
   ```

---

## Verified Evaluation Results

### Offline ML Benchmark (`train_model.py` — 80/20 Stratified Split, 15,000 Flows)

| Classifier | Accuracy | Macro Precision | Macro Recall | Macro F1-Score | Train Time |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Random Forest (Selected)** | **99.97%** | **99.98%** | **99.96%** | **99.97%** | 0.72 s |
| Decision Tree | 99.90% | 99.89% | 99.92% | 99.91% | 0.03 s |
| KNN (`StandardScaler`) | 97.00% | 97.23% | 96.97% | 97.09% | 0.01 s |
| SVM (`StandardScaler`, RBF) | 95.70% | 96.41% | 95.21% | 95.61% | 0.84 s |

### Live SDN Detection & Auto-Mitigation Results

| Test Scenario | Traffic Path | Detection Mechanism | Predicted Class | Measured Detection Latency | Auto-Mitigation Rule | Selective Isolation Result |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **Baseline Benign Traffic** | `h1` / `iot1` / `iot2` → `srv1` | Random Forest ML | `Normal` | ~27–45 ms | None (`[IDS MONITOR]`) | **0% packet loss** (0 false positives) |
| **Cross-Zone IoT UDP/MQTT Flood** | `att1` (`s2`) → `iot1` (`s3`) `:1883` | Random Forest ML | `DoS` / `DDoS` | **~27–47 ms** | `priority=100` DROP `(10.0.0.6 → 10.0.0.3)`, `idle_timeout=30s` | `att1` **100% dropped**; `h1`/`iot2` **0% loss** |
| **ICMP Volumetric Flood** | `att1` (`s2`) → `srv1` (`s1`) | Random Forest ML | `DoS` | **~27–47 ms** | `priority=100` DROP `(10.0.0.6 → 10.0.0.5)`, `idle_timeout=30s` | `att1` **100% dropped**; `h1`/`iot1` **0% loss** |
| **Multi-Source DDoS** | `att1` + `h2` (`s2`) → `srv1` (`s1`) | Random Forest ML | `DoS` / `DDoS` | **~27–47 ms** | Pair-specific `priority=100` DROPs for both `(10.0.0.6 → 10.0.0.5)` & `(10.0.0.2 → 10.0.0.5)` | Both attackers **100% dropped**; `h1`/`iot1` **0% loss** |
| **Stealth SYN Port Scan (`nmap -sS`)** | `att1` (`s2`) → `srv1` (`s1`) `:1–1024` | Unique Port Aggregation (`>= 15` ports) | `Probe` | **< 1 ms** | `priority=100` DROP `(10.0.0.6 → 10.0.0.5)`, `idle_timeout=30s` | `att1` **100% dropped**; `srv1` protected from self-block |

### collaborators: Louay Njah and Skander Hadrich
