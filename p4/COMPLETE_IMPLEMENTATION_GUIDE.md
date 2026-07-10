# Complete Implementation Guide — P4/BMv2 LDoS Mitigation

> **Confidence-Aware Adaptive Mitigation** using FT-Transformer IDS + P4 data-plane meters  
> Target: 13-node NSFNet topology on BMv2 software switches

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [File Map](#2-file-map)
3. [Quick Start (One Command)](#3-quick-start)
4. [Prerequisites & Libraries](#4-prerequisites--libraries)
5. [P4 Toolchain Installation](#5-p4-toolchain-installation)
6. [Compilation](#6-compilation)
7. [Running the Simulation](#7-running-the-simulation)
8. [Understanding the Metrics](#8-understanding-the-metrics)
9. [Troubleshooting](#9-troubleshooting)
10. [Pre-Flight Checklist](#10-pre-flight-checklist)

---

## 1. Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                    CONTROL PLANE                                │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │  p4_controller.py                                        │  │
│  │  ┌──────────────┐  ┌─────────────────┐  ┌────────────┐  │  │
│  │  │ FT-Transformer│  │ Confidence-Aware │  │ P4Runtime  │  │  │
│  │  │   Inference   │→ │   Mitigation     │→ │  Client    │  │  │
│  │  │  (PyTorch)    │  │  (Band Selector) │  │ (gRPC)     │  │  │
│  │  └──────────────┘  └─────────────────┘  └─────┬──────┘  │  │
│  └────────────────────────────────────────────────┼─────────┘  │
│                                                   │             │
│  ┌────────────────────────────────────────────────▼─────────┐  │
│  │                    DATA PLANE (P4/BMv2)                   │  │
│  │  13 BMv2 Switches (s1-s13) on NSFNet Topology            │  │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌────────────┐  │  │
│  │  │  Parser   │→│   LPM    │→│  Meter   │→│  Deparser  │  │  │
│  │  │ ETH→IP→TCP│ │ Fwd Table│ │ Rate Lim │ │            │  │  │
│  │  └──────────┘ └──────────┘ └──────────┘ └────────────┘  │  │
│  └──────────────────────────────────────────────────────────┘  │
│                                                                 │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  13 Hosts (h1-h13) in Mininet namespaces                 │  │
│  │  h1=Attacker  h5=Victim  h3,h4,h6=Legitimate traffic    │  │
│  └──────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
```

**How it works:**
1. The **P4 data plane** (`ldos_mitigation.p4`) parses packets, forwards via LPM, clones suspicious flows to CPU, and applies token-bucket meters
2. The **controller** loads a pre-trained **FT-Transformer** model for attack classification
3. When an attack is detected with high confidence, the controller pushes **meter rules** via P4Runtime to rate-limit the attacker at the data plane
4. Three **confidence bands** (LOW / MEDIUM / HIGH) determine mitigation aggressiveness

---

## 2. File Map

| Path | Purpose |
|------|---------|
| `p4src/ldos_mitigation.p4` | P4₁₆ program: parser, LPM forwarding, meters, CPU clone |
| `p4src/includes/headers.p4` | Header definitions (Ethernet, IPv4, TCP, metadata) |
| `topo/topology.json` | NSFNet 13-node topology definition for p4-utils |
| `topo/p4_nsfnet.py` | Mininet topology launcher using p4-utils AppRunner |
| `controller/p4_controller.py` | Main controller: FT-Transformer inference + P4Runtime |
| `controller/confidence_mitigation.py` | Confidence band selection + meter rate calculation |
| `controller/mitigation_logger.py` | CSV logger for mitigation actions |
| `ryu_ft_transformer_ids.py` | FT-Transformer model class + Ryu IDS (model source) |
| `evaluation/generate_report.py` | Report generator (markdown + plots) |
| `evaluation/resource_sampler.py` | CPU/memory profiler for switches and controller |
| `scripts/run_simulation.sh` | Automated simulation orchestrator |
| `scripts/launch_ldos_attack.sh` | LDoS burst generator (hping3 / raw TCP SYN) |
| **`scripts/full_deploy.sh`** | **Complete deployment script (this guide's companion)** |
| `best_model.pth` | Pre-trained FT-Transformer weights |
| `scaler.joblib` | Feature scaler for inference |
| `feature_config.json` | Feature column definitions |
| `topology_config_13node.json` | Switch/host IP mapping |
| `metrics.json` | Model training/test metrics |
| `ft_logs/ft_metrics_summary.csv` | Runtime detection metrics (Acc/Prec/Rec/F1) |

---

## 3. Quick Start

If you just want to run everything in one shot:

```bash
# Make the script executable
chmod +x scripts/full_deploy.sh

# Run all phases: environment check → install → compile → simulate → report
sudo bash scripts/full_deploy.sh --all
```

Or if dependencies are already installed:

```bash
# Skip install phases, just compile + simulate + report
sudo bash scripts/full_deploy.sh --simulate-only
```

---

## 4. Prerequisites & Libraries

### System Packages (APT)

```bash
sudo apt-get update
sudo apt-get install -y \
    git build-essential cmake python3-pip \
    hping3 iperf tcpdump net-tools bc \
    autoconf automake libtool pkg-config \
    libgmp-dev libpcap-dev libboost-all-dev
```

| Package | Why needed |
|---------|-----------|
| `build-essential`, `cmake` | Compile p4c and BMv2 from source |
| `hping3` | Generate LDoS SYN flood bursts |
| `iperf` | Measure baseline/mitigated throughput |
| `tcpdump` | Optional packet capture for debugging |
| `libboost-all-dev` | BMv2 dependency |
| `libgmp-dev` | P4 compiler dependency |

### Python Libraries (pip)

```bash
pip3 install --break-system-packages \
    torch              # FT-Transformer model inference
    numpy              # Numerical operations
    scipy              # Statistical functions
    scikit-learn       # Scaler, metrics (joblib)
    pandas             # CSV handling, data analysis
    matplotlib         # Plot generation (confusion matrix, resource timeline)
    networkx           # Graph topology operations
    psutil             # Process CPU/memory monitoring
    joblib             # Load pre-trained scaler
    grpcio             # P4Runtime gRPC client
    grpcio-tools       # gRPC code generation
    protobuf           # P4Runtime protobuf messages
    ryu                # Ryu SDN controller framework
    eventlet           # Ryu async I/O
```

### Verification

```bash
python3 -c "
import torch, numpy, sklearn, pandas, matplotlib
import networkx, psutil, joblib, grpc
print('All Python dependencies OK')
print(f'  torch:    {torch.__version__}')
print(f'  sklearn:  {sklearn.__version__}')
print(f'  grpc:     {grpc.__version__}')
"
```

---

## 5. P4 Toolchain Installation

### Option A: Manual Build (recommended for understanding)

```bash
# 1. P4 Compiler (p4c)
git clone --recursive https://github.com/p4lang/p4c.git
cd p4c && mkdir build && cd build
cmake ..
make -j$(nproc)       # Takes 15-30 min
sudo make install
cd ../..

# 2. BMv2 Software Switch
git clone https://github.com/p4lang/behavioral-model.git
cd behavioral-model
./autogen.sh
./configure --with-pi  # Enable P4Runtime/gRPC support
make -j$(nproc)        # Takes 15-30 min
sudo make install
sudo ldconfig
cd ..

# 3. p4-utils (Mininet + P4 orchestrator)
git clone https://github.com/nsg-ethz/p4-utils.git
cd p4-utils
sudo ./install.sh
cd ..

# 4. P4 Tutorials (p4runtime_lib helper library)
git clone https://github.com/p4lang/tutorials.git
export PYTHONPATH="$PYTHONPATH:$(pwd)/tutorials/utils"
echo 'export PYTHONPATH="$PYTHONPATH:'"$(pwd)"'/tutorials/utils"' >> ~/.bashrc
```

### Option B: p4-utils All-in-One Installer

```bash
git clone https://github.com/nsg-ethz/p4-utils.git
cd p4-utils/install-tools
bash install-p4-dev.sh   # Installs everything: p4c, BMv2, Mininet, p4-utils
```

### Verification

```bash
p4c-bm2-ss --version              # P4 compiler
simple_switch --help | head -5     # BMv2 switch
python3 -c "from p4utils.p4run import AppRunner; print('p4-utils OK')"
```

---

## 6. Compilation

```bash
# Using Makefile
make compile

# Or directly
mkdir -p build
p4c-bm2-ss --p4v 16 \
    -o build/ldos_mitigation.json \
    --p4runtime-files build/ldos_mitigation.p4info.txt \
    p4src/ldos_mitigation.p4
```

**Output files:**
- `build/ldos_mitigation.json` — BMv2 switch configuration
- `build/ldos_mitigation.p4info.txt` — P4Runtime table/action metadata

---

## 7. Running the Simulation

### Automated (Recommended)

```bash
sudo bash scripts/full_deploy.sh --simulate-only
# Or:
make test
```

### Manual (3-Terminal Setup)

**Terminal 1 — Mininet Network:**
```bash
make run
# Opens Mininet CLI with 13 switches and 13 hosts
```

**Terminal 2 — P4 Controller:**
```bash
export PYTHONPATH="$PYTHONPATH:$(pwd)/tutorials/utils"
python3 controller/p4_controller.py
```

**Terminal 3 — Resource Sampler:**
```bash
python3 evaluation/resource_sampler.py \
    --interval 0.5 --duration 120 \
    --pid-name simple_switch --pid-name python3 \
    --out resource_usage.csv
```

**Mininet CLI (Terminal 1) — Traffic Commands:**
```bash
# Start victim server
mininet> h5 iperf -s -p 5001 &

# Baseline measurements
mininet> h3 iperf -c 10.0.0.5 -p 5001 -t 10 > /tmp/iperf_baseline_h3.txt
mininet> h3 ping -c 10 10.0.0.5 > /tmp/ping_baseline.txt

# Background traffic
mininet> h3 iperf -c 10.0.0.5 -p 5001 -t 90 &
mininet> h4 iperf -c 10.0.0.5 -p 5001 -t 90 &
mininet> h6 iperf -c 10.0.0.5 -p 5001 -t 90 &

# Launch LDoS attack (60 seconds)
mininet> h1 bash scripts/launch_ldos_attack.sh 10.0.0.5 60 &

# Mitigated measurements
mininet> h3 ping -c 40 10.0.0.5 > /tmp/ping_mitigated.txt
mininet> h4 iperf -c 10.0.0.5 -p 5001 -t 50 > /tmp/iperf_attack_mitigated.txt

# When done
mininet> exit
```

### Generate Report

```bash
python3 evaluation/generate_report.py \
    --mitigation-log ft_mitigation_log.csv \
    --resource-log resource_usage.csv \
    --attacker-ip 10.0.0.1 --victim-ip 10.0.0.5 \
    --iperf-baseline /tmp/iperf_baseline_h3.txt \
    --iperf-attack /tmp/iperf_attack_nomitigation.txt \
    --iperf-mitigated /tmp/iperf_attack_mitigated.txt \
    --ping-baseline /tmp/ping_baseline.txt \
    --ping-mitigated /tmp/ping_mitigated.txt \
    --out-dir reports/
```

---

## 8. Understanding the Metrics

### `ft_logs/ft_metrics_summary.csv` Columns

| # | Column | Description | Your Values |
|---|--------|-------------|-------------|
| 1 | Timestamp | When metrics were recorded | 2026-07-04, 2026-07-06 |
| 2 | **Accuracy** | Overall correctness (TP+TN)/Total | **97.42%, 97.96%** |
| 3 | **Precision** | Attack predictions that were correct TP/(TP+FP) | **97.81%, 96.75%** |
| 4 | **Recall** | Actual attacks that were detected TP/(TP+FN) | **97.58%, 98.46%** |
| 5 | **F1-Score** | Harmonic mean of Precision & Recall | **97.70%, 97.60%** |
| 6 | MAE | Mean Absolute Error of confidence scores | 0.0258, 0.0204 |
| 7 | RMSE | Root Mean Square Error of confidence scores | 0.1605, 0.1429 |
| 8 | TP | True Positives (attacks correctly detected) | 1656, 17918 |
| 9 | FP | False Positives (normal flagged as attack) | 37, 602 |
| 10 | TN | True Negatives (normal correctly passed) | 1294, 24383 |
| 11 | FN | False Negatives (attacks missed) | 41, 280 |
| 12 | Total | Total predictions made | 3028, 43183 |

### Are These Metrics Good?

✅ **YES — these are excellent production-quality results:**

- **97.4-98.0% accuracy** across two independent runs
- **96.7-97.8% precision** — very few false alarms (only 37-602 FP out of thousands)
- **97.6-98.5% recall** — catches nearly all attacks (only 41-280 FN missed)
- **MAE 0.020-0.026** — confidence scores are very close to ground truth
- **Run 2 (43,183 samples)** validates the model scales with more data

### Model Training Performance (from `metrics.json`)

| Metric | Validation | Test |
|--------|-----------|------|
| Accuracy | 97.99% | 97.96% |
| Precision | 98.00% | 97.95% |
| Recall | 97.86% | 97.84% |
| F1-Score | 97.93% | 97.90% |
| ROC-AUC | 98.00% | 97.96% |
| Best Epoch | 5 | — |

---

## 9. Troubleshooting

| Problem | Solution |
|---------|----------|
| `p4c-bm2-ss: command not found` | Phase 2 incomplete — rerun `sudo bash scripts/full_deploy.sh --phase2` |
| `simple_switch_grpc: not found` | BMv2 was built without gRPC. Use `simple_switch` instead, or rebuild with `--with-pi` |
| `ModuleNotFoundError: ryu` | Run `pip3 install ryu eventlet --break-system-packages` |
| `ModuleNotFoundError: p4runtime_lib` | Set `export PYTHONPATH="$PYTHONPATH:$(pwd)/tutorials/utils"` |
| `p4.tmp import error` | Run `sudo bash scripts/full_deploy.sh --phase2` — it patches this automatically |
| Controller can't connect to switches | Wait longer before starting controller — switches need ~8s to boot |
| `mn -c` hangs | Use `mn -c < /dev/null > /dev/null 2>&1` |
| Empty iperf/ping output files | Ensure iperf `-t` duration elapsed before closing Mininet |
| `FileNotFoundError: cli_input` | p4-utils bug with `cli_input: null` — already patched in `client.py` |
| `Cannot find executable simple_switch_grpc` | Either install it or change topology to use `simple_switch` (P4Switch instead of P4RuntimeSwitch) |

---

## 10. Pre-Flight Checklist

```
[ ] Ubuntu 20.04/22.04 confirmed
[ ] GCC ≥ 9 installed
[ ] hping3, iperf, tcpdump installed
[ ] Python ML packages importable (torch, sklearn, pandas)
[ ] p4c-bm2-ss compiles P4 programs
[ ] simple_switch (or simple_switch_grpc) available
[ ] p4-utils AppRunner importable
[ ] PYTHONPATH includes tutorials/utils (persisted in ~/.bashrc)
[ ] best_model.pth and scaler.joblib present
[ ] build/ldos_mitigation.json exists after compilation
[ ] make test completes at least once
[ ] All 6 report input files are non-empty after simulation
[ ] reports/evaluation_report.md generated with plots
```

---

## Script Command Reference

```bash
# Full pipeline
sudo bash scripts/full_deploy.sh --all

# Individual phases
sudo bash scripts/full_deploy.sh --phase0         # Environment check
sudo bash scripts/full_deploy.sh --phase1         # APT + pip installs
sudo bash scripts/full_deploy.sh --phase2         # P4 toolchain
sudo bash scripts/full_deploy.sh --phase3         # Compile P4
sudo bash scripts/full_deploy.sh --phase4         # Run simulation
sudo bash scripts/full_deploy.sh --phase5         # Generate report
sudo bash scripts/full_deploy.sh --simulate-only  # Phases 3+4+5
sudo bash scripts/full_deploy.sh --metrics        # View metrics
```
