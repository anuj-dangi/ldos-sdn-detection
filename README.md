# Real-Time LDoS Detection and Traffic Simulation Environment in SDN

This project implements a Machine Learning & Deep Learning based detection system for Low-Rate Denial of Service (LDoS) attacks within a Software Defined Network (SDN) environment. The environment is simulated via **Mininet** and managed by the **RYU Controller** with P4 mitigation capabilities.

Please see [`setup.md`](setup.md) for full installation and system requirements.

---

## 📁 Project Structure

* **`controller/`**: Ryu controller applications (e.g., `ft_ryu.py` for ML inference) and P4 mitigation clients (`p4_mitigation.py`).
* **`dataset/`**: Contains raw traffic captures and CSV datasets (`attacker.csv`, `normal_traffic.csv`).
* **`models/`**: Machine Learning assets including training notebooks (`FTT_Model.ipynb`), model weights (`.pt`), scalers (`.pkl`), and configurations.
* **`p4/`**: P4 source code, build artifacts, and the `full_deploy.sh` script for deploying P4 switches.
* **`scripts/`**: Utility scripts (e.g., `ryu_manager_compat.py`).
* **`topology/`**: Mininet network topologies (e.g., `hybrid_topology.py`, `nsfnet_hybrid_topology.py`, `Litnet.py`).
* **`traffic/`**: Scripts for traffic generation and simulated attacks (e.g., `attack5.py`).

---

## 🚀 Execution Workflow

### 1. Fast Deployment using `full_deploy.sh`

The `p4/full_deploy.sh` script is the easiest way to launch the environment.

**Compile P4 Code:**
```bash
./p4/full_deploy.sh --compile
```

**Start the RYU Controller (Terminal 1):**
```bash
./p4/full_deploy.sh --run-controller
```

**Start the Topology (Terminal 2):**
```bash
sudo ./p4/full_deploy.sh --run-topology
```
*(Or use `--run-nsfnet-topology` for the NSFNet topology).*

### 2. Manual Workflow

**Start the RYU Controller:**
```bash
source my_ryu_env/bin/activate
python scripts/ryu_manager_compat.py controller/ft_ryu.py
```

**Start Mininet with Custom Topology:**
```bash
sudo mn -c
sudo python3 topology/hybrid_topology.py
```

### 3. Traffic Generation & Attack Simulation
In the Mininet CLI (`mininet>`), open Xterm terminals for the required hosts. For the default `hybrid_topology.py`:
- `h1`: Attacker (connected directly to the P4 switch `p4s1`)
- `h3`: Normal / Benign Sender
- `h5`: Victim Server

```bash
xterm h1 h3 h5
```

**Setup Victim Server (On h5):**
Start an `iperf3` server and Wireshark to capture traffic on the host's interface:
```bash
iperf3 -s &
wireshark &
```

**Generate Normal Traffic (On h3):**
Use `iperf3` to generate benign traffic to the victim:
```bash
iperf3 -c 10.0.0.5 -t 60 -i 1
```

**Generate Attack Traffic (On h1 - Attacker):**
Run the attack script to simulate an LDoS attack against the victim:
```bash
python3 traffic/attack5.py
```

---

## 🧠 Machine Learning Pipeline

### 1. Model Training
The model is trained using the `models/FTT_Model.ipynb` Jupyter Notebook. Ensure your datasets (from `dataset/`) are properly formatted.

### 2. Real-Time Inference
When the `controller/ft_ryu.py` app is running, it continuously extracts features from the network traffic and feeds them into the trained transformer model (`models/ft_transformer_best.pt`) for real-time inference.

### 3. Mitigation
If an attack is detected with high confidence, the controller communicates with the P4 switch via `controller/p4_mitigation.py` to adaptively rate-limit or drop the malicious traffic based on confidence thresholds.
