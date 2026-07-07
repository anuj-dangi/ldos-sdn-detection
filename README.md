# Real-Time LDoS Detection and Traffic Simulation Environment in SDN

This project implements a Machine Learning & Deep Learning based detection system for Low-Rate Denial of Service (LDoS) attacks within a Software Defined Network (SDN) environment. The environment is simulated via **Mininet** and managed by the **RYU Controller**.

Please see [`setup.md`](setup.md) for full installation and system requirements.

---

## 🚀 Execution Workflow

### 1. Start the RYU Controller
Open **Terminal 1**, activate the Ryu environment, and start the simple switch application:
```bash
source my_ryu_env/bin/activate
ryu-manager ryu.app.simple_switch_13
```
*To enable the controller to automatically delete idle flow entries after 10 seconds, you can also inject the default flow entry rule using `sudo ovs-ofctl add-flow {switch_id} priority=0,actions=CONTROLLER:65535`.*

### 2. Start Mininet with Custom Topology
Open **Terminal 2**, clean previous states, and launch Mininet linking to the remote Ryu controller:
```bash
sudo mn -c
sudo mn --custom topology/custom_topology.py --topo=customtopo --controller=remote,ip=127.0.0.1,port=6633 --switch=ovsk,protocols=OpenFlow13 --mac
```

### 3. Open Host Terminals
In the Mininet CLI (`mininet>`), open Xterm terminals for the hosts:
```bash
xterm h1 h2 h3
```
*(Assuming `h1` is the Normal Sender, `h2` is the Victim, and `h3` is the Attacker)*

### 4. Traffic Capture & Generation
**On Victim (h2):**
Start an `iperf3` server and Wireshark to capture traffic on the host's interface (e.g., `h2-eth0`):
```bash
iperf3 -s &
wireshark &
```
*Start capturing on Wireshark before sending traffic.*

**Generate Normal Traffic (On h1):**
```bash
iperf3 -c 10.0.0.2 -t 60 -i 1
```
*After completion, stop Wireshark, save as `normal_traffic.pcap`, and export Packet Dissections as CSV (`normal.csv`).*

**Generate Attack Traffic (On h3):**
Restart the Wireshark capture on `h2`, then run your attack script (e.g., SYN Flood using Scapy):
```bash
python3 scripts/syn_flood.py
```
*After completion, stop Wireshark, save as `attack_traffic.pcap`, and export Packet Dissections as CSV (`attack.csv`).*

---

## 🧠 Machine Learning Pipeline

### 1. Label and Merge Dataset
Merge the exported CSV files and add the labels (`Normal` or `Attack`) to create your `final_dataset.csv`.

### 2. Feature Extraction
Run the feature extraction script to calculate 30+ time-based, flow-based, TCP-flag, and burstiness features across time windows:
```bash
python3 scripts/extract_30plus_ldos_features.py
```
This processes `final_dataset.csv` and produces a `ldos_30plus_features.csv` (or `processed_features_30plus.csv`) file.

### 3. Model Training
Finally, train the model (Random Forest, Deep Learning/MLP, etc.) using the extracted dataset features:
```bash
# For deep learning model
python3 models/train_dl_model.py

# For random forest model
python3 models/train_rf_model.py
```
The resulting trained models, scalers, and encoders will be saved in the `models/` directory for real-time inference.
