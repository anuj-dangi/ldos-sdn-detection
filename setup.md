# Setup & Installation Guide

## Problem Statement
Low-Rate Denial of Service attacks are difficult to detect as they send periodic burst traffic which maintain a low average traffic rate. Traditional threshold-based detection systems often fail to detect such attacks. The main intuition of this project is deep learning-based detection and mitigation for Software Defined Networks (SDN).

---

## Requirements
- **OS**: Ubuntu 22.04+ or Debian-based OS
- **Python**: Python 3.8 or 3.10

### 1. Python & Git Installation
```bash
sudo apt update
sudo apt install -y python3.10 python3.10-venv python3.10-dev python3-pip git
```

### 2. Mininet Installation
```bash
sudo apt-get update
sudo apt-get install -y mininet
```
*(Optional) Full source installation:*
```bash
git clone git://github.com/mininet/mininet
cd mininet
git checkout -b mininet-2.3.0 2.3.0 
sudo ./util/install.sh -a
```

### 3. Ryu SDN Controller Setup
Ryu requires a virtual environment and specific dependencies:
```bash
python3 -m venv my_ryu_env
source my_ryu_env/bin/activate
pip install ryu eventlet==0.30.2
```

### 4. Wireshark Installation (for Packet Capture)
```bash
sudo apt install -y wireshark
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark $USER
```
*Note: Select "Yes" to allow non-root users to capture packets.*

### 5. Traffic Generation Tools
**Scapy** (For attack traffic generation):
```bash
pip3 install scapy
```
**tcpreplay** (For replaying PCAPs):
```bash
sudo apt install -y tcpreplay
```
**iperf3** (For normal traffic generation):
```bash
sudo apt-get install -y iperf3
```
**D-ITG** (Distributed Internet Traffic Generator):
```bash
sudo apt-get install -y build-essential libpcap-dev
wget http://traffic.comics.unina.it/software/ITG/codice/ITGManager.tar.gz
tar -xzf ITGManager.tar.gz
cd ITGManager
make
sudo make install
```

---

## Custom Topology Creation
Create a file `custom_topology.py` (or `Abilene.py`) in your project or topology folder to define your SDN network. Example:
```python
from mininet.topo import Topo

class CustomTopo(Topo):
    def build(self):
        h1 = self.addHost('h1') # Normal Sender
        h2 = self.addHost('h2') # Victim
        h3 = self.addHost('h3') # Attacker
        s1 = self.addSwitch('s1')

        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s1)

topos = {'customtopo': (lambda: CustomTopo())}
```

*You can now proceed to the execution steps in `README.md`.*
