#!/usr/bin/env python3
"""NSFNet Hybrid Topology: BMv2 P4 edge switch + OVS core for confidence-aware mitigation."""

import argparse
import os
import socket
import subprocess
import time

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import Host, OVSKernelSwitch, RemoteController, Switch


class BMv2GrpcSwitch(Switch):
    def __init__(self, name, json_path, grpc_port=50051, thrift_port=9090, **kwargs):
        super().__init__(name, **kwargs)
        self.json_path = json_path
        self.grpc_port = grpc_port
        self.thrift_port = thrift_port
        self.proc = None
        self.log_file = None
        self.log_path = f"/tmp/{name}-simple_switch_grpc.log"

    def start(self, controllers):
        interfaces = []
        for port, intf in sorted(self.intfs.items()):
            if port and intf.name != "lo":
                interfaces.extend(["-i", f"{port}@{intf.name}"])
        cmd = [
            "simple_switch_grpc", "--device-id", "0",
            *interfaces,
            "--thrift-port", str(self.thrift_port),
            self.json_path, "--",
            "--grpc-server-addr", f"0.0.0.0:{self.grpc_port}",
        ]
        self.log_file = open(self.log_path, "w")
        self.proc = subprocess.Popen(cmd, stdout=self.log_file, stderr=subprocess.STDOUT)
        self.pid = self.proc.pid

    def stop(self, deleteIntfs=True):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.log_file:
            self.log_file.close()
        super().stop(deleteIntfs)

    def log_tail(self, lines=40):
        if not os.path.exists(self.log_path):
            return f"{self.log_path} does not exist"
        with open(self.log_path) as log:
            return "".join(log.readlines()[-lines:])


def wait_for_grpc(switch, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if switch.proc and switch.proc.poll() is not None:
            raise RuntimeError(
                f"simple_switch_grpc exited with code {switch.proc.returncode}.\n"
                f"Log tail from {switch.log_path}:\n{switch.log_tail()}"
            )
        try:
            with socket.create_connection(("127.0.0.1", switch.grpc_port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(
        f"Timed out waiting for simple_switch_grpc gRPC port {switch.grpc_port}.\n"
        f"Log tail from {switch.log_path}:\n{switch.log_tail()}"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", default=os.path.join(os.path.dirname(os.path.dirname(__file__)), "p4", "build", "mitigate.json"))
    parser.add_argument("--controller-port", type=int, default=6633)
    args = parser.parse_args()

    net = Mininet(controller=None, build=False, autoSetMacs=True, link=TCLink)

    c0 = net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=args.controller_port)

    # BMv2 P4 switch at the edge (connects to h1 - attacker entry point)
    p4s1 = net.addSwitch("p4s1", cls=BMv2GrpcSwitch, json_path=os.path.abspath(args.json), inNamespace=False)

    # NSFNet core switches (13 OVS switches)
    s1 = net.addSwitch('s1', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='0000000000000001')
    s2 = net.addSwitch('s2', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='0000000000000002')
    s3 = net.addSwitch('s3', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='0000000000000003')
    s4 = net.addSwitch('s4', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='0000000000000004')
    s5 = net.addSwitch('s5', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='0000000000000005')
    s6 = net.addSwitch('s6', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='0000000000000006')
    s7 = net.addSwitch('s7', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='0000000000000007')
    s8 = net.addSwitch('s8', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='0000000000000008')
    s9 = net.addSwitch('s9', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='0000000000000009')
    s10 = net.addSwitch('s10', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='000000000000000a')
    s11 = net.addSwitch('s11', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='000000000000000b')
    s12 = net.addSwitch('s12', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='000000000000000c')
    s13 = net.addSwitch('s13', cls=OVSKernelSwitch, protocols="OpenFlow13", dpid='000000000000000d')

    # 13 hosts (one per switch)
    h1 = net.addHost('h1', cls=Host, ip='10.0.0.1/12')   # Attacker entry via p4s1
    h2 = net.addHost('h2', cls=Host, ip='10.0.0.2/12')
    h3 = net.addHost('h3', cls=Host, ip='10.0.0.3/12')
    h4 = net.addHost('h4', cls=Host, ip='10.0.0.4/12')
    h5 = net.addHost('h5', cls=Host, ip='10.0.0.5/12')
    h6 = net.addHost('h6', cls=Host, ip='10.0.0.6/12')
    h7 = net.addHost('h7', cls=Host, ip='10.0.0.7/12')
    h8 = net.addHost('h8', cls=Host, ip='10.0.0.8/12')
    h9 = net.addHost('h9', cls=Host, ip='10.0.0.9/12')
    h10 = net.addHost('h10', cls=Host, ip='10.0.0.10/12')
    h11 = net.addHost('h11', cls=Host, ip='10.0.0.11/12')
    h12 = net.addHost('h12', cls=Host, ip='10.0.0.12/12')
    h13 = net.addHost('h13', cls=Host, ip='10.0.0.13/12')

    # Host links (1 Gbps local)
    local_link = {'bw': 1000.0, 'delay': '0ms'}
    net.addLink(p4s1, h1, cls=TCLink, **local_link)
    net.addLink(s2, h2, cls=TCLink, **local_link)
    net.addLink(s3, h3, cls=TCLink, **local_link)
    net.addLink(s4, h4, cls=TCLink, **local_link)
    net.addLink(s5, h5, cls=TCLink, **local_link)
    net.addLink(s6, h6, cls=TCLink, **local_link)
    net.addLink(s7, h7, cls=TCLink, **local_link)
    net.addLink(s8, h8, cls=TCLink, **local_link)
    net.addLink(s9, h9, cls=TCLink, **local_link)
    net.addLink(s10, h10, cls=TCLink, **local_link)
    net.addLink(s11, h11, cls=TCLink, **local_link)
    net.addLink(s12, h12, cls=TCLink, **local_link)
    net.addLink(s13, h13, cls=TCLink, **local_link)

    # NSFNet inter-switch links (128 Mbps with realistic delays)
    CityLink1 = {'bw': 128.0, 'delay': '5.7301ms'}
    net.addLink(s1, s3, cls=TCLink, **CityLink1)

    CityLink2 = {'bw': 128.0, 'delay': '6.7101ms'}
    net.addLink(s1, s12, cls=TCLink, **CityLink2)

    CityLink3 = {'bw': 128.0, 'delay': '10.6415ms'}
    net.addLink(s1, s8, cls=TCLink, **CityLink3)

    CityLink4 = {'bw': 128.0, 'delay': '5.752ms'}
    net.addLink(s2, s3, cls=TCLink, **CityLink4)

    CityLink5 = {'bw': 128.0, 'delay': '1.4156ms'}
    net.addLink(s2, s5, cls=TCLink, **CityLink5)

    CityLink6 = {'bw': 128.0, 'delay': '3.0254ms'}
    net.addLink(s4, s13, cls=TCLink, **CityLink6)

    CityLink7 = {'bw': 128.0, 'delay': '8.1465ms'}
    net.addLink(s6, s10, cls=TCLink, **CityLink7)

    CityLink8 = {'bw': 128.0, 'delay': '5.7441ms'}
    net.addLink(s6, s7, cls=TCLink, **CityLink8)

    CityLink9 = {'bw': 128.0, 'delay': '16.7352ms'}
    net.addLink(s7, s13, cls=TCLink, **CityLink9)

    CityLink10 = {'bw': 128.0, 'delay': '3.5271ms'}
    net.addLink(s7, s8, cls=TCLink, **CityLink10)

    CityLink11 = {'bw': 128.0, 'delay': '2.8798ms'}
    net.addLink(s9, s10, cls=TCLink, **CityLink11)

    CityLink12 = {'bw': 128.0, 'delay': '7.3524ms'}
    net.addLink(s10, s11, cls=TCLink, **CityLink12)

    CityLink13 = {'bw': 128.0, 'delay': '3.6408ms'}
    net.addLink(s11, s12, cls=TCLink, **CityLink13)

    CityLink14 = {'bw': 128.0, 'delay': '2.2703ms'}
    net.addLink(s12, s13, cls=TCLink, **CityLink14)

    # Connect P4 edge switch to core (s1 - Houston/Rice University entry point)
    edge_link = {'bw': 1000.0, 'delay': '0.5ms'}
    net.addLink(p4s1, s1, cls=TCLink, **edge_link)

    try:
        net.build()
        c0.start()
        p4s1.start([])
        for sw in [s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13]:
            sw.start([c0])

        # Enable RSTP on OVS switches to prevent loops in NSFNet mesh topology
        info("\n*** Enabling RSTP on OVS switches s1-s13 to prevent loops...\n")
        for i in range(1, 14):
            net.get(f's{i}').cmd(f'ovs-vsctl set bridge s{i} rstp_enable=true')
        info("*** Waiting 18 seconds for RSTP convergence...\n")
        time.sleep(18)

        wait_for_grpc(p4s1)

        # Static ARP to avoid ARP floods (P4 program handles IPv4 only)
        hosts = [h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13]
        for src in hosts:
            for dst in hosts:
                if src is not dst:
                    src.cmd(f"arp -s {dst.IP()} {dst.MAC()}")

        info("\n*** NSFNet Hybrid topology ready\n")
        info("*** h1 (10.0.0.1) -> p4s1 (P4 mitigation) -> s1 -> NSFNet core\n")
        info("*** P4Runtime mitigation on 127.0.0.1:50051\n")
        info("*** Confidence bands: LOW (0.90), MEDIUM (0.97), HIGH (1.0)\n")
        CLI(net)
    finally:
        net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    main()