#!/usr/bin/env python3
"""Hybrid BMv2 edge + OVS/Ryu topology for end-to-end mitigation tests."""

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
    def __init__(self, name, json_path, grpc_port=50051, **kwargs):
        super().__init__(name, **kwargs)
        self.json_path = json_path
        self.grpc_port = grpc_port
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
            "--thrift-port", "9090",
            self.json_path, "--", "--grpc-server-addr", f"0.0.0.0:{self.grpc_port}",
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
    p4s1 = net.addSwitch("p4s1", cls=BMv2GrpcSwitch, json_path=os.path.abspath(args.json), inNamespace=False)
    s1 = net.addSwitch("s1", cls=OVSKernelSwitch, protocols="OpenFlow13", dpid="0000000000000001")
    h1 = net.addHost("h1", cls=Host, ip="10.0.0.1/24")
    h3 = net.addHost("h3", cls=Host, ip="10.0.0.3/24")
    h5 = net.addHost("h5", cls=Host, ip="10.0.0.5/24")

    net.addLink(h1, p4s1, bw=100)
    net.addLink(p4s1, s1, bw=100)
    net.addLink(h3, s1, bw=100)
    net.addLink(h5, s1, bw=100)
    try:
        net.build()
        c0.start()
        p4s1.start([])
        s1.start([c0])
        wait_for_grpc(p4s1)

        # The P4 program intentionally handles IPv4 only, so avoid ARP dependency.
        hosts = [h1, h3, h5]
        for src in hosts:
            for dst in hosts:
                if src is not dst:
                    src.cmd(f"arp -s {dst.IP()} {dst.MAC()}")

        info("\n*** Hybrid topology ready: h1 -> p4s1 -> s1 -> h5; h3 is benign\n")
        info("*** P4Runtime is listening on 127.0.0.1:50051\n")
        CLI(net)
    finally:
        net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    main()
