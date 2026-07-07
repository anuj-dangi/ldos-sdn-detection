from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.cli import CLI

class MyTopology(Topo):
    def build(self):
        
        #hosts
        h1 = self.addHost('h1')
        h2 = self.addHost('h2')

        #switch
        s1 = self.addSwitch('s1')

        #line(path)
        self.addLink(h1, s1)
        self.addLink(h2, s1)

topos = {'mytopology': (lambda: MyTopology())}
