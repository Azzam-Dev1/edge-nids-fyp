
from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.log import setLogLevel
import time, random

def run():
    net = Mininet(controller=RemoteController, switch=OVSKernelSwitch)
    c0 = net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6633)
    h1 = net.addHost('h1', ip='10.0.0.1')
    h2 = net.addHost('h2', ip='10.0.0.2')
    h3 = net.addHost('h3', ip='10.0.0.3')
    s1 = net.addSwitch('s1')
    net.addLink(h1, s1)
    net.addLink(h2, s1)
    net.addLink(h3, s1)
    net.start()
    print("Network Started.")
    h2.cmd('python3 -m http.server 80 &')
    while True:
        h1.cmd('curl -s http://10.0.0.2 > /dev/null')
        time.sleep(random.uniform(0.5, 2.0))
