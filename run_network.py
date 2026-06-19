from mininet.node import OVSKernelSwitch
from mininet.net import Mininet
from mininet.log import setLogLevel
from mininet.cli import CLI
import os

def run():
    # Clean up any old mess first
    os.system("sudo mn -c > /dev/null 2>&1")
    
    print("🚀 Starting Mininet Topology...")
    # Explicitly telling Mininet NOT to use any controller
    net = Mininet(controller=None, switch=OVSKernelSwitch)
    
    print("   + Adding Hosts & Switch")
    h1 = net.addHost('h1', ip='10.0.0.1', mac="00:00:00:00:00:01") # Victim
    h2 = net.addHost('h2', ip='10.0.0.2', mac="00:00:00:00:00:02") # Server
    h3 = net.addHost('h3', ip='10.0.0.3', mac="00:00:00:00:00:03") # Attacker
    
    # Setting the switch to route its own traffic (Capital 'M' in failMode)
    s1 = net.addSwitch('s1', failMode='standalone')
    
    print("   + Creating Links")
    net.addLink(h1, s1)
    net.addLink(h2, s1)
    net.addLink(h3, s1)
    
    print("   + Starting Network")
    net.start()
    
    # Start a dummy web server on h2 so we have traffic
    h2.cmd('python3 -m http.server 80 &')
    
    print("\n✅ NETWORK READY!")
    print("   - Interface 's1' is active.")
    print("   - h1 = Victim (10.0.0.1)")
    print("   - h3 = Attacker (10.0.0.3)")
    print("\n⚠  DO NOT CLOSE THIS TERMINAL.")
    print("   (You can type 'exit' to stop the network)\n")
    
    # Drop to Mininet CLI so it stays alive forever
    CLI(net)
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    run()
