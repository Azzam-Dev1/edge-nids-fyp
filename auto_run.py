import subprocess
import time
import os
import signal
import sys
import shutil

# ---------------- CONFIGURATION ----------------
INTERFACE = "s1-eth1" 
ZEEK_DIR = "zeek-logs"
VENV_PATH = "/home/kali/eta-demo-venv"
PYTHON_EXEC = os.path.join(VENV_PATH, "bin", "python3")
STREAMLIT_EXEC = os.path.join(VENV_PATH, "bin", "streamlit")

# Color codes
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
RESET = "\033[0m"

processes = []

def cleanup(signum, frame):
    print(f"\n{RED}[STOPPING] Shutting down Defense System...{RESET}")
    for p in processes:
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGTERM)
        except Exception:
            pass
    os.system("sudo pkill zeek")
    print(f"{GREEN}✅ Defense System stopped.{RESET}")
    sys.exit(0)

signal.signal(signal.SIGINT, cleanup)

def main():
    os.system("clear")
    print(f"{GREEN}=== ETA DEFENSE SYSTEM (DETECTOR) ==={RESET}")
    
    # 1. CLEANUP PREVIOUS RUNS
    os.system("sudo pkill zeek")
    # Kill any lingering Streamlit processes to free port 8501
    os.system("sudo pkill -f streamlit") 
    
    if os.path.exists(ZEEK_DIR):
        shutil.rmtree(ZEEK_DIR)
    os.makedirs(ZEEK_DIR)

    # 2. WAIT FOR NETWORK & FORCE UP
    print(f"🔍 Looking for network interface '{INTERFACE}'...")
    while not os.path.exists(f"/sys/class/net/{INTERFACE}"):
        print(f"{YELLOW}   Waiting for Mininet... (Is run_network.py running?){RESET}")
        time.sleep(2)
    
    # --- CRITICAL FIX: FORCE INTERFACE UP ---
    print(f"🔌 Force-enabling interface {INTERFACE}...")
    os.system(f"sudo ip link set {INTERFACE} up")
    time.sleep(1)
    # ----------------------------------------
    
    print(f"{GREEN}✅ Network Found & Active!{RESET}")

    # 3. START ZEEK
    print(f"🚀 Starting Zeek Sensor on {INTERFACE}...")
    if shutil.which("zeek") is None:
        zeek_cmd = f"sudo /opt/zeek/bin/zeek -i {INTERFACE} -C Log::default_logdir={ZEEK_DIR}"
    else:
        zeek_cmd = f"sudo zeek -i {INTERFACE} -C Log::default_logdir={ZEEK_DIR}"
    
    p_zeek = subprocess.Popen(zeek_cmd, shell=True, preexec_fn=os.setsid)
    processes.append(p_zeek)
    time.sleep(3) # Give Zeek time to crash if it's going to crash

    # --- CRITICAL FIX: CHECK IF ZEEK DIED ---
    if p_zeek.poll() is not None:
        print(f"{RED}❌ CRITICAL ERROR: Zeek crashed immediately.{RESET}")
        print("   Check permissions or interface status.")
        cleanup(None, None)
    # ----------------------------------------

    # 4. START AI DETECTOR
    print("🧠 Starting AI Detection Engine...")
    cmd_ml = f"sudo {PYTHON_EXEC} enhanced_live_detection.py"  
    p_ml = subprocess.Popen(cmd_ml, shell=True, preexec_fn=os.setsid)
    processes.append(p_ml)

    # 5. START DASHBOARD
    print("📊 Launching Dashboard...")
    cmd_dash = f"sudo {STREAMLIT_EXEC} run dashboard.py --server.address 0.0.0.0 --server.port 8501 --server.headless true"
    p_dash = subprocess.Popen(cmd_dash, shell=True, preexec_fn=os.setsid)
    processes.append(p_dash)

    print(f"\n{GREEN}🚀 DEFENSE SYSTEM LIVE!{RESET}")
    print(f"👉 Access Dashboard: http://localhost:8501")
    
    while True:
        # Monitor Zeek health continuously
        if p_zeek.poll() is not None:
            print(f"\n{RED}⚠️  WARNING: Zeek sensor died unexpectedly!{RESET}")
            cleanup(None, None)
        time.sleep(2)

if __name__ == "__main__":
    main()
