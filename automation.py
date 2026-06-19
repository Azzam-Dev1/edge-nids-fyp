import os
import time
import subprocess
import pandas as pd
from datetime import datetime
from detect_intrusions import run_detection  # assuming your ML detection function is reusable

ZEEK_DIR = "zeek_logs"
CSV_PATH = "processed_data/network_traffic.csv"
MODEL_DIR = "models/saved"

def capture_and_analyze():
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    pcap_file = f"capture_{timestamp}.pcap"

    print(f"[+] Capturing traffic into {pcap_file}...")
    subprocess.run(["sudo", "tcpdump", "-i", "any", "-c", "5000", "-w", pcap_file])

    print("[+] Running Zeek on captured traffic...")
    subprocess.run(["zeek", "-r", pcap_file])

    print("[+] Moving Zeek logs to logs folder...")
    os.makedirs(ZEEK_DIR, exist_ok=True)
    subprocess.run(["mv", "*.log", ZEEK_DIR], shell=True)

    print("[+] Converting Zeek logs to CSV...")
    # Replace this with your actual feature extraction script
    subprocess.run(["python3", "feature_extractor/zeek_to_csv.py", ZEEK_DIR, CSV_PATH])

    print("[+] Running ML detection...")
    run_detection(data_file=CSV_PATH, model_dir=MODEL_DIR)

    print("[+] Done. Check dashboard for results!")

if __name__ == "__main__":
    while True:
        capture_and_analyze()
        print("[+] Sleeping 2 minutes before next capture cycle...")
        time.sleep(120)
