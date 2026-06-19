import pandas as pd
import os
import argparse
import sys
# Ensure we can find your modules
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from feature_extractor.network_features import NetworkFeatureExtractor
from zeek_integration.zeek_parser import ZeekLogParser

def process_pcap_to_csv(pcap_path, label, output_temp_dir="temp_logs_training"):
    print(f"🚀 Processing {pcap_path}...")
    
    # 1. Run Zeek to generate logs (-C ignores checksums)
    if not os.path.exists(output_temp_dir):
        os.makedirs(output_temp_dir)
        
    os.system(f"rm -f {output_temp_dir}/*.log")
    cmd = f"zeek -C -r {pcap_path} Log::default_logdir={output_temp_dir}"
    os.system(cmd)
    
    # 2. Parse Logs
    print("   Parsing Zeek logs...")
    parser = ZeekLogParser(output_temp_dir)
    conn_df = parser.parse_conn_log()
    
    if conn_df.empty:
        print("   ⚠️ No connection data found.")
        return pd.DataFrame()

    # 3. Extract Features (The Magic Step)
    print("   Calculating 23+ features...")
    extractor = NetworkFeatureExtractor()
    features_df = extractor.extract_features_from_zeek_data(conn_df)
    
    # 4. Cleanup & Label
    features_df = extractor.prepare_features_for_ml(features_df)
    features_df['label'] = label
    
    print(f"   ✅ Extracted {len(features_df)} flows.")
    return features_df

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--benign", required=True)
    parser.add_argument("--malicious", required=True)
    parser.add_argument("--output", default="final_training_data.csv")
    args = parser.parse_args()

    df_benign = process_pcap_to_csv(args.benign, 0)
    df_malicious = process_pcap_to_csv(args.malicious, 1)
    
    if not df_benign.empty and not df_malicious.empty:
        final_df = pd.concat([df_benign, df_malicious], ignore_index=True)
        # Shuffle
        final_df = final_df.sample(frac=1).reset_index(drop=True)
        final_df.to_csv(args.output, index=False)
        print(f"\n🏆 Success! Saved {len(final_df)} rows to {args.output}")
    else:
        print("\n❌ Error: Dataset empty.")

if __name__ == "__main__":
    main()
