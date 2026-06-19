import os
import pandas as pd
from zeek_integration.zeek_parser import ZeekLogParser

print("🚀 Initiating Final Dataset Fusion...")

def extract_and_label(log_dir, label_type, day_name, attacker_ips=None):
    print(f"[*] Processing {day_name} logs from {log_dir}...")
    
    # Check if directory exists and has files
    if not os.path.exists(log_dir) or not os.listdir(log_dir):
        print(f"    [!] Warning: {log_dir} is missing or empty. Skipping.")
        return pd.DataFrame()
        
    # Initialize your existing parser
    parser = ZeekLogParser(log_dir)
    df = parser.extract_network_features()
    
    if df.empty:
        print(f"    [!] Warning: No valid features extracted from {day_name}.")
        return pd.DataFrame()
        
    # 🔥 THE FIX: IP FILTERING 🔥
    # If this is an attack day, ONLY keep packets sent by or to the attacker IPs
    if attacker_ips and 'id.orig_h' in df.columns:
        original_count = len(df)
        df = df[df['id.orig_h'].isin(attacker_ips) | df['id.resp_h'].isin(attacker_ips)]
        print(f"    [i] Purified Data: Filtered out {original_count - len(df)} normal background packets.")
        
    # Apply the classification label
    df['label'] = label_type
    print(f"    [+] Successfully extracted {len(df)} pure rows.")
    return df

# 1. Extract Features from all three days
# Monday is pure normal traffic, so no filter needed.
df_monday = extract_and_label("training_logs/monday", 0, "Monday (Normal)")

# Wednesday & Friday have mixed traffic. We ONLY extract packets from the known Attacker IPs!
df_wednesday = extract_and_label("training_logs/wednesday", 1, "Wednesday (DoS)", attacker_ips=['172.16.0.1'])
df_friday = extract_and_label("training_logs/friday", 1, "Friday (PortScans/Botnet)", attacker_ips=['172.16.0.1', '205.174.165.73'])

# 2. Combine the Attack data
attack_dfs = [df for df in [df_wednesday, df_friday] if not df.empty]
if attack_dfs:
    df_attacks = pd.concat(attack_dfs, ignore_index=True)
else:
    print("❌ Critical Error: No attack data found. Exiting.")
    exit()

df_normal = df_monday

# 3. Balance the Dataset
print("\n⚖ Balancing Classes...")
min_len = min(len(df_normal), len(df_attacks))

# Cap at 150,000 per class so your Kali VM doesn't run out of RAM
sample_size = min(min_len, 150000) 

print(f"[*] Sampling {sample_size} records per class...")
df_normal_sampled = df_normal.sample(n=sample_size, random_state=42)
df_attacks_sampled = df_attacks.sample(n=sample_size, random_state=42)

# 4. Final Shuffle and Cleanup
final_df = pd.concat([df_normal_sampled, df_attacks_sampled]).sample(frac=1, random_state=42).reset_index(drop=True)

# Ensure no system identifiers leak into the ML features
columns_to_drop = ['ts', 'uid', 'id.orig_h', 'id.resp_h', 'id.orig_p', 'id.resp_p', 'proto', 'service', 'conn_state', 'history']
final_df = final_df.drop(columns=[col for col in columns_to_drop if col in final_df.columns])

# 5. Save the output
output_name = "final_training_data.csv"
final_df.to_csv(output_name, index=False)

print(f"\n✅ SUCCESS! Dataset generated: {output_name}")
print(f"Total Rows: {len(final_df)}")
print(f"Total Features (Columns): {len(final_df.columns) - 1}") 
print("\nDistribution Breakdown:")
print(final_df['label'].value_counts())
print("\n🎯 You are now ready to run train_models.py!")
