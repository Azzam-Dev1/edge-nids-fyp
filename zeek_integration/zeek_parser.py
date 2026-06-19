"""
Zeek Log Parser for ML-Based Network Intrusion Detection System

This module parses actual Zeek log files in TSV format and extracts
network metadata features for machine learning analysis.
"""

import os
import json
import pandas as pd
import numpy as np
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import logging

# Set up logging
logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)


class ZeekLogParser:
    """
    Parser for Zeek log files that extracts network metadata features.
    """
    
    def __init__(self, zeek_log_dir: str = "/opt/zeek/logs/current"):
        """
        Initialize the Zeek log parser.
        
        Args:
            zeek_log_dir (str): Path to Zeek logs directory
        """
        self.log_dir = zeek_log_dir
        self.supported_logs = ['conn.log', 'ssl.log', 'x509.log', 'files.log']
        
        # Verify log directory exists
        if not os.path.exists(self.log_dir):
            # Just a warning, not an error, as it might be created later
            pass
    
    def parse_conn_log(self, file_path: str = None) -> pd.DataFrame:
        """
        Parse Zeek conn.log file and extract connection metadata.
        
        Args:
            file_path (str): Path to conn.log file (if None, uses default)
            
        Returns:
            pd.DataFrame: Parsed connection data
        """
        if file_path is None:
            file_path = os.path.join(self.log_dir, 'conn.log')
            
        # --- FIX IS HERE: Changed self.log_path to file_path ---
        if not os.path.exists(file_path):
            if not hasattr(self, '_logged_missing_warning'):
                print(f"⏳ Waiting for Zeek to generate {file_path} (Requires Traffic)...")
                self._logged_missing_warning = True
            return pd.DataFrame()
        
        # Reset warning flag if file is found
        if hasattr(self, '_logged_missing_warning'):
            del self._logged_missing_warning

        # Read the log file (TSV format with # as comment character)
        try:
            # Read header to get field names
            with open(file_path, 'r') as f:
                header_line = None
                for line in f:
                    if line.startswith('#fields'):
                        header_line = line.strip()
                        break
            
            if header_line is None:
                # File might be empty or writing headers
                return pd.DataFrame()
            
            # Extract field names
            field_names = header_line.replace('#fields', '').strip().split('\t')
            
            # Read data (skip comment lines)
            data_lines = []
            with open(file_path, 'r') as f:
                for line in f:
                    if not line.startswith('#'):
                        data_lines.append(line.strip().split('\t'))
            
            if not data_lines:
                return pd.DataFrame()

            # Create DataFrame
            df = pd.DataFrame(data_lines, columns=field_names)
            
            # Convert data types
            numeric_fields = ['duration', 'orig_bytes', 'resp_bytes', 'missed_bytes', 
                            'orig_pkts', 'resp_pkts']
            for field in numeric_fields:
                if field in df.columns:
                    df[field] = pd.to_numeric(df[field], errors='coerce').fillna(0)
            
            # Convert timestamp
            if 'ts' in df.columns:
                # Suppress future warnings for cleaner output
                import warnings
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    df['ts'] = pd.to_datetime(df['ts'], unit='s', errors='coerce')
            
            return df
            
        except Exception as e:
            # logger.error(f"Error parsing conn.log: {str(e)}")
            return pd.DataFrame()
    
    def parse_ssl_log(self, file_path: str = None) -> pd.DataFrame:
        """Parse Zeek ssl.log file and extract TLS metadata."""
        if file_path is None:
            file_path = os.path.join(self.log_dir, 'ssl.log')
            
        if not os.path.exists(file_path):
            return pd.DataFrame()
        
        try:
            with open(file_path, 'r') as f:
                header_line = None
                for line in f:
                    if line.startswith('#fields'):
                        header_line = line.strip()
                        break
            
            if header_line is None: return pd.DataFrame()
            
            field_names = header_line.replace('#fields', '').strip().split('\t')
            
            data_lines = []
            with open(file_path, 'r') as f:
                for line in f:
                    if not line.startswith('#'):
                        data_lines.append(line.strip().split('\t'))
            
            if not data_lines: return pd.DataFrame()

            df = pd.DataFrame(data_lines, columns=field_names)
            
            if 'version' in df.columns:
                version_map = {'TLSv10': 1.0, 'TLSv11': 1.1, 'TLSv12': 1.2, 'TLSv13': 1.3, 'SSLv2': 2.0, 'SSLv3': 3.0}
                df['tls_version_numeric'] = df['version'].map(version_map).fillna(0)
            
            return df
            
        except Exception:
            return pd.DataFrame()
    
    def parse_x509_log(self, file_path: str = None) -> pd.DataFrame:
        """Parse Zeek x509.log file and extract certificate metadata."""
        if file_path is None:
            file_path = os.path.join(self.log_dir, 'x509.log')
            
        if not os.path.exists(file_path):
            return pd.DataFrame()
        
        try:
            with open(file_path, 'r') as f:
                header_line = None
                for line in f:
                    if line.startswith('#fields'):
                        header_line = line.strip()
                        break
            
            if header_line is None: return pd.DataFrame()
            
            field_names = header_line.replace('#fields', '').strip().split('\t')
            
            data_lines = []
            with open(file_path, 'r') as f:
                for line in f:
                    if not line.startswith('#'):
                        data_lines.append(line.strip().split('\t'))
            
            if not data_lines: return pd.DataFrame()

            df = pd.DataFrame(data_lines, columns=field_names)
            
            if 'certificate.not_valid_before' in df.columns and 'certificate.not_valid_after' in df.columns:
                df['certificate.not_valid_before'] = pd.to_datetime(df['certificate.not_valid_before'], unit='s', errors='coerce')
                df['certificate.not_valid_after'] = pd.to_datetime(df['certificate.not_valid_after'], unit='s', errors='coerce')
                df['validity_period_days'] = (df['certificate.not_valid_after'] - df['certificate.not_valid_before']).dt.days
            
            return df
            
        except Exception:
            return pd.DataFrame()
    
    def parse_files_log(self, file_path: str = None) -> pd.DataFrame:
        """Parse Zeek files.log file."""
        if file_path is None:
            file_path = os.path.join(self.log_dir, 'files.log')
            
        if not os.path.exists(file_path):
            return pd.DataFrame()
        
        try:
            with open(file_path, 'r') as f:
                header_line = None
                for line in f:
                    if line.startswith('#fields'):
                        header_line = line.strip()
                        break
            
            if header_line is None: return pd.DataFrame()
            
            field_names = header_line.replace('#fields', '').strip().split('\t')
            
            data_lines = []
            with open(file_path, 'r') as f:
                for line in f:
                    if not line.startswith('#'):
                        data_lines.append(line.strip().split('\t'))
            
            if not data_lines: return pd.DataFrame()

            df = pd.DataFrame(data_lines, columns=field_names)
            return df
            
        except Exception:
            return pd.DataFrame()
    def extract_network_features(self) -> pd.DataFrame:
        """Extract comprehensive network features from all available Zeek logs."""
        conn_df = self.parse_conn_log()
        if conn_df.empty:
            return pd.DataFrame()
        
        # 1. Merge SSL/TLS data to catch Botnet encryption
        ssl_df = self.parse_ssl_log()
        if not ssl_df.empty and 'uid' in conn_df.columns and 'uid' in ssl_df.columns:
            ssl_df = ssl_df.drop_duplicates(subset=['uid'])
            if 'tls_version_numeric' in ssl_df.columns:
                ssl_subset = ssl_df[['uid', 'tls_version_numeric']]
                conn_df = pd.merge(conn_df, ssl_subset, on='uid', how='left')
                conn_df['tls_version_numeric'] = conn_df['tls_version_numeric'].fillna(0)
        else:
            conn_df['tls_version_numeric'] = 0
            
        # 2. Calculate the deep derived features
        features_df = self._calculate_derived_features(conn_df)
        
        return features_df
    
    def _calculate_derived_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Calculate deep packet inspection features from raw Zeek data."""
        # --- Base Metrics ---
        df['flow_duration'] = df.get('duration', 0)
        df['total_packets'] = df.get('orig_pkts', 0) + df.get('resp_pkts', 0)
        df['total_bytes'] = df.get('orig_bytes', 0) + df.get('resp_bytes', 0)
        
        # --- Safe Math Variables (Prevent Division by Zero) ---
        duration_safe = np.where(df['flow_duration'] > 0, df['flow_duration'], 0.0001)
        resp_bytes_safe = np.where(df.get('resp_bytes', 0) > 0, df.get('resp_bytes', 0), 1)
        total_pkts_safe = np.where(df['total_packets'] > 0, df['total_packets'], 1)
        
        # --- Advanced Flow Rates (Crucial for DoS detection) ---
        df['packet_rate'] = df['total_packets'] / duration_safe
        df['bytes_rate'] = df['total_bytes'] / duration_safe
        df['orig_bytes_rate'] = df.get('orig_bytes', 0) / duration_safe
        df['resp_bytes_rate'] = df.get('resp_bytes', 0) / duration_safe
        df['orig_pkts_rate'] = df.get('orig_pkts', 0) / duration_safe
        df['resp_pkts_rate'] = df.get('resp_pkts', 0) / duration_safe
        df['byte_ratio'] = df.get('orig_bytes', 0) / resp_bytes_safe
        df['avg_packet_size'] = df['total_bytes'] / total_pkts_safe
        
        # --- Protocol Encoding ---
        if 'proto' in df.columns:
            proto_map = {'tcp': 1, 'udp': 2, 'icmp': 3}
            df['proto_code'] = df['proto'].map(proto_map).fillna(0)
            
        if 'conn_state' in df.columns:
            state_map = {'S0': 0, 'S1': 1, 'SF': 2, 'REJ': 3, 'S2': 4, 'S3': 5, 'RSTO': 6, 'RSTR': 7, 'RSTOS0': 8, 'RSTRH': 9, 'SH': 10, 'SHR': 11, 'OTH': 12}
            df['conn_state_code'] = df['conn_state'].map(state_map).fillna(12)

        # --- TCP Flags Extraction (The Port Scan Killer) ---
        if 'history' in df.columns:
            history_col = df['history'].fillna('')
            df['flag_syn'] = history_col.str.contains('S|s', regex=True).astype(int)
            df['flag_fin'] = history_col.str.contains('F|f', regex=True).astype(int)
            df['flag_rst'] = history_col.str.contains('R|r', regex=True).astype(int)
            df['flag_ack'] = history_col.str.contains('A|a', regex=True).astype(int)
            df['flag_push'] = history_col.str.contains('P|p', regex=True).astype(int)
        else:
            df['flag_syn'], df['flag_fin'], df['flag_rst'], df['flag_ack'], df['flag_push'] = 0, 0, 0, 0, 0

        return df    

    def get_latest_connections(self, count: int = 100) -> pd.DataFrame:
        """Get the most recent network connections for real-time analysis."""
        conn_df = self.parse_conn_log()
        if conn_df.empty:
            return pd.DataFrame()
        
        if 'ts' in conn_df.columns:
            conn_df = conn_df.sort_values('ts', ascending=False)
        
        return conn_df.head(count)

def main():
    parser = ZeekLogParser()
    features = parser.extract_network_features()
    if not features.empty:
        print(f"Extracted {len(features)} records")

if __name__ == "__main__":
    main()
