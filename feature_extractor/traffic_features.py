"""
Feature extraction module for the ML-based Network Intrusion Detection System.
"""
import pandas as pd
import numpy as np
from datetime import datetime
import re
from utils.helpers import hash_string, timestamp_to_hour


class TrafficFeatureExtractor:
    """
    Extracts features from network traffic data for ML-based intrusion detection.
    """
    
    def __init__(self):
        """
        Initialize the feature extractor.
        """
        # Define the required features
        self.feature_names = [
            'flow_duration',
            'total_packets',
            'packet_rate',
            'avg_packet_size',
            'std_packet_size',
            'total_bytes',
            'bytes_rate',
            'direction_ratio',
            'tls_version',
            'cipher_suite_count',
            'ja3_hash',
            'certificate_length',
            'certificate_validity_period'
        ]
    
    def extract_features_from_logs(self, log_data):
        """
        Extract features from Zeek log data.
        
        Args:
            log_data (dict): Dictionary containing Zeek log data
            
        Returns:
            pandas.DataFrame: DataFrame with extracted features
        """
        features = []
        
        # Process each flow in the log data
        for flow in log_data:
            flow_features = self._extract_single_flow_features(flow)
            features.append(flow_features)
        
        # Convert to DataFrame
        df = pd.DataFrame(features, columns=self.feature_names)
        return df
    
    def _extract_single_flow_features(self, flow):
        """
        Extract features from a single network flow.
        
        Args:
            flow (dict): Dictionary containing flow data
            
        Returns:
            list: List of feature values
        """
        features = []
        
        # Basic flow features
        flow_duration = self._calculate_flow_duration(flow)
        features.append(flow_duration)
        
        total_packets = self._calculate_total_packets(flow)
        features.append(total_packets)
        
        packet_rate = total_packets / flow_duration if flow_duration > 0 else 0
        features.append(packet_rate)
        
        avg_packet_size = self._calculate_avg_packet_size(flow)
        features.append(avg_packet_size)
        
        std_packet_size = self._calculate_std_packet_size(flow)
        features.append(std_packet_size)
        
        total_bytes = self._calculate_total_bytes(flow)
        features.append(total_bytes)
        
        bytes_rate = total_bytes / flow_duration if flow_duration > 0 else 0
        features.append(bytes_rate)
        
        direction_ratio = self._calculate_direction_ratio(flow)
        features.append(direction_ratio)
        
        # TLS features
        tls_version = self._extract_tls_version(flow)
        features.append(tls_version)
        
        cipher_suite_count = self._count_cipher_suites(flow)
        features.append(cipher_suite_count)
        
        ja3_hash = self._extract_ja3_hash(flow)
        features.append(ja3_hash)
        
        certificate_length = self._calculate_certificate_length(flow)
        features.append(certificate_length)
        
        certificate_validity_period = self._calculate_certificate_validity(flow)
        features.append(certificate_validity_period)
        
        return features
    
    def _calculate_flow_duration(self, flow):
        """
        Calculate flow duration in seconds.
        
        Args:
            flow (dict): Flow data
            
        Returns:
            float: Flow duration in seconds
        """
        try:
            start_time = flow.get('ts', 0)
            end_time = flow.get('end_time', start_time)
            return float(end_time - start_time)
        except:
            return 0.0
    
    def _calculate_total_packets(self, flow):
        """
        Calculate total number of packets in flow.
        
        Args:
            flow (dict): Flow data
            
        Returns:
            int: Total packets
        """
        try:
            orig_packets = flow.get('orig_pkts', 0)
            resp_packets = flow.get('resp_pkts', 0)
            return int(orig_packets + resp_packets)
        except:
            return 0
    
    def _calculate_avg_packet_size(self, flow):
        """
        Calculate average packet size.
        
        Args:
            flow (dict): Flow data
            
        Returns:
            float: Average packet size
        """
        try:
            total_bytes = self._calculate_total_bytes(flow)
            total_packets = self._calculate_total_packets(flow)
            return total_bytes / total_packets if total_packets > 0 else 0
        except:
            return 0.0
    
    def _calculate_std_packet_size(self, flow):
        """
        Calculate standard deviation of packet sizes.
        
        Args:
            flow (dict): Flow data
            
        Returns:
            float: Standard deviation of packet sizes
        """
        try:
            # Simplified calculation - in a real implementation, we would have
            # individual packet sizes to calculate the standard deviation
            orig_bytes = flow.get('orig_bytes', 0)
            orig_packets = flow.get('orig_pkts', 1)
            resp_bytes = flow.get('resp_bytes', 0)
            resp_packets = flow.get('resp_pkts', 1)
            
            if orig_packets > 0 and resp_packets > 0:
                orig_avg = orig_bytes / orig_packets
                resp_avg = resp_bytes / resp_packets
                # Simplified std calculation with just two values
                values = [orig_avg, resp_avg]
                return np.std(values) if len(values) > 1 else 0.0
            else:
                return 0.0
        except:
            return 0.0
    
    def _calculate_total_bytes(self, flow):
        """
        Calculate total bytes in flow.
        
        Args:
            flow (dict): Flow data
            
        Returns:
            int: Total bytes
        """
        try:
            orig_bytes = flow.get('orig_bytes', 0)
            resp_bytes = flow.get('resp_bytes', 0)
            return int(orig_bytes + resp_bytes)
        except:
            return 0
    
    def _calculate_direction_ratio(self, flow):
        """
        Calculate upload/download ratio.
        
        Args:
            flow (dict): Flow data
            
        Returns:
            float: Direction ratio (upload/download)
        """
        try:
            orig_bytes = flow.get('orig_bytes', 0)
            resp_bytes = flow.get('resp_bytes', 0)
            return orig_bytes / resp_bytes if resp_bytes > 0 else 0
        except:
            return 0.0
    
    def _extract_tls_version(self, flow):
        """
        Extract TLS version.
        
        Args:
            flow (dict): Flow data
            
        Returns:
            str: TLS version
        """
        try:
            return flow.get('version', 'unknown')
        except:
            return 'unknown'
    
    def _count_cipher_suites(self, flow):
        """
        Count cipher suites.
        
        Args:
            flow (dict): Flow data
            
        Returns:
            int: Number of cipher suites
        """
        try:
            cipher_suites = flow.get('cipher_suites', [])
            return len(cipher_suites)
        except:
            return 0
    
    def _extract_ja3_hash(self, flow):
        """
        Extract JA3 hash.
        
        Args:
            flow (dict): Flow data
            
        Returns:
            str: JA3 hash
        """
        try:
            ja3 = flow.get('ja3', '')
            return hash_string(ja3) if ja3 else '0'
        except:
            return '0'
    
    def _calculate_certificate_length(self, flow):
        """
        Calculate certificate length.
        
        Args:
            flow (dict): Flow data
            
        Returns:
            int: Certificate length
        """
        try:
            cert_data = flow.get('cert_chain_fuids', [])
            return len(cert_data) if cert_data else 0
        except:
            return 0
    
    def _calculate_certificate_validity(self, flow):
        """
        Calculate certificate validity period in days.
        
        Args:
            flow (dict): Flow data
            
        Returns:
            float: Certificate validity period in days
        """
        try:
            not_before = flow.get('not_valid_before', 0)
            not_after = flow.get('not_valid_after', 0)
            if not_before and not_after:
                return (not_after - not_before) / (24 * 3600)  # Convert to days
            return 0.0
        except:
            return 0.0
    
    def extract_features_from_csv(self, csv_file):
        """
        Extract features from a CSV file containing network traffic data.
        
        Args:
            csv_file (str): Path to CSV file
            
        Returns:
            pandas.DataFrame: DataFrame with extracted features
        """
        # Load data
        df = pd.read_csv(csv_file)
        
        # Extract features (simplified implementation)
        features_df = pd.DataFrame()
        
        # Basic flow features
        features_df['flow_duration'] = df.get('duration', 0)
        features_df['total_packets'] = df.get('orig_pkts', 0) + df.get('resp_pkts', 0)
        features_df['packet_rate'] = features_df['total_packets'] / (features_df['flow_duration'] + 1e-9)
        features_df['avg_packet_size'] = (df.get('orig_bytes', 0) + df.get('resp_bytes', 0)) / (features_df['total_packets'] + 1e-9)
        features_df['std_packet_size'] = 0  # Simplified
        features_df['total_bytes'] = df.get('orig_bytes', 0) + df.get('resp_bytes', 0)
        features_df['bytes_rate'] = features_df['total_bytes'] / (features_df['flow_duration'] + 1e-9)
        features_df['direction_ratio'] = df.get('orig_bytes', 0) / (df.get('resp_bytes', 0) + 1e-9)
        
        # TLS features
        features_df['tls_version'] = df.get('version', 'unknown')
        features_df['cipher_suite_count'] = 0  # Would need to parse cipher suites
        features_df['ja3_hash'] = df.get('ja3', '0').apply(lambda x: hash_string(x) if pd.notna(x) else '0')
        features_df['certificate_length'] = 0  # Would need certificate data
        features_df['certificate_validity_period'] = 0  # Would need certificate dates
        
        return features_df


def generate_sample_data(num_samples=1000):
    """
    Generate sample network traffic data for testing.
    
    Args:
        num_samples (int): Number of samples to generate
        
    Returns:
        pandas.DataFrame: DataFrame with sample data
    """
    np.random.seed(42)  # For reproducible results
    
    data = {
        'ts': np.random.uniform(1609459200, 1609545600, num_samples),  # Random timestamps
        'duration': np.random.exponential(5, num_samples),  # Flow durations
        'orig_bytes': np.random.lognormal(10, 2, num_samples).astype(int),  # Upload bytes
        'resp_bytes': np.random.lognormal(10, 2, num_samples).astype(int),  # Download bytes
        'orig_pkts': np.random.poisson(100, num_samples),  # Upload packets
        'resp_pkts': np.random.poisson(100, num_samples),  # Download packets
        'version': np.random.choice([1.2, 1.3, 3.0], num_samples),  # TLS versions as floats
        'ja3_hash': np.random.randint(0, 1000000, num_samples),  # JA3 hashes as integers
        'label': np.random.choice([0, 1], num_samples, p=[0.7, 0.3])  # 70% benign, 30% malicious
    }
    
    return pd.DataFrame(data)