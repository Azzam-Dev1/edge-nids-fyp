"""
Network Feature Extractor for ML-Based Intrusion Detection System

This module extracts real network metadata features from Zeek logs for ML analysis.
"""

import pandas as pd
import numpy as np
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import logging

# Set up logging
logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)


class NetworkFeatureExtractor:
    """
    Extracts network metadata features from Zeek logs for ML-based intrusion detection.
    """
    
    def __init__(self):
        """
        Initialize the network feature extractor.
        """
        # Define the complete feature set as per requirements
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
            'certificate_validity_period',
            'sni_length',
            'protocol',
            'service',
            'conn_state',
            'history',
            'orig_cc',
            'resp_cc',
            'missed_bytes',
            'local_orig',
            'local_resp'
        ]
    
    def extract_features_from_zeek_data(self, conn_df: pd.DataFrame, 
                                      ssl_df: pd.DataFrame = None,
                                      x509_df: pd.DataFrame = None) -> pd.DataFrame:
        """
        Extract comprehensive network features from Zeek log data.
        
        Args:
            conn_df (pd.DataFrame): Connection log data from conn.log
            ssl_df (pd.DataFrame): SSL log data from ssl.log (optional)
            x509_df (pd.DataFrame): X.509 log data from x509.log (optional)
            
        Returns:
            pd.DataFrame: DataFrame with extracted features
        """
        logger.info("Extracting network features from Zeek data...")
        
        if conn_df.empty:
            logger.warning("No connection data provided for feature extraction")
            return pd.DataFrame(columns=self.feature_names)
        
        # Start with connection data as base
        features_df = conn_df.copy()
        
        # Add SSL features if available
        if ssl_df is not None and not ssl_df.empty:
            logger.info("Merging SSL features...")
            features_df = self._merge_ssl_features(features_df, ssl_df)
        
        # Add X.509 features if available
        if x509_df is not None and not x509_df.empty:
            logger.info("Merging X.509 features...")
            features_df = self._merge_x509_features(features_df, x509_df)
        
        # Calculate all derived features
        logger.info("Calculating derived features...")
        features_df = self._calculate_all_features(features_df)
        
        # Select only the required features
        available_features = [f for f in self.feature_names if f in features_df.columns]
        features_df = features_df[available_features]
        
        logger.info(f"Feature extraction completed. Extracted {len(features_df)} records with {len(available_features)} features")
        return features_df
    
    def _merge_ssl_features(self, conn_df: pd.DataFrame, ssl_df: pd.DataFrame) -> pd.DataFrame:
        """
        Merge SSL features with connection data.
        
        Args:
            conn_df (pd.DataFrame): Connection data
            ssl_df (pd.DataFrame): SSL data
            
        Returns:
            pd.DataFrame: Merged DataFrame
        """
        try:
            # Select relevant SSL features
            ssl_features = ssl_df[['uid', 'version', 'cipher', 'ja3', 'server_name']].copy()
            
            # Rename columns to avoid conflicts
            ssl_features = ssl_features.rename(columns={
                'version': 'tls_version',
                'cipher': 'cipher_suite',
                'server_name': 'sni'
            })
            
            # Merge with connection data
            merged_df = pd.merge(conn_df, ssl_features, on='uid', how='left')
            
            return merged_df
            
        except Exception as e:
            logger.error(f"Error merging SSL features: {str(e)}")
            return conn_df
    
    def _merge_x509_features(self, conn_df: pd.DataFrame, x509_df: pd.DataFrame) -> pd.DataFrame:
        """
        Merge X.509 certificate features with connection data.
        
        Args:
            conn_df (pd.DataFrame): Connection data
            x509_df (pd.DataFrame): X.509 data
            
        Returns:
            pd.DataFrame: Merged DataFrame
        """
        try:
            # Group X.509 data by connection UID and calculate summary statistics
            x509_summary = x509_df.groupby('uid').agg({
                'certificate.not_valid_before': 'min',  # Earliest certificate start
                'certificate.not_valid_after': 'max',   # Latest certificate end
                'fingerprint': 'count'                  # Certificate chain length
            }).reset_index()
            
            # Calculate certificate validity period in days
            if 'certificate.not_valid_before' in x509_summary.columns and 'certificate.not_valid_after' in x509_summary.columns:
                x509_summary['cert_validity_days'] = (
                    pd.to_datetime(x509_summary['certificate.not_valid_after'], unit='s') - 
                    pd.to_datetime(x509_summary['certificate.not_valid_before'], unit='s')
                ).dt.days
            
            # Rename columns
            x509_summary = x509_summary.rename(columns={
                'fingerprint': 'certificate_length',
                'cert_validity_days': 'certificate_validity_period'
            })
            
            # Merge with connection data
            merged_df = pd.merge(conn_df, x509_summary[['uid', 'certificate_length', 'certificate_validity_period']], 
                               on='uid', how='left')
            
            return merged_df
            
        except Exception as e:
            logger.error(f"Error merging X.509 features: {str(e)}")
            return conn_df
    
    def _calculate_all_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Calculate all network features from raw Zeek data.
        
        Args:
            df (pd.DataFrame): Raw Zeek data
            
        Returns:
            pd.DataFrame: DataFrame with calculated features
        """
        # Flow duration in seconds
        if 'duration' in df.columns:
            df['flow_duration'] = pd.to_numeric(df['duration'], errors='coerce').fillna(0)
        
        # Total packets
        if 'orig_pkts' in df.columns and 'resp_pkts' in df.columns:
            df['orig_pkts'] = pd.to_numeric(df['orig_pkts'], errors='coerce').fillna(0)
            df['resp_pkts'] = pd.to_numeric(df['resp_pkts'], errors='coerce').fillna(0)
            df['total_packets'] = df['orig_pkts'] + df['resp_pkts']
        
        # Packet rate (packets per second)
        if 'total_packets' in df.columns and 'flow_duration' in df.columns:
            df['packet_rate'] = np.where(df['flow_duration'] > 0, 
                                       df['total_packets'] / df['flow_duration'], 0)
        
        # Average packet size
        if 'orig_bytes' in df.columns and 'resp_bytes' in df.columns and 'total_packets' in df.columns:
            df['orig_bytes'] = pd.to_numeric(df['orig_bytes'], errors='coerce').fillna(0)
            df['resp_bytes'] = pd.to_numeric(df['resp_bytes'], errors='coerce').fillna(0)
            df['total_bytes'] = df['orig_bytes'] + df['resp_bytes']
            df['avg_packet_size'] = np.where(df['total_packets'] > 0,
                                           df['total_bytes'] / df['total_packets'], 0)
        
        # Standard deviation of packet size (simplified estimation)
        if 'orig_bytes' in df.columns and 'orig_pkts' in df.columns and 'resp_bytes' in df.columns and 'resp_pkts' in df.columns:
            df['orig_avg_packet_size'] = np.where(df['orig_pkts'] > 0,
                                                df['orig_bytes'] / df['orig_pkts'], 0)
            df['resp_avg_packet_size'] = np.where(df['resp_pkts'] > 0,
                                                df['resp_bytes'] / df['resp_pkts'], 0)
            # Use the difference as a proxy for standard deviation
            df['std_packet_size'] = np.abs(df['orig_avg_packet_size'] - df['resp_avg_packet_size'])
        
        # Bytes rate
        if 'total_bytes' in df.columns and 'flow_duration' in df.columns:
            df['bytes_rate'] = np.where(df['flow_duration'] > 0,
                                      df['total_bytes'] / df['flow_duration'], 0)
        
        # Direction ratio (upload/download ratio)
        if 'orig_bytes' in df.columns and 'resp_bytes' in df.columns:
            df['direction_ratio'] = np.where(df['resp_bytes'] > 0,
                                           df['orig_bytes'] / df['resp_bytes'], 0)
        
        # TLS version processing
        if 'tls_version' in df.columns:
            # Convert TLS version strings to numeric values
            version_map = {
                'TLSv10': 1.0,
                'TLSv11': 1.1,
                'TLSv12': 1.2,
                'TLSv13': 1.3,
                'SSLv2': 2.0,
                'SSLv3': 3.0
            }
            df['tls_version'] = df['tls_version'].map(version_map).fillna(0)
        
        # Cipher suite count
        if 'cipher_suite' in df.columns:
            # Count non-null cipher suite entries
            df['cipher_suite_count'] = df['cipher_suite'].notna().astype(int)
        
        # JA3 hash processing
        if 'ja3' in df.columns:
            # Convert JA3 hashes to numeric representation
            df['ja3_hash'] = df['ja3'].apply(
                lambda x: hash(str(x)) % 1000000 if pd.notna(x) and x != '-' else 0
            )
        
        # Certificate length
        if 'certificate_length' in df.columns:
            df['certificate_length'] = pd.to_numeric(df['certificate_length'], errors='coerce').fillna(0)
        
        # Certificate validity period
        if 'certificate_validity_period' in df.columns:
            df['certificate_validity_period'] = pd.to_numeric(df['certificate_validity_period'], errors='coerce').fillna(0)
        
        # SNI length
        if 'sni' in df.columns:
            df['sni_length'] = df['sni'].astype(str).apply(
                lambda x: len(x) if x != 'nan' and x != '-' else 0
            )
        
        # Protocol information
        if 'proto' in df.columns:
            # Convert protocol to categorical encoding if needed
            df['protocol'] = df['proto']
        
        # Service information
        if 'service' in df.columns:
            # Keep service information as is
            pass
        
        # Connection state
        if 'conn_state' in df.columns:
            # Keep connection state as is
            pass
        
        # History
        if 'history' in df.columns:
            # Keep history as is
            pass
        
        # Origin country code
        if 'orig_cc' in df.columns:
            # Keep origin country code as is
            pass
        
        # Response country code
        if 'resp_cc' in df.columns:
            # Keep response country code as is
            pass
        
        # Missed bytes
        if 'missed_bytes' in df.columns:
            df['missed_bytes'] = pd.to_numeric(df['missed_bytes'], errors='coerce').fillna(0)
        
        # Local origin flag
        if 'local_orig' in df.columns:
            df['local_orig'] = df['local_orig'].map({'T': 1, 'F': 0}).fillna(0)
        
        # Local response flag
        if 'local_resp' in df.columns:
            df['local_resp'] = df['local_resp'].map({'T': 1, 'F': 0}).fillna(0)
        
        return df
    
    def prepare_features_for_ml(self, features_df: pd.DataFrame) -> pd.DataFrame:
        """
        Prepare features for machine learning by handling missing values and data types.
        
        Args:
            features_df (pd.DataFrame): Raw features
            
        Returns:
            pd.DataFrame: ML-ready features
        """
        if features_df.empty:
            return features_df
        
        # Make a copy to avoid modifying the original
        df = features_df.copy()
        
        # Handle missing values
        numeric_columns = df.select_dtypes(include=[np.number]).columns
        for col in numeric_columns:
            df[col] = df[col].fillna(0)
        
        # Convert boolean columns to numeric
        bool_columns = df.select_dtypes(include=['bool']).columns
        for col in bool_columns:
            df[col] = df[col].astype(int)
        
        # Handle categorical columns (convert to numeric encoding)
        categorical_columns = df.select_dtypes(include=['object']).columns
        for col in categorical_columns:
            if col in df.columns:  # Check if column still exists
                # For simplicity, we'll use hash encoding for categorical variables
                df[col] = df[col].apply(
                    lambda x: hash(str(x)) % 100000 if pd.notna(x) and str(x) != 'nan' and str(x) != '-' else 0
                )
        
        # Ensure all columns are numeric
        for col in df.columns:
            df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)
        
        return df
    
    def get_feature_info(self) -> Dict[str, str]:
        """
        Get information about the extracted features.
        
        Returns:
            Dict[str, str]: Feature descriptions
        """
        return {
            'flow_duration': 'Duration of the network flow in seconds',
            'total_packets': 'Total number of packets in both directions',
            'packet_rate': 'Packet rate (packets per second)',
            'avg_packet_size': 'Average packet size across the flow',
            'std_packet_size': 'Standard deviation of packet sizes',
            'total_bytes': 'Total bytes transferred in both directions',
            'bytes_rate': 'Byte transfer rate (bytes per second)',
            'direction_ratio': 'Ratio of upload to download bytes',
            'tls_version': 'TLS version used (numeric encoding)',
            'cipher_suite_count': 'Number of cipher suites offered',
            'ja3_hash': 'JA3 fingerprint hash (numeric representation)',
            'certificate_length': 'Length of certificate chain',
            'certificate_validity_period': 'Certificate validity period in days',
            'sni_length': 'Length of Server Name Indication',
            'protocol': 'Network protocol used',
            'service': 'Identified service',
            'conn_state': 'Connection state',
            'history': 'Connection history',
            'orig_cc': 'Origin country code',
            'resp_cc': 'Response country code',
            'missed_bytes': 'Number of bytes missed in capture',
            'local_orig': 'Whether origin is local (0/1)',
            'local_resp': 'Whether response is local (0/1)'
        }


def main():
    """
    Main function to demonstrate network feature extraction.
    """
    # Initialize extractor
    extractor = NetworkFeatureExtractor()
    
    # Show feature information
    feature_info = extractor.get_feature_info()
    print("Network Feature Information:")
    for feature, description in feature_info.items():
        print(f"  {feature}: {description}")
    
    print(f"\nTotal features: {len(feature_info)}")


if __name__ == "__main__":
    main()