#!/usr/bin/env python3
"""
Enhanced Zeek Log Feature Extractor with JA3/JA4 Fingerprinting

This script reads Zeek conn.log and ssl.log files, merges them on uid,
extracts JA3/JA4 fingerprints, encodes them numerically, and produces
a clean dataset for ML training.
"""

import os
import sys
import pandas as pd
import numpy as np
import joblib
from sklearn.preprocessing import LabelEncoder
from typing import Tuple, Optional
import logging

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zeek_integration.zeek_parser import ZeekLogParser

# Set up logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class EnhancedZeekFeatureExtractor:
    """
    Enhanced feature extractor that incorporates JA3/JA4 fingerprinting
    with the existing 31 statistical network features.
    """

    def __init__(self, zeek_log_dir: str = "zeek-logs", models_dir: str = "models/saved"):
        """
        Initialize the enhanced feature extractor.

        Args:
            zeek_log_dir (str): Directory containing Zeek log files
            models_dir (str): Directory to save encoders and models
        """
        self.zeek_log_dir = zeek_log_dir
        self.models_dir = models_dir
        self.parser = ZeekLogParser(zeek_log_dir)

        # Create models directory if it doesn't exist
        os.makedirs(models_dir, exist_ok=True)

        # Initialize encoders
        self.ja3_encoder = LabelEncoder()
        self.ja4_encoder = LabelEncoder()

    def extract_enhanced_features(self, conn_log_path: str = None, ssl_log_path: str = None) -> pd.DataFrame:
        """
        Extract enhanced features including JA3/JA4 fingerprints.

        Args:
            conn_log_path (str): Path to conn.log file (optional)
            ssl_log_path (str): Path to ssl.log file (optional)

        Returns:
            pd.DataFrame: Enhanced feature dataset with JA3/JA4 encoded as integers
        """
        logger.info("Starting enhanced feature extraction with JA3/JA4 fingerprinting...")

        # 1. Read conn.log for the 31 statistical features
        logger.info("Reading conn.log...")
        conn_df = self.parser.parse_conn_log(conn_log_path)

        if conn_df.empty:
            logger.error("No connection data found in conn.log")
            return pd.DataFrame()

        logger.info(f"Loaded {len(conn_df)} connection records")

        # 2. Read ssl.log for JA3/JA4 hashes
        logger.info("Reading ssl.log...")
        ssl_df = self.parser.parse_ssl_log(ssl_log_path)

        if ssl_df.empty:
            logger.warning("No SSL data found in ssl.log - JA3/JA4 will be set to 'no_ssl'")
            ssl_df = pd.DataFrame(columns=['uid', 'ja3', 'ja4'])

        logger.info(f"Loaded {len(ssl_df)} SSL records")

        # 3. Calculate derived features from conn.log (the original 31 features)
        logger.info("Calculating derived network features...")
        features_df = self.parser._calculate_derived_features(conn_df)

        # 4. Merge SSL data (JA3/JA4) with connection data on uid
        logger.info("Merging connection and SSL data...")
        if 'uid' in features_df.columns and not ssl_df.empty and 'uid' in ssl_df.columns:
            # Ensure JA3/JA4 columns exist in ssl_df, create them if missing
            if 'ja3' not in ssl_df.columns:
                logger.info("JA3 column not found in ssl.log - creating with 'no_ssl' values")
                ssl_df['ja3'] = 'no_ssl'
            if 'ja4' not in ssl_df.columns:
                logger.info("JA4 column not found in ssl.log - creating with 'no_ssl' values")
                ssl_df['ja4'] = 'no_ssl'

            # Select JA3/JA4 columns from SSL data
            ssl_subset = ssl_df[['uid', 'ja3', 'ja4']].drop_duplicates(subset=['uid'])
            features_df = pd.merge(features_df, ssl_subset, on='uid', how='left')
        else:
            # If no SSL data or no uid column, create empty JA3/JA4 columns
            features_df['ja3'] = 'no_ssl'
            features_df['ja4'] = 'no_ssl'

        # 5. Ensure JA3/JA4 columns exist in features_df (safety check)
        if 'ja3' not in features_df.columns:
            logger.info("JA3 column missing after merge - creating with 'no_ssl' values")
            features_df['ja3'] = 'no_ssl'
        if 'ja4' not in features_df.columns:
            logger.info("JA4 column missing after merge - creating with 'no_ssl' values")
            features_df['ja4'] = 'no_ssl'

        # 6. Fill missing JA3/JA4 values with "no_ssl"
        features_df['ja3'] = features_df['ja3'].fillna('no_ssl')
        features_df['ja4'] = features_df['ja4'].fillna('no_ssl')

        # Replace Zeek's "-" (missing value indicator) with "no_ssl"
        features_df['ja3'] = features_df['ja3'].replace('-', 'no_ssl')
        features_df['ja4'] = features_df['ja4'].replace('-', 'no_ssl')

        logger.info(f"JA3 unique values: {features_df['ja3'].nunique()}")
        logger.info(f"JA4 unique values: {features_df['ja4'].nunique()}")

        # 6. Encode JA3/JA4 strings as integers using LabelEncoder
        logger.info("Encoding JA3/JA4 fingerprints...")
        features_df['ja3_encoded'] = self.ja3_encoder.fit_transform(features_df['ja3'])
        features_df['ja4_encoded'] = self.ja4_encoder.fit_transform(features_df['ja4'])

        # 7. Save the fitted encoders for later use in live detection
        self._save_encoders()

        # 8. Select only the numerical features for ML (drop strings and uid)
        logger.info("Preparing final numerical dataset...")
        numerical_features = self._get_numerical_feature_columns(features_df)
        final_df = features_df[numerical_features].copy()

        # 9. Ensure all data is numerical and handle any remaining non-numeric values
        final_df = self._ensure_numerical_data(final_df)

        logger.info(f"Final dataset shape: {final_df.shape}")
        logger.info(f"Features: {list(final_df.columns)}")

        return final_df

    def _get_numerical_feature_columns(self, df: pd.DataFrame) -> list:
        """
        Get the list of numerical feature columns to keep for ML.
        This includes the original 31 statistical features plus encoded JA3/JA4.
        """
        # Original 31 statistical features
        base_features = [
            'duration', 'orig_bytes', 'resp_bytes', 'local_orig', 'local_resp',
            'missed_bytes', 'orig_pkts', 'orig_ip_bytes', 'resp_pkts', 'resp_ip_bytes',
            'tunnel_parents', 'ip_proto', 'tls_version_numeric', 'flow_duration',
            'total_packets', 'total_bytes', 'packet_rate', 'bytes_rate',
            'orig_bytes_rate', 'resp_bytes_rate', 'orig_pkts_rate', 'resp_pkts_rate',
            'byte_ratio', 'avg_packet_size', 'proto_code', 'conn_state_code',
            'flag_syn', 'flag_fin', 'flag_rst', 'flag_ack', 'flag_push'
        ]

        # Add encoded JA3/JA4 features
        fingerprint_features = ['ja3_encoded', 'ja4_encoded']

        # Only include features that actually exist in the dataframe
        available_features = [col for col in base_features + fingerprint_features if col in df.columns]

        return available_features

    def _ensure_numerical_data(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Ensure all data is numerical and handle any remaining non-numeric values.
        """
        for col in df.columns:
            if df[col].dtype == 'object':
                # Try to convert to numeric, replace non-convertible with 0
                df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)

            # Handle boolean columns (convert T/F to 1/0)
            if df[col].dtype == 'bool':
                df[col] = df[col].astype(int)

            # Replace any remaining non-finite values
            df[col] = df[col].replace([np.inf, -np.inf], 0).fillna(0)

        return df

    def _save_encoders(self):
        """
        Save the fitted JA3/JA4 encoders for use in live detection.
        """
        try:
            ja3_encoder_path = os.path.join(self.models_dir, 'ja3_encoder.pkl')
            ja4_encoder_path = os.path.join(self.models_dir, 'ja4_encoder.pkl')

            joblib.dump(self.ja3_encoder, ja3_encoder_path)
            joblib.dump(self.ja4_encoder, ja4_encoder_path)

            logger.info(f"JA3 encoder saved to: {ja3_encoder_path}")
            logger.info(f"JA4 encoder saved to: {ja4_encoder_path}")

            # Also save the encoder classes for reference
            encoder_info = {
                'ja3_classes': list(self.ja3_encoder.classes_),
                'ja4_classes': list(self.ja4_encoder.classes_),
                'ja3_class_count': len(self.ja3_encoder.classes_),
                'ja4_class_count': len(self.ja4_encoder.classes_)
            }

            info_path = os.path.join(self.models_dir, 'encoder_info.json')
            import json
            with open(info_path, 'w') as f:
                json.dump(encoder_info, f, indent=2)

            logger.info(f"Encoder info saved to: {info_path}")

        except Exception as e:
            logger.error(f"Error saving encoders: {str(e)}")
            raise

    def load_encoders(self) -> Tuple[LabelEncoder, LabelEncoder]:
        """
        Load previously saved JA3/JA4 encoders.

        Returns:
            Tuple[LabelEncoder, LabelEncoder]: JA3 and JA4 encoders
        """
        try:
            ja3_encoder_path = os.path.join(self.models_dir, 'ja3_encoder.pkl')
            ja4_encoder_path = os.path.join(self.models_dir, 'ja4_encoder.pkl')

            if not os.path.exists(ja3_encoder_path) or not os.path.exists(ja4_encoder_path):
                raise FileNotFoundError("Encoder files not found. Run feature extraction first.")

            self.ja3_encoder = joblib.load(ja3_encoder_path)
            self.ja4_encoder = joblib.load(ja4_encoder_path)

            logger.info("Encoders loaded successfully")
            return self.ja3_encoder, self.ja4_encoder

        except Exception as e:
            logger.error(f"Error loading encoders: {str(e)}")
            raise

    def process_zeek_logs_to_csv(self, output_file: str = "enhanced_network_features.csv",
                                conn_log_path: str = None, ssl_log_path: str = None):
        """
        Process Zeek logs and save enhanced features to CSV.

        Args:
            output_file (str): Output CSV filename
            conn_log_path (str): Path to conn.log file (optional)
            ssl_log_path (str): Path to ssl.log file (optional)
        """
        logger.info(f"Processing Zeek logs to CSV: {output_file}")

        # Extract enhanced features
        features_df = self.extract_enhanced_features(conn_log_path, ssl_log_path)

        if features_df.empty:
            logger.error("No features extracted. Check your Zeek log files.")
            return

        # Save to CSV
        features_df.to_csv(output_file, index=False)
        logger.info(f"Enhanced features saved to: {output_file}")
        logger.info(f"Dataset shape: {features_df.shape}")
        logger.info(f"Features: {list(features_df.columns)}")


def main():
    """
    Main function to demonstrate enhanced feature extraction.
    """
    import argparse

    parser = argparse.ArgumentParser(description='Extract enhanced network features with JA3/JA4 fingerprinting')
    parser.add_argument('--zeek-dir', type=str, default='zeek-logs',
                       help='Directory containing Zeek log files')
    parser.add_argument('--conn-log', type=str, help='Path to conn.log file')
    parser.add_argument('--ssl-log', type=str, help='Path to ssl.log file')
    parser.add_argument('--output', type=str, default='enhanced_network_features.csv',
                       help='Output CSV filename')
    parser.add_argument('--models-dir', type=str, default='models/saved',
                       help='Directory to save encoders')

    args = parser.parse_args()

    try:
        # Initialize extractor
        extractor = EnhancedZeekFeatureExtractor(
            zeek_log_dir=args.zeek_dir,
            models_dir=args.models_dir
        )

        # Process logs to CSV
        extractor.process_zeek_logs_to_csv(
            output_file=args.output,
            conn_log_path=args.conn_log,
            ssl_log_path=args.ssl_log
        )

        print(f"✅ Enhanced feature extraction completed!")
        print(f"✅ Features saved to: {args.output}")
        print(f"✅ JA3/JA4 encoders saved to: {args.models_dir}")

    except Exception as e:
        logger.error(f"Error in feature extraction: {str(e)}")
        raise


if __name__ == "__main__":
    main()