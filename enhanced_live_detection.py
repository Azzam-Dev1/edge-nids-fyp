#!/usr/bin/env python3
"""
Enhanced Live Network Traffic Detection with JA3/JA4 Fingerprinting

This script performs real-time intrusion detection using the enhanced ML models
that include JA3/JA4 fingerprinting features.
"""

import os
import sys
import time
import json
import logging
from datetime import datetime
import pandas as pd
import numpy as np
import joblib

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models.ml_models import RandomForestModel, XGBoostModel
from zeek_integration.zeek_parser import ZeekLogParser
from feature_extractor.zeek_to_csv import EnhancedZeekFeatureExtractor

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('enhanced_live_detection.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)
def update_acl_blocklist(malicious_ip, attack_type):
    """
    Simulates an IPS response by dynamically updating the Access Control List.
    """
    acl_file = "alerts/acl_blocklist.txt"
    
    # Check if the IP is already blocked to avoid spamming the list
    if os.path.exists(acl_file):
        with open(acl_file, "r") as f:
            if malicious_ip in f.read():
                return  # IP is already blocked, do nothing

    # If it's a new attacker, add them to the blocklist
    print(f"\n[!!!] ACTIVE THREAT ISOLATED [!!!]")
    print(f"Triggering IPS Response...")
    print(f"Adding {malicious_ip} to ACL Blocklist due to {attack_type} behavior.")
    print(f"Execute 'sudo iptables -A INPUT -s {malicious_ip} -j DROP' in production.\n")
    
    with open(acl_file, "a") as f:
        f.write(f"BLOCKED IP: {malicious_ip} | REASON: {attack_type}\n")

class EnhancedLiveDetector:
    """
    Enhanced live detector with JA3/JA4 fingerprinting capabilities.
    """

    def __init__(self, zeek_log_dir="zeek-logs", models_dir="models/saved"):
        self.zeek_log_dir = zeek_log_dir
        self.models_dir = models_dir
        self.parser = ZeekLogParser(zeek_log_dir)
        self.extractor = EnhancedZeekFeatureExtractor(zeek_log_dir, models_dir)

        # Model components
        self.rf_model = None
        self.xgb_model = None
        self.scaler = None
        self.ja3_encoder = None
        self.ja4_encoder = None
        self.feature_names = None
        self.running = False

        # Create alerts directory
        os.makedirs('alerts', exist_ok=True)

    def load_enhanced_models(self):
        """
        Load enhanced models and encoders.
        """
        logger.info("Loading enhanced models and encoders...")

        try:
            # Load ML models
            rf_path = os.path.join(self.models_dir, 'enhanced_random_forest_model.pkl')
            xgb_path = os.path.join(self.models_dir, 'enhanced_xgboost_model.pkl')

            if os.path.exists(rf_path):
                self.rf_model = RandomForestModel()
                self.rf_model.load(rf_path)
                logger.info("✅ Enhanced Random Forest model loaded")
            else:
                logger.warning(f"Enhanced RF model not found at {rf_path}, trying standard model")
                rf_path = os.path.join(self.models_dir, 'random_forest_model.pkl')
                if os.path.exists(rf_path):
                    self.rf_model = RandomForestModel()
                    self.rf_model.load(rf_path)
                    logger.info("✅ Standard Random Forest model loaded")

            if os.path.exists(xgb_path):
                self.xgb_model = XGBoostModel()
                self.xgb_model.load(xgb_path)
                logger.info("✅ Enhanced XGBoost model loaded")
            else:
                logger.warning(f"Enhanced XGB model not found at {xgb_path}, trying standard model")
                xgb_path = os.path.join(self.models_dir, 'xgboost_model.pkl')
                if os.path.exists(xgb_path):
                    self.xgb_model = XGBoostModel()
                    self.xgb_model.load(xgb_path)
                    logger.info("✅ Standard XGBoost model loaded")

            # Load scaler
            enhanced_scaler_path = os.path.join(self.models_dir, 'enhanced_scaler.pkl')
            standard_scaler_path = os.path.join(self.models_dir, 'scaler.pkl')

            if os.path.exists(enhanced_scaler_path):
                self.scaler = joblib.load(enhanced_scaler_path)
                logger.info("✅ Enhanced scaler loaded")
            elif os.path.exists(standard_scaler_path):
                self.scaler = joblib.load(standard_scaler_path)
                logger.info("✅ Standard scaler loaded")

            # Load JA3/JA4 encoders
            try:
                self.ja3_encoder, self.ja4_encoder = self.extractor.load_encoders()
                logger.info("✅ JA3/JA4 encoders loaded")
            except Exception as e:
                logger.warning(f"JA3/JA4 encoders not available: {e}")
                logger.info("Will operate without JA3/JA4 features")

            # Load feature names
            enhanced_features_path = os.path.join(self.models_dir, 'enhanced_feature_names.pkl')
            standard_features_path = os.path.join(self.models_dir, 'feature_names.pkl')

            if os.path.exists(enhanced_features_path):
                self.feature_names = joblib.load(enhanced_features_path)
                logger.info("✅ Enhanced feature names loaded")
            elif os.path.exists(standard_features_path):
                self.feature_names = joblib.load(standard_features_path)
                logger.info("✅ Standard feature names loaded")

            logger.info("Enhanced models loaded successfully")

        except Exception as e:
            logger.error(f"Error loading enhanced models: {str(e)}")
            raise

    def extract_enhanced_features_from_logs(self):
        """
        Extract enhanced features from current Zeek logs.
        """
        try:
            # Parse connection logs
            conn_df = self.parser.parse_conn_log()
            if conn_df.empty:
                return pd.DataFrame(), pd.DataFrame()
            # Parse SSL logs for JA3/JA4
            ssl_df = self.parser.parse_ssl_log()

            # Merge SSL data if available
            if not ssl_df.empty and 'uid' in conn_df.columns and 'uid' in ssl_df.columns:
                # Select JA3/JA4 columns if they exist
                ssl_cols = ['uid']
                if 'ja3' in ssl_df.columns:
                    ssl_cols.append('ja3')
                if 'ja4' in ssl_df.columns:
                    ssl_cols.append('ja4')

                ssl_subset = ssl_df[ssl_cols].drop_duplicates(subset=['uid'])
                features_df = pd.merge(conn_df, ssl_subset, on='uid', how='left')
            else:
                features_df = conn_df.copy()
                features_df['ja3'] = 'no_ssl'
                features_df['ja4'] = 'no_ssl'

            # Ensure JA3/JA4 columns exist after merge (safety check)
            if 'ja3' not in features_df.columns:
                features_df['ja3'] = 'no_ssl'
            if 'ja4' not in features_df.columns:
                features_df['ja4'] = 'no_ssl'

            # Fill missing JA3/JA4 values
            features_df['ja3'] = features_df['ja3'].fillna('no_ssl').replace('-', 'no_ssl')
            features_df['ja4'] = features_df['ja4'].fillna('no_ssl').replace('-', 'no_ssl')

            # Calculate derived features (the original 31 statistical features)
            features_df = self.parser._calculate_derived_features(features_df)

            # Encode JA3/JA4 if encoders are available
            if self.ja3_encoder is not None and self.ja4_encoder is not None:
                try:
                    # Handle unseen JA3/JA4 values
                    features_df['ja3_encoded'] = self._safe_encode(features_df['ja3'], self.ja3_encoder)
                    features_df['ja4_encoded'] = self._safe_encode(features_df['ja4'], self.ja4_encoder)
                except Exception as e:
                    logger.warning(f"Error encoding JA3/JA4: {e}")
                    features_df['ja3_encoded'] = 0
                    features_df['ja4_encoded'] = 0
            else:
                # If no encoders, set to 0 (representing 'no_ssl')
                features_df['ja3_encoded'] = 0
                features_df['ja4_encoded'] = 0

            # Select numerical features for ML
            numerical_features = self._get_ml_features(features_df)
            X = features_df[numerical_features].copy()

            # Ensure all data is numerical
            X = self._ensure_numerical_data(X)

            return X, features_df  # Return both ML features and full dataframe for logging

        except Exception as e:
            logger.error(f"Error extracting enhanced features: {str(e)}")
            return pd.DataFrame(), pd.DataFrame()

    def _safe_encode(self, series, encoder):
        """
        Safely encode strings, handling unseen values.
        """
        encoded = np.zeros(len(series))

        for i, value in enumerate(series):
            if value in encoder.classes_:
                encoded[i] = encoder.transform([value])[0]
            else:
                # For unseen values, use the encoding for 'no_ssl' if it exists, otherwise 0
                if 'no_ssl' in encoder.classes_:
                    encoded[i] = encoder.transform(['no_ssl'])[0]
                else:
                    encoded[i] = 0

        return encoded.astype(int)

    def _get_ml_features(self, df):
        """
        Get the list of features to use for ML prediction.
        """
        # Base 31 statistical features
        base_features = [
            'duration', 'orig_bytes', 'resp_bytes', 'local_orig', 'local_resp',
            'missed_bytes', 'orig_pkts', 'orig_ip_bytes', 'resp_pkts', 'resp_ip_bytes',
            'tunnel_parents', 'ip_proto', 'tls_version_numeric', 'flow_duration',
            'total_packets', 'total_bytes', 'packet_rate', 'bytes_rate',
            'orig_bytes_rate', 'resp_bytes_rate', 'orig_pkts_rate', 'resp_pkts_rate',
            'byte_ratio', 'avg_packet_size', 'proto_code', 'conn_state_code',
            'flag_syn', 'flag_fin', 'flag_rst', 'flag_ack', 'flag_push'
        ]

        # Add JA3/JA4 encoded features if available
        if 'ja3_encoded' in df.columns:
            base_features.append('ja3_encoded')
        if 'ja4_encoded' in df.columns:
            base_features.append('ja4_encoded')

        # Only return features that exist in the dataframe
        return [col for col in base_features if col in df.columns]

    def _ensure_numerical_data(self, df):
        """
        Ensure all data is numerical.
        """
        for col in df.columns:
            if df[col].dtype == 'object':
                df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)
            if df[col].dtype == 'bool':
                df[col] = df[col].astype(int)
            df[col] = df[col].replace([np.inf, -np.inf], 0).fillna(0)

        return df

    def detect_intrusions(self, X, conn_info_df):
        """
        Detect intrusions using enhanced models.
        """
        if X.empty or not self.rf_model or not self.xgb_model:
            return []

        results = []

        # Normalize features if scaler is available
        if self.scaler:
            try:
                # Align features with scaler expectations
                if hasattr(self.scaler, 'feature_names_in_'):
                    # Add missing columns as 0
                    for col in self.scaler.feature_names_in_:
                        if col not in X.columns:
                            X[col] = 0
                    X = X[self.scaler.feature_names_in_]

                if X.shape[1] == self.scaler.n_features_in_:
                    X_normalized = self.scaler.transform(X)
                else:
                    logger.warning(f"Feature count mismatch: got {X.shape[1]}, expected {self.scaler.n_features_in_}")
                    X_normalized = X.values
            except Exception as e:
                logger.warning(f"Error normalizing features: {e}")
                X_normalized = X.values
        else:
            X_normalized = X.values

        # Get predictions from both models
        for idx, row in enumerate(X_normalized):
            try:
                row_reshaped = row.reshape(1, -1)

                # Random Forest predictions
                rf_pred = self.rf_model.predict(row_reshaped)[0]
                rf_proba = self.rf_model.predict_proba(row_reshaped)[0, 1]

                # XGBoost predictions
                xgb_pred = self.xgb_model.predict(row_reshaped)[0]
                xgb_proba = self.xgb_model.predict_proba(row_reshaped)[0, 1]

                # Ensemble prediction
                ensemble_proba = (rf_proba + xgb_proba) / 2
                ensemble_pred = 1 if ensemble_proba >= 0.5 else 0

                # Get connection info for this row
                conn_info = conn_info_df.iloc[idx] if idx < len(conn_info_df) else {}
                src_ip = str(conn_info.get('id.orig_h', ''))
                dst_ip = str(conn_info.get('id.resp_h', ''))
                if src_ip.startswith('fe80') or dst_ip.startswith('ff02'):
                    continue  # Skip ML prediction for this benign packet
                result = {
                    'timestamp': datetime.now().isoformat(),
                    'connection_uid': conn_info.get('uid', 'unknown'),
                    'src_ip': conn_info.get('id.orig_h', 'unknown'),
                    'dst_ip': conn_info.get('id.resp_h', 'unknown'),
                    'src_port': conn_info.get('id.orig_p', 'unknown'),
                    'dst_port': conn_info.get('id.resp_p', 'unknown'),
                    'protocol': conn_info.get('proto', 'unknown'),
                    'ja3_hash': conn_info.get('ja3', 'no_ssl'),
                    'ja4_hash': conn_info.get('ja4', 'no_ssl'),
                    'random_forest_prediction': int(rf_pred),
                    'random_forest_probability': float(rf_proba),
                    'xgboost_prediction': int(xgb_pred),
                    'xgboost_probability': float(xgb_proba),
                    'ensemble_prediction': int(ensemble_pred),
                    'ensemble_probability': float(ensemble_proba),
                    'is_malicious': bool(ensemble_pred == 1)
                }

                results.append(result)

                # Generate alert if malicious
                if result['is_malicious']:
                    self._generate_alert(result)

            except Exception as e:
                logger.error(f"Error processing connection {idx}: {str(e)}")
                continue

        return results

    def _generate_alert(self, result):
        """
        Generate and log security alert.
        """
        confidence = result['ensemble_probability']
        severity = 'CRITICAL' if confidence > 0.8 else 'WARNING'

        alert_msg = (
            f"🚨 {severity} INTRUSION DETECTED 🚨\n"
            f"Time: {result['timestamp']}\n"
            f"Source: {result['src_ip']}:{result['src_port']}\n"
            f"Destination: {result['dst_ip']}:{result['dst_port']}\n"
            f"Protocol: {result['protocol']}\n"
            f"JA3: {result['ja3_hash']}\n"
            f"JA4: {result['ja4_hash']}\n"
            f"Confidence: {confidence:.2%}\n"
            f"Models: RF={result['random_forest_probability']:.3f}, "
            f"XGB={result['xgboost_probability']:.3f}"
        )

        logger.warning(alert_msg)

        # Create properly formatted alert JSON for dashboard
        dashboard_alert = {
            'timestamp': result['timestamp'],
            'source_ip': result['src_ip'],
            'destination_ip': result['dst_ip'],
            'destination_port': result['dst_port'],
            'protocol': result['protocol'],
            'confidence': float(confidence),  # Use ensemble average, not just RF
            'type': 'Malicious Traffic',
            'ja3_hash': result['ja3_hash'],
            'ja4_hash': result['ja4_hash'],
            'random_forest_probability': result['random_forest_probability'],
            'xgboost_probability': result['xgboost_probability'],
            'ensemble_prediction': result['ensemble_prediction']
        }

        # Save alert to file
        alert_file = f"alerts/alert_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(alert_file, 'w') as f:
            json.dump(dashboard_alert, f, indent=2)
        update_acl_blocklist(result['src_ip'], dashboard_alert['type'])    	


    def start_monitoring(self, interval=5):
        """
        Start continuous monitoring.
        """
        logger.info(f"Starting enhanced live monitoring (interval: {interval}s)")
        self.running = True

        try:
            while self.running:
                # Extract features from current logs
                X, conn_df = self.extract_enhanced_features_from_logs()

                if not X.empty:
                    # Detect intrusions
                    results = self.detect_intrusions(X, conn_df)

                    if results:
                        malicious_count = sum(1 for r in results if r['is_malicious'])
                        logger.info(f"Processed {len(results)} connections, {malicious_count} flagged as malicious")

                time.sleep(interval)

        except KeyboardInterrupt:
            logger.info("Monitoring stopped by user")
        except Exception as e:
            logger.error(f"Error in monitoring loop: {str(e)}")
        finally:
            self.running = False

    def stop_monitoring(self):
        """
        Stop monitoring.
        """
        self.running = False
        logger.info("Monitoring stopped")


def main():
    """
    Main function for enhanced live detection.
    """
    import argparse

    parser = argparse.ArgumentParser(description='Enhanced live intrusion detection with JA3/JA4')
    parser.add_argument('--zeek-dir', type=str, default='zeek-logs',
                       help='Directory containing Zeek log files')
    parser.add_argument('--models-dir', type=str, default='models/saved',
                       help='Directory containing trained models')
    parser.add_argument('--interval', type=int, default=5,
                       help='Monitoring interval in seconds')

    args = parser.parse_args()

    try:
        # Initialize enhanced detector
        detector = EnhancedLiveDetector(
            zeek_log_dir=args.zeek_dir,
            models_dir=args.models_dir
        )

        # Load models and encoders
        detector.load_enhanced_models()

        # Start monitoring
        print("🔍 Enhanced Live Intrusion Detection Started")
        print("Features: 31 statistical + JA3/JA4 fingerprinting")
        print("Press Ctrl+C to stop...")

        detector.start_monitoring(interval=args.interval)

    except Exception as e:
        logger.error(f"Error in enhanced live detection: {str(e)}")
        raise


if __name__ == "__main__":
    main()
