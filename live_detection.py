#!/usr/bin/env python3
"""
Live network traffic detection using trained ML models.
FINAL FIXED VERSION: Bypasses stale config files and auto-aligns features.
"""

import os
import sys
import time
import json
import logging
from datetime import datetime
import pandas as pd
import joblib

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models.ml_models import RandomForestModel, XGBoostModel
from zeek_integration.zeek_parser import ZeekLogParser

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('live_detection.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

class LiveDetector:
    def __init__(self, zeek_log_dir="zeek-logs", models_dir="models/saved"):
        self.zeek_log_dir = zeek_log_dir
        self.models_dir = models_dir
        self.parser = ZeekLogParser(zeek_log_dir)
        self.rf_model = None
        self.xgb_model = None
        self.scaler = None
        self.running = False
        
        os.makedirs('alerts', exist_ok=True)
        
    def load_models(self):
        logger.info("Loading trained models...")
        try:
            # 1. Load Models
            self.rf_model = RandomForestModel()
            self.rf_model.load(os.path.join(self.models_dir, 'random_forest_model.pkl'))
            
            self.xgb_model = XGBoostModel()
            self.xgb_model.load(os.path.join(self.models_dir, 'xgboost_model.pkl'))
            
            # 2. Load Scaler (Optional)
            scaler_path = os.path.join(self.models_dir, 'scaler.pkl')
            if os.path.exists(scaler_path):
                self.scaler = joblib.load(scaler_path)
            
            logger.info("✅ Models loaded successfully.")
                
        except Exception as e:
            logger.error(f"Error loading models: {str(e)}")
            raise
    
    def process_new_connections(self):
        try:
# 1. Parse Raw Zeek Logs AND Extract all 31 Features
            features_df = self.parser.extract_network_features()
            if features_df.empty:
                return
            
            # We need the raw df for IP logging later, but we drop non-ML columns for X
            conn_df = features_df.copy()
            
            # Drop strings/identifiers so the ML model only sees the 31 math features
            columns_to_drop = ['ts', 'uid', 'id.orig_h', 'id.resp_h', 'id.orig_p', 'id.resp_p', 'proto', 'service', 'conn_state', 'history']
            X = features_df.drop(columns=[col for col in columns_to_drop if col in features_df.columns])
            
            # Ensure the order perfectly matches what the scaler expects
            if hasattr(self.scaler, 'feature_names_in_'):
                # Add any missing columns as 0 to prevent shape errors
                for col in self.scaler.feature_names_in_:
                    if col not in X.columns:
                        X[col] = 0
                X = X[self.scaler.feature_names_in_]            
            # 4. Normalize
            if self.scaler:
                try:
                    # Only transform if column counts match
                    if X.shape[1] == self.scaler.n_features_in_:
                        X_normalized = self.scaler.transform(X)
                    else:
                        X_normalized = X.values
                except:
                    X_normalized = X.values
            else:
                X_normalized = X.values
            
            # 5. Predict
            # We wrap in try/except to catch any shape mismatches gracefully
            try:
                rf_prob = self.rf_model.predict_proba(X_normalized)[:, 1]
                xgb_prob = self.xgb_model.predict_proba(X_normalized)[:, 1]
            except ValueError as ve:
                logger.error(f"Shape mismatch: {ve}. Skipping this batch.")
                return
            
            # 6. Alert Logic
            for i in range(len(features_df)):
                ensemble_prob = (rf_prob[i] + xgb_prob[i]) / 2
                
                # Threshold > 50%
                if ensemble_prob > 0.5:
                    src = conn_df.iloc[i].get('id.orig_h', 'Unknown')
                    dst = conn_df.iloc[i].get('id.resp_h', 'Unknown')
                    
                    self.log_detection(src, dst, ensemble_prob)
                    
        except Exception as e:
            if "empty" not in str(e): 
                logger.error(f"Error processing: {str(e)}")
    
    def log_detection(self, src_ip, dst_ip, prob):
        timestamp = datetime.now().isoformat()
        alert = {
            'timestamp': timestamp,
            'source_ip': src_ip,
            'destination_ip': dst_ip,
            'confidence': float(prob),
            'type': 'Malicious Traffic'
        }
        
        # Save to file for Dashboard
        fname = f"alerts/alert_{timestamp}.json"
        with open(fname, 'w') as f:
            json.dump(alert, f)
            
        print(f"\n🚨 [ALERT] Malicious Traffic detected! {src_ip} -> {dst_ip} (Confidence: {prob:.2%})")

    def start_monitoring(self):
        self.load_models()
        self.running = True
        logger.info("Starting real-time monitoring...")
        while self.running:
            try:
                self.process_new_connections()
                time.sleep(1)
            except KeyboardInterrupt:
                break
            except Exception:
                time.sleep(1)

if __name__ == "__main__":
    detector = LiveDetector()
    detector.start_monitoring()
