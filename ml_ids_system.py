"""
Main ML-based Network Intrusion Detection System module.
"""
import os
import time
import pandas as pd
import numpy as np
from datetime import datetime
import json
import logging
from utils.helpers import setup_logging, load_dataset, save_model, load_model, create_alert
from feature_extractor.traffic_features import TrafficFeatureExtractor, generate_sample_data
from feature_extractor.network_features import NetworkFeatureExtractor
from models.ml_models import RandomForestModel, XGBoostModel, compare_models
from utils.helpers import normalize_features


class MLIntrusionDetectionSystem:
    """
    Main class for the ML-based Network Intrusion Detection System.
    """
    
    def __init__(self, model_dir='models/saved'):
        """
        Initialize the IDS system.
        
        Args:
            model_dir (str): Directory to save/load models
        """
        self.logger = setup_logging('ml_ids.log')
        self.feature_extractor = TrafficFeatureExtractor()
        self.model_dir = model_dir
        self.random_forest_model = None
        self.xgboost_model = None
        self.is_trained = False
        
        # Create model directory if it doesn't exist
        os.makedirs(model_dir, exist_ok=True)
        
        self.logger.info("ML Intrusion Detection System initialized")
    
    def prepare_data(self, data_file=None, generate_sample=False, sample_size=10000):
        """
        Prepare data for training or testing.
        
        Args:
            data_file (str): Path to CSV data file
            generate_sample (bool): Whether to generate sample data
            sample_size (int): Number of samples to generate if generating sample data
            
        Returns:
            tuple: (features DataFrame, labels Series)
        """
        self.logger.info("Preparing data for training/testing")
        
        if generate_sample:
            self.logger.info(f"Generating sample data with {sample_size} samples")
            df = generate_sample_data(sample_size)
        elif data_file and os.path.exists(data_file):
            self.logger.info(f"Loading data from {data_file}")
            df = pd.read_csv(data_file)
        else:
            self.logger.error("No valid data source provided")
            raise ValueError("Either provide a data file or set generate_sample=True")
        
        # Separate features and labels
        if 'label' in df.columns:
            y = df['label']
            X = df.drop('label', axis=1)
        else:
            # If no label column, assume all are features
            X = df
            y = None
        
        self.logger.info(f"Data preparation complete. Shape: {X.shape}")
        return X, y
    
    def train_models(self, X_train, y_train, hyperparameter_tuning=False):
        """
        Train both Random Forest and XGBoost models.
        
        Args:
            X_train (array-like): Training features
            y_train (array-like): Training labels
            hyperparameter_tuning (bool): Whether to perform hyperparameter tuning
        """
        self.logger.info("Starting model training")
        
        # Normalize features
        X_train_normalized, self.scaler = normalize_features(X_train)
        
        # Train Random Forest
        self.logger.info("Training Random Forest model")
        start_time = time.time()
        self.random_forest_model = RandomForestModel()
        self.random_forest_model.train(X_train_normalized, y_train, hyperparameter_tuning)
        rf_time = time.time() - start_time
        self.logger.info(f"Random Forest training completed in {rf_time:.2f} seconds")
        
        # Train XGBoost
        self.logger.info("Training XGBoost model")
        start_time = time.time()
        self.xgboost_model = XGBoostModel()
        self.xgboost_model.train(X_train_normalized, y_train, hyperparameter_tuning)
        xgb_time = time.time() - start_time
        self.logger.info(f"XGBoost training completed in {xgb_time:.2f} seconds")
        
        self.is_trained = True
        self.logger.info("Model training completed")
    
    def evaluate_models(self, X_test, y_test):
        """
        Evaluate trained models.
        
        Args:
            X_test (array-like): Test features
            y_test (array-like): Test labels
            
        Returns:
            dict: Evaluation results
        """
        if not self.is_trained:
            raise ValueError("Models must be trained before evaluation")
        
        self.logger.info("Evaluating models")
        
        # Normalize test features
        X_test_normalized = self.scaler.transform(X_test)
        
        # Create model dictionary
        models = {
            'random_forest': self.random_forest_model,
            'xgboost': self.xgboost_model
        }
        
        # Compare models
        results = compare_models(models, X_test_normalized, y_test)
        
        self.logger.info("Model evaluation completed")
        return results
    
    def save_models(self):
        """
        Save trained models to disk.
        """
        if not self.is_trained:
            raise ValueError("Models must be trained before saving")
        
        self.logger.info("Saving models")
        
        # Save Random Forest model
        rf_path = os.path.join(self.model_dir, 'random_forest_model.pkl')
        self.random_forest_model.save(rf_path)
        
        # Save XGBoost model
        xgb_path = os.path.join(self.model_dir, 'xgboost_model.pkl')
        self.xgboost_model.save(xgb_path)
        
        # Save scaler
        scaler_path = os.path.join(self.model_dir, 'scaler.pkl')
        import joblib
        joblib.dump(self.scaler, scaler_path)
        
        self.logger.info("Models saved successfully")
    
    def load_models(self):
        """
        Load trained models from disk.
        """
        self.logger.info("Loading models")
        
        # Load Random Forest model
        rf_path = os.path.join(self.model_dir, 'random_forest_model.pkl')
        if os.path.exists(rf_path):
            self.random_forest_model = RandomForestModel()
            self.random_forest_model.load(rf_path)
        else:
            raise FileNotFoundError(f"Random Forest model not found at {rf_path}")
        
        # Load XGBoost model
        xgb_path = os.path.join(self.model_dir, 'xgboost_model.pkl')
        if os.path.exists(xgb_path):
            self.xgboost_model = XGBoostModel()
            self.xgboost_model.load(xgb_path)
        else:
            raise FileNotFoundError(f"XGBoost model not found at {xgb_path}")
        
        # Load scaler
        scaler_path = os.path.join(self.model_dir, 'scaler.pkl')
        if os.path.exists(scaler_path):
            import joblib
            self.scaler = joblib.load(scaler_path)
        else:
            raise FileNotFoundError(f"Scaler not found at {scaler_path}")
        
        self.is_trained = True
        self.logger.info("Models loaded successfully")
    
    def detect_intrusion(self, features):
        """
        Detect intrusion in network traffic.
        
        Args:
            features (array-like): Network traffic features
            
        Returns:
            dict: Detection results
        """
        if not self.is_trained:
            raise ValueError("Models must be trained before detection")
        
        # Normalize features
        features_normalized = self.scaler.transform(features)
        
        # Get predictions from both models
        rf_pred = self.random_forest_model.predict(features_normalized)
        rf_proba = self.random_forest_model.predict_proba(features_normalized)
        
        xgb_pred = self.xgboost_model.predict(features_normalized)
        xgb_proba = self.xgboost_model.predict_proba(features_normalized)
        
        # Ensemble prediction (simple majority vote)
        ensemble_pred = (rf_pred + xgb_pred) / 2
        ensemble_pred = np.where(ensemble_pred >= 0.5, 1, 0)
        
        # Ensemble probability (average)
        ensemble_proba = (rf_proba[:, 1] + xgb_proba[:, 1]) / 2
        
        # Create detection result
        result = {
            'timestamp': datetime.now().isoformat(),
            'random_forest_prediction': int(rf_pred[0]),
            'random_forest_probability': float(rf_proba[0, 1]),
            'xgboost_prediction': int(xgb_pred[0]),
            'xgboost_probability': float(xgb_proba[0, 1]),
            'ensemble_prediction': int(ensemble_pred[0]),
            'ensemble_probability': float(ensemble_proba[0]),
            'is_malicious': bool(ensemble_pred[0] == 1)
        }
        
        # Generate alert if malicious traffic detected
        if result['is_malicious']:
            confidence = result['ensemble_probability']
            severity = 'critical' if confidence > 0.8 else 'warning'
            alert = create_alert(
                message=f"Malicious network traffic detected with {confidence:.2%} confidence",
                severity=severity,
                metadata=result
            )
            self.logger.warning(f"INTRUSION ALERT: {alert}")
        
        return result
    
    def process_network_logs(self, log_data):
        """
        Process network logs and detect intrusions.
        
        Args:
            log_data (dict): Network log data
            
        Returns:
            list: List of detection results
        """
        self.logger.info("Processing network logs")
        
        # Extract features from logs
        features_df = self.feature_extractor.extract_features_from_logs(log_data)
        
        # Detect intrusions for each flow
        results = []
        for idx, row in features_df.iterrows():
            result = self.detect_intrusion([row.values])
            results.append(result)
        
        self.logger.info(f"Processed {len(results)} network flows")
        return results

    def process_zeek_logs(self, conn_df, ssl_df=None, x509_df=None):
        """
        Process Zeek logs and detect intrusions.
        
        Args:
            conn_df (pd.DataFrame): Connection log data
            ssl_df (pd.DataFrame): SSL log data (optional)
            x509_df (pd.DataFrame): X.509 log data (optional)
            
        Returns:
            list: List of detection results
        """
        self.logger.info("Processing Zeek logs")
        
        # Extract network features from Zeek data
        network_extractor = NetworkFeatureExtractor()
        features_df = network_extractor.extract_features_from_zeek_data(conn_df, ssl_df, x509_df)
        
        # Prepare features for ML
        features_df = network_extractor.prepare_features_for_ml(features_df)
        
        # Detect intrusions for each flow
        results = []
        for idx, row in features_df.iterrows():
            try:
                result = self.detect_intrusion([row.values])
                results.append(result)
            except Exception as e:
                self.logger.error(f"Error detecting intrusion for flow {idx}: {str(e)}")
                continue
        
        self.logger.info(f"Processed {len(results)} network flows from Zeek logs")
        return results


def main():
    """
    Main function to demonstrate the ML IDS system.
    """
    # Initialize the system
    ids = MLIntrusionDetectionSystem()
    
    # Generate sample data for training
    print("Generating sample training data...")
    X, y = ids.prepare_data(generate_sample=True, sample_size=5000)
    
    # Split data into train and test sets
    from sklearn.model_selection import train_test_split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    # Train models
    print("Training models...")
    ids.train_models(X_train, y_train, hyperparameter_tuning=False)
    
    # Evaluate models
    print("Evaluating models...")
    results = ids.evaluate_models(X_test, y_test)
    
    # Print results
    print("\n=== MODEL EVALUATION RESULTS ===")
    for model_name, metrics in results.items():
        print(f"\n{model_name.upper()}:")
        if 'error' in metrics:
            print(f"  Error: {metrics['error']}")
        else:
            print(f"  Accuracy: {metrics['accuracy']:.4f}")
            print(f"  Precision: {metrics['precision']:.4f}")
            print(f"  Recall: {metrics['recall']:.4f}")
            print(f"  F1-Score: {metrics['f1_score']:.4f}")
            if metrics['roc_auc']:
                print(f"  ROC-AUC: {metrics['roc_auc']:.4f}")
    
    # Save models
    print("\nSaving models...")
    ids.save_models()
    
    # Demonstrate intrusion detection
    print("\nDetecting intrusions in sample data...")
    sample_features = X_test.iloc[:5]  # Take first 5 samples
    for idx, (_, row) in enumerate(sample_features.iterrows()):
        result = ids.detect_intrusion([row.values])
        label = y_test.iloc[idx]
        print(f"Sample {idx+1}: Actual={label}, Predicted={result['ensemble_prediction']}, "
              f"Probability={result['ensemble_probability']:.4f}")


if __name__ == "__main__":
    main()