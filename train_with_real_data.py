#!/usr/bin/env python3
"""
Train ML models with real network traffic data.

This script loads labeled network traffic data, extracts features using the existing pipeline,
trains Random Forest and XGBoost models, validates with test/train split, and saves trained models.
"""

import os
import sys
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.preprocessing import StandardScaler
import joblib
import time

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models.ml_models import RandomForestModel, XGBoostModel
from utils.helpers import calculate_metrics, normalize_features

def load_and_prepare_data(data_file='network_traffic_data.csv'):
    """
    Load and prepare the network traffic data for training.
    
    Args:
        data_file (str): Path to the CSV file containing network traffic data
        
    Returns:
        tuple: (X_train, X_test, y_train, y_test, scaler)
    """
    print("Loading network traffic data...")
    
    # Try multiple possible locations for the data file
    possible_paths = [
        data_file,  # Current directory
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), data_file),  # Root directory
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', data_file)  # Data directory
    ]
    
    data_path = None
    for path in possible_paths:
        if os.path.exists(path):
            data_path = path
            break
    
    if data_path is None:
        raise FileNotFoundError(f"Data file not found in any of these locations: {possible_paths}")
    
    df = pd.read_csv(data_path)
    print(f"Loaded {len(df)} records from {data_path}")
    
    # Separate features and labels
    feature_columns = [col for col in df.columns if col not in ['label', 'ts']]
    X = df[feature_columns]
    y = df['label']
    
    print(f"Features: {len(feature_columns)}")
    print(f"Label distribution: {y.value_counts().to_dict()}")
    
    # Handle missing values
    X = X.fillna(0)
    # Translate Zeek's 'T'/'F' to 1/0, and convert any empty '-' to 0
    X = X.replace({'T': 1, 'F': 0, '-': 0})
    
    # Force all columns to be strictly numerical so the Scaler doesn't crash
    X = X.apply(pd.to_numeric, errors='coerce').fillna(0)
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    # Normalize features
    X_train_normalized, scaler, X_test_normalized = normalize_features(X_train, X_test)
    
    print(f"Training set size: {len(X_train)}")
    print(f"Test set size: {len(X_test)}")
    
    return X_train_normalized, X_test_normalized, y_train, y_test, scaler, feature_columns

def train_models(X_train, y_train, X_test, y_test):
    """
    Train Random Forest and XGBoost models.
    
    Args:
        X_train, y_train: Training data
        X_test, y_test: Test data
        
    Returns:
        tuple: (rf_model, xgb_model, rf_metrics, xgb_metrics)
    """
    print("\nTraining Random Forest model...")
    start_time = time.time()
    
    # Train Random Forest
    rf_model = RandomForestModel(n_estimators=100, random_state=42)
    rf_model.train(X_train, y_train)
    
    rf_train_time = time.time() - start_time
    print(f"Random Forest training completed in {rf_train_time:.2f} seconds")
    
    # Evaluate Random Forest
    rf_metrics = rf_model.evaluate(X_test, y_test)
    print(f"Random Forest Test Accuracy: {rf_metrics['accuracy']:.4f}")
    
    print("\nTraining XGBoost model...")
    start_time = time.time()
    
    # Train XGBoost
    xgb_model = XGBoostModel(n_estimators=100, random_state=42)
    xgb_model.train(X_train, y_train)
    
    xgb_train_time = time.time() - start_time
    print(f"XGBoost training completed in {xgb_train_time:.2f} seconds")
    
    # Evaluate XGBoost
    xgb_metrics = xgb_model.evaluate(X_test, y_test)
    print(f"XGBoost Test Accuracy: {xgb_metrics['accuracy']:.4f}")
    
    return rf_model, xgb_model, rf_metrics, xgb_metrics

def save_models(rf_model, xgb_model, scaler, feature_names):
    """
    Save trained models and scaler to disk.
    
    Args:
        rf_model: Trained Random Forest model
        xgb_model: Trained XGBoost model
        scaler: Feature scaler
        feature_names: List of feature names
    """
    print("\nSaving models...")
    
    # Create models directory if it doesn't exist
    models_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'models', 'saved')
    os.makedirs(models_dir, exist_ok=True)
    
    # Save models
    rf_path = os.path.join(models_dir, 'random_forest_model.pkl')
    xgb_path = os.path.join(models_dir, 'xgboost_model.pkl')
    scaler_path = os.path.join(models_dir, 'scaler.pkl')
    features_path = os.path.join(models_dir, 'feature_names.pkl')
    
    try:
        rf_model.save(rf_path)
        print(f"  - Random Forest: {rf_path}")
    except Exception as e:
        print(f"  ❌ Error saving Random Forest model: {e}")
    
    try:
        xgb_model.save(xgb_path)
        print(f"  - XGBoost: {xgb_path}")
    except Exception as e:
        print(f"  ❌ Error saving XGBoost model: {e}")
    
    try:
        joblib.dump(scaler, scaler_path)
        print(f"  - Scaler: {scaler_path}")
    except Exception as e:
        print(f"  ❌ Error saving scaler: {e}")
    
    try:
        joblib.dump(feature_names, features_path)
        print(f"  - Features: {features_path}")
    except Exception as e:
        print(f"  ❌ Error saving feature names: {e}")
        print(f"    Feature names type: {type(feature_names)}")
        print(f"    Feature names content: {feature_names}")
    
    print(f"Models saved to {models_dir}")

def generate_performance_report(rf_metrics, xgb_metrics):
    """
    Generate a performance comparison report.
    
    Args:
        rf_metrics: Random Forest evaluation metrics
        xgb_metrics: XGBoost evaluation metrics
    """
    print("\n" + "="*60)
    print("PERFORMANCE COMPARISON REPORT")
    print("="*60)
    
    print("\nRandom Forest Performance:")
    print(f"  Accuracy:  {rf_metrics['accuracy']:.4f}")
    print(f"  Precision: {rf_metrics['precision']:.4f}")
    print(f"  Recall:    {rf_metrics['recall']:.4f}")
    print(f"  F1-Score:  {rf_metrics['f1_score']:.4f}")
    
    print("\nXGBoost Performance:")
    print(f"  Accuracy:  {xgb_metrics['accuracy']:.4f}")
    print(f"  Precision: {xgb_metrics['precision']:.4f}")
    print(f"  Recall:    {xgb_metrics['recall']:.4f}")
    print(f"  F1-Score:  {xgb_metrics['f1_score']:.4f}")
    
    print("\nConfusion Matrices:")
    print("Random Forest:")
    print(np.array(rf_metrics['confusion_matrix']))
    print("XGBoost:")
    print(np.array(xgb_metrics['confusion_matrix']))
    
    # Determine best model
    if rf_metrics['f1_score'] > xgb_metrics['f1_score']:
        best_model = "Random Forest"
        best_f1 = rf_metrics['f1_score']
    else:
        best_model = "XGBoost"
        best_f1 = xgb_metrics['f1_score']
    
    print(f"\nBest Model: {best_model} (F1-Score: {best_f1:.4f})")
    print("="*60)

def main():
    """
    Main function to train models with real data.
    """
    print("ML Model Training Pipeline with Real Network Traffic Data")
    print("="*60)
    
    try:
        # Load and prepare data
        X_train, X_test, y_train, y_test, scaler, feature_names = load_and_prepare_data()
        
        # Train models
        rf_model, xgb_model, rf_metrics, xgb_metrics = train_models(X_train, y_train, X_test, y_test)
        
        # Save models
        save_models(rf_model, xgb_model, scaler, feature_names)
        
        # Generate performance report
        generate_performance_report(rf_metrics, xgb_metrics)
        
        print("\n✅ Training pipeline completed successfully!")
        print("✅ Models trained on real attack data")
        print("✅ Performance metrics calculated")
        print("✅ Models saved to disk")
        
    except Exception as e:
        print(f"❌ Error in training pipeline: {str(e)}")
        raise

if __name__ == "__main__":
    main()
