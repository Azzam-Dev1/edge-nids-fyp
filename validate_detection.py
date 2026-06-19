#!/usr/bin/env python3
"""
Validate ML model detection accuracy with real network traffic data.

This script tests trained models with a holdout dataset, calculates precision, recall, F1-score,
generates confusion matrix, measures false positive rate, and tests detection latency.
"""

import os
import sys
import pandas as pd
import numpy as np
import time
import joblib
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import matplotlib.pyplot as plt
import seaborn as sns

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models.ml_models import RandomForestModel, XGBoostModel
from utils.helpers import calculate_metrics, normalize_features

def load_test_data(data_file='network_traffic_data.csv'):
    """
    Load test data for validation.
    
    Args:
        data_file (str): Path to the CSV file containing network traffic data
        
    Returns:
        tuple: (X_test, y_test, scaler, feature_names)
    """
    print("Loading test data for validation...")
    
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
    
    # Load scaler and feature names
    models_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'models', 'saved')
    scaler_path = os.path.join(models_dir, 'scaler.pkl')
    features_path = os.path.join(models_dir, 'feature_names.pkl')
    
    if not os.path.exists(scaler_path):
        print("Warning: Scaler not found, using default normalization")
        scaler = None
    else:
        scaler = joblib.load(scaler_path)
        print("Loaded feature scaler")
    
    if os.path.exists(features_path):
        feature_names = joblib.load(features_path)
        print(f"Loaded feature names: {len(feature_names)} features")
    else:
        feature_names = feature_columns
        print("Using default feature names")
    
    # Normalize features if scaler exists
    if scaler is not None:
        X_normalized = scaler.transform(X)
    else:
        X_normalized = X.values
    
    return X_normalized, y.values, scaler, feature_names

def load_trained_models():
    """
    Load trained Random Forest and XGBoost models.
    
    Returns:
        tuple: (rf_model, xgb_model)
    """
    print("Loading trained models...")
    
    models_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'models', 'saved')
    
    # Load Random Forest
    rf_path = os.path.join(models_dir, 'rf_model.pkl')
    rf_model = RandomForestModel()
    rf_model.load(rf_path)
    print("Loaded Random Forest model")
    
    # Load XGBoost
    xgb_path = os.path.join(models_dir, 'xgb_model.pkl')
    xgb_model = XGBoostModel()
    xgb_model.load(xgb_path)
    print("Loaded XGBoost model")
    
    return rf_model, xgb_model

def measure_detection_latency(model, X_test, num_samples=100):
    """
    Measure the detection latency of a model.
    
    Args:
        model: Trained model
        X_test: Test features
        num_samples: Number of samples to test
        
    Returns:
        float: Average latency in milliseconds
    """
    # Use a subset of test data for latency testing
    test_subset = X_test[:min(num_samples, len(X_test))]
    
    # Measure prediction time
    start_time = time.time()
    predictions = model.predict(test_subset)
    end_time = time.time()
    
    # Calculate average latency per prediction
    total_time = (end_time - start_time) * 1000  # Convert to milliseconds
    avg_latency = total_time / len(test_subset)
    
    return avg_latency

def validate_models(X_test, y_test, rf_model, xgb_model):
    """
    Validate models with comprehensive metrics.
    
    Args:
        X_test, y_test: Test data
        rf_model: Random Forest model
        xgb_model: XGBoost model
        
    Returns:
        dict: Validation results
    """
    print("\nValidating models with test data...")
    
    # Make predictions
    print("Making predictions with Random Forest...")
    rf_predictions = rf_model.predict(X_test)
    rf_probabilities = rf_model.predict_proba(X_test)[:, 1]  # Probability of malicious class
    
    print("Making predictions with XGBoost...")
    xgb_predictions = xgb_model.predict(X_test)
    xgb_probabilities = xgb_model.predict_proba(X_test)[:, 1]  # Probability of malicious class
    
    # Calculate metrics
    rf_metrics = calculate_metrics(y_test, rf_predictions, rf_probabilities)
    xgb_metrics = calculate_metrics(y_test, xgb_predictions, xgb_probabilities)
    
    # Add confusion matrices
    rf_metrics['confusion_matrix'] = confusion_matrix(y_test, rf_predictions).tolist()
    xgb_metrics['confusion_matrix'] = confusion_matrix(y_test, xgb_predictions).tolist()
    
    # Measure detection latency
    print("Measuring detection latency...")
    rf_latency = measure_detection_latency(rf_model, X_test)
    xgb_latency = measure_detection_latency(xgb_model, X_test)
    
    rf_metrics['avg_latency_ms'] = rf_latency
    xgb_metrics['avg_latency_ms'] = xgb_latency
    
    # Calculate false positive rate and false negative rate
    rf_cm = np.array(rf_metrics['confusion_matrix'])
    xgb_cm = np.array(xgb_metrics['confusion_matrix'])
    
    # FPR = FP / (FP + TN)
    rf_fpr = rf_cm[0, 1] / (rf_cm[0, 1] + rf_cm[0, 0]) if (rf_cm[0, 1] + rf_cm[0, 0]) > 0 else 0
    xgb_fpr = xgb_cm[0, 1] / (xgb_cm[0, 1] + xgb_cm[0, 0]) if (xgb_cm[0, 1] + xgb_cm[0, 0]) > 0 else 0
    
    # FNR = FN / (FN + TP)
    rf_fnr = rf_cm[1, 0] / (rf_cm[1, 0] + rf_cm[1, 1]) if (rf_cm[1, 0] + rf_cm[1, 1]) > 0 else 0
    xgb_fnr = xgb_cm[1, 0] / (xgb_cm[1, 0] + xgb_cm[1, 1]) if (xgb_cm[1, 0] + xgb_cm[1, 1]) > 0 else 0
    
    rf_metrics['false_positive_rate'] = rf_fpr
    rf_metrics['false_negative_rate'] = rf_fnr
    xgb_metrics['false_positive_rate'] = xgb_fpr
    xgb_metrics['false_negative_rate'] = xgb_fnr
    
    return {
        'random_forest': rf_metrics,
        'xgboost': xgb_metrics
    }

def generate_detailed_report(validation_results):
    """
    Generate a detailed validation report.
    
    Args:
        validation_results: Dictionary containing validation results
    """
    print("\n" + "="*70)
    print("DETAILED VALIDATION REPORT")
    print("="*70)
    
    rf_results = validation_results['random_forest']
    xgb_results = validation_results['xgboost']
    
    print("\nRandom Forest Results:")
    print(f"  Accuracy:              {rf_results['accuracy']:.4f}")
    print(f"  Precision:             {rf_results['precision']:.4f}")
    print(f"  Recall:                {rf_results['recall']:.4f}")
    print(f"  F1-Score:              {rf_results['f1_score']:.4f}")
    print(f"  ROC-AUC:               {rf_results['roc_auc']:.4f}")
    print(f"  False Positive Rate:   {rf_results['false_positive_rate']:.4f}")
    print(f"  False Negative Rate:   {rf_results['false_negative_rate']:.4f}")
    print(f"  Average Latency:       {rf_results['avg_latency_ms']:.2f} ms")
    if rf_results['avg_latency_ms'] < 100:
        print("  ⚡ Latency Requirement: ✅ PASSED (<100ms)")
    else:
        print("  ⚡ Latency Requirement: ❌ FAILED (>=100ms)")
    
    print("\nConfusion Matrix (RF):")
    rf_cm = np.array(rf_results['confusion_matrix'])
    print(f"  TN: {rf_cm[0,0]:6d}  FP: {rf_cm[0,1]:6d}")
    print(f"  FN: {rf_cm[1,0]:6d}  TP: {rf_cm[1,1]:6d}")
    
    print("\nXGBoost Results:")
    print(f"  Accuracy:              {xgb_results['accuracy']:.4f}")
    print(f"  Precision:             {xgb_results['precision']:.4f}")
    print(f"  Recall:                {xgb_results['recall']:.4f}")
    print(f"  F1-Score:              {xgb_results['f1_score']:.4f}")
    print(f"  ROC-AUC:               {xgb_results['roc_auc']:.4f}")
    print(f"  False Positive Rate:   {xgb_results['false_positive_rate']:.4f}")
    print(f"  False Negative Rate:   {xgb_results['false_negative_rate']:.4f}")
    print(f"  Average Latency:       {xgb_results['avg_latency_ms']:.2f} ms")
    if xgb_results['avg_latency_ms'] < 100:
        print("  ⚡ Latency Requirement: ✅ PASSED (<100ms)")
    else:
        print("  ⚡ Latency Requirement: ❌ FAILED (>=100ms)")
    
    print("\nConfusion Matrix (XGB):")
    xgb_cm = np.array(xgb_results['confusion_matrix'])
    print(f"  TN: {xgb_cm[0,0]:6d}  FP: {xgb_cm[0,1]:6d}")
    print(f"  FN: {xgb_cm[1,0]:6d}  TP: {xgb_cm[1,1]:6d}")
    
    # Performance comparison
    print("\nPerformance Comparison:")
    if rf_results['f1_score'] > xgb_results['f1_score']:
        print("  🏆 Best F1-Score: Random Forest")
    elif xgb_results['f1_score'] > rf_results['f1_score']:
        print("  🏆 Best F1-Score: XGBoost")
    else:
        print("  🏆 Best F1-Score: Tie")
    
    if rf_results['avg_latency_ms'] < xgb_results['avg_latency_ms']:
        print("  ⚡ Fastest Model: Random Forest")
    elif xgb_results['avg_latency_ms'] < rf_results['avg_latency_ms']:
        print("  ⚡ Fastest Model: XGBoost")
    else:
        print("  ⚡ Fastest Model: Tie")
    
    print("="*70)

def plot_confusion_matrices(validation_results):
    """
    Plot confusion matrices for both models.
    
    Args:
        validation_results: Dictionary containing validation results
    """
    try:
        rf_cm = np.array(validation_results['random_forest']['confusion_matrix'])
        xgb_cm = np.array(validation_results['xgboost']['confusion_matrix'])
        
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
        
        # Random Forest confusion matrix
        sns.heatmap(rf_cm, annot=True, fmt='d', cmap='Blues', 
                   xticklabels=['Benign', 'Malicious'], 
                   yticklabels=['Benign', 'Malicious'], ax=ax1)
        ax1.set_title('Random Forest Confusion Matrix')
        ax1.set_ylabel('True Label')
        ax1.set_xlabel('Predicted Label')
        
        # XGBoost confusion matrix
        sns.heatmap(xgb_cm, annot=True, fmt='d', cmap='Blues',
                   xticklabels=['Benign', 'Malicious'],
                   yticklabels=['Benign', 'Malicious'], ax=ax2)
        ax2.set_title('XGBoost Confusion Matrix')
        ax2.set_ylabel('True Label')
        ax2.set_xlabel('Predicted Label')
        
        plt.tight_layout()
        plt.savefig('confusion_matrices.png', dpi=300, bbox_inches='tight')
        print("\nConfusion matrices saved to 'confusion_matrices.png'")
        
    except Exception as e:
        print(f"Warning: Could not generate confusion matrix plots: {str(e)}")

def main():
    """
    Main function to validate detection accuracy.
    """
    print("ML Model Validation with Real Network Traffic Data")
    print("="*60)
    
    try:
        # Load test data
        X_test, y_test, scaler, feature_names = load_test_data()
        
        # Load trained models
        rf_model, xgb_model = load_trained_models()
        
        # Validate models
        validation_results = validate_models(X_test, y_test, rf_model, xgb_model)
        
        # Generate detailed report
        generate_detailed_report(validation_results)
        
        # Plot confusion matrices
        plot_confusion_matrices(validation_results)
        
        print("\n✅ Validation completed successfully!")
        print("✅ Precision, recall, F1-score calculated")
        print("✅ Confusion matrices generated")
        print("✅ False positive rate measured")
        print("✅ Detection latency tested")
        
    except Exception as e:
        print(f"❌ Error in validation: {str(e)}")
        raise

if __name__ == "__main__":
    main()