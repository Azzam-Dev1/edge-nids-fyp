"""
Helper functions for the ML-based Network Intrusion Detection System.
"""
import os
import json
import logging
from datetime import datetime
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
import hashlib


def setup_logging(log_file='ids.log'):
    """
    Set up logging for the IDS system.
    
    Args:
        log_file (str): Path to the log file
        
    Returns:
        logging.Logger: Configured logger instance
    """
    # Create logs directory if it doesn't exist
    log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'logs')
    os.makedirs(log_dir, exist_ok=True)
    
    # Set up logger
    logger = logging.getLogger('ml_ids')
    logger.setLevel(logging.INFO)
    
    # Create file handler
    file_handler = logging.FileHandler(os.path.join(log_dir, log_file))
    file_handler.setLevel(logging.INFO)
    
    # Create console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    
    # Create formatter
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    file_handler.setFormatter(formatter)
    console_handler.setFormatter(formatter)
    
    # Add handlers to logger
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    
    return logger


def load_dataset(filepath):
    """
    Load dataset from CSV file.
    
    Args:
        filepath (str): Path to the CSV file
        
    Returns:
        pandas.DataFrame: Loaded dataset
    """
    try:
        # Try to load with pandas
        df = pd.read_csv(filepath)
        return df
    except Exception as e:
        raise ValueError(f"Error loading dataset from {filepath}: {str(e)}")


def save_model(model, filepath):
    """
    Save trained model to disk.
    
    Args:
        model: Trained model object
        filepath (str): Path to save the model
    """
    import joblib
    try:
        joblib.dump(model, filepath)
    except Exception as e:
        raise ValueError(f"Error saving model to {filepath}: {str(e)}")


def load_model(filepath):
    """
    Load trained model from disk.
    
    Args:
        filepath (str): Path to the saved model
        
    Returns:
        Loaded model object
    """
    import joblib
    try:
        model = joblib.load(filepath)
        return model
    except Exception as e:
        raise ValueError(f"Error loading model from {filepath}: {str(e)}")


def calculate_metrics(y_true, y_pred, y_pred_proba=None):
    """
    Calculate performance metrics for binary classification.
    
    Args:
        y_true (array-like): True labels
        y_pred (array-like): Predicted labels
        y_pred_proba (array-like, optional): Predicted probabilities
        
    Returns:
        dict: Dictionary containing all metrics
    """
    metrics = {
        'accuracy': accuracy_score(y_true, y_pred),
        'precision': precision_score(y_true, y_pred, zero_division=0),
        'recall': recall_score(y_true, y_pred, zero_division=0),
        'f1_score': f1_score(y_true, y_pred, zero_division=0)
    }
    
    if y_pred_proba is not None:
        try:
            metrics['roc_auc'] = roc_auc_score(y_true, y_pred_proba)
        except:
            metrics['roc_auc'] = None
    
    return metrics


def normalize_features(X_train, X_test=None):
    """
    Normalize features using StandardScaler.
    
    Args:
        X_train (array-like): Training features
        X_test (array-like, optional): Test features
        
    Returns:
        tuple: (normalized X_train, scaler, normalized X_test if provided)
    """
    scaler = StandardScaler()
    X_train_normalized = scaler.fit_transform(X_train)
    
    if X_test is not None:
        X_test_normalized = scaler.transform(X_test)
        return X_train_normalized, scaler, X_test_normalized
    
    return X_train_normalized, scaler


def hash_string(s):
    """
    Create MD5 hash of a string.
    
    Args:
        s (str): String to hash
        
    Returns:
        str: MD5 hash of the string
    """
    return hashlib.md5(s.encode()).hexdigest()


def timestamp_to_hour(timestamp):
    """
    Extract hour from timestamp.
    
    Args:
        timestamp: Timestamp object or string
        
    Returns:
        int: Hour of the day (0-23)
    """
    if isinstance(timestamp, str):
        try:
            dt = datetime.fromisoformat(timestamp)
        except:
            return 0
    else:
        dt = timestamp
    
    return dt.hour


def validate_feature_set(features_df, required_features):
    """
    Validate that the dataset contains all required features.
    
    Args:
        features_df (pandas.DataFrame): DataFrame with features
        required_features (list): List of required feature names
        
    Returns:
        bool: True if all features are present, False otherwise
    """
    missing_features = set(required_features) - set(features_df.columns)
    if missing_features:
        raise ValueError(f"Missing required features: {missing_features}")
    
    return True


def create_alert(message, severity='info', metadata=None):
    """
    Create a standardized alert format.
    
    Args:
        message (str): Alert message
        severity (str): Severity level (info, warning, critical)
        metadata (dict): Additional metadata
        
    Returns:
        dict: Formatted alert
    """
    alert = {
        'timestamp': datetime.now().isoformat(),
        'message': message,
        'severity': severity,
        'metadata': metadata or {}
    }
    
    return alert