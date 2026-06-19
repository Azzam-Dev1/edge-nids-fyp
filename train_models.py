"""
Script to train machine learning models for the Network Intrusion Detection System.
"""
import argparse
import os
import pandas as pd
from sklearn.model_selection import train_test_split
from ml_ids_system import MLIntrusionDetectionSystem
from utils.helpers import setup_logging


def main():
    # Set up argument parser
    parser = argparse.ArgumentParser(description='Train ML models for Network Intrusion Detection')
    parser.add_argument('--data', type=str, help='Path to training data CSV file')
    parser.add_argument('--sample-size', type=int, default=10000, help='Sample size if generating data')
    parser.add_argument('--test-size', type=float, default=0.2, help='Test set size (0.0-1.0)')
    parser.add_argument('--tune', action='store_true', help='Perform hyperparameter tuning')
    parser.add_argument('--model-dir', type=str, default='models/saved', help='Directory to save models')
    
    args = parser.parse_args()
    
    # Set up logging
    logger = setup_logging('train_models.log')
    logger.info("Starting model training")
    
    try:
        # Initialize the IDS system
        ids = MLIntrusionDetectionSystem(model_dir=args.model_dir)
        
        # Prepare data
        if args.data:
            logger.info(f"Loading data from {args.data}")
            X, y = ids.prepare_data(data_file=args.data)
        else:
            logger.info(f"Generating sample data with {args.sample_size} samples")
            X, y = ids.prepare_data(generate_sample=True, sample_size=args.sample_size)
        
        # Split data
        logger.info(f"Splitting data with test size {args.test_size}")
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=args.test_size, random_state=42, stratify=y
        )
        
        # Train models
        logger.info("Training models")
        ids.train_models(X_train, y_train, hyperparameter_tuning=args.tune)
        
        # Evaluate models
        logger.info("Evaluating models")
        results = ids.evaluate_models(X_test, y_test)
        
        # Print results
        print("\n=== MODEL TRAINING RESULTS ===")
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
        logger.info("Saving models")
        ids.save_models()
        
        logger.info("Model training completed successfully")
        print(f"\nModels saved to {args.model_dir}")
        
    except Exception as e:
        logger.error(f"Error during training: {str(e)}")
        raise


if __name__ == "__main__":
    main()