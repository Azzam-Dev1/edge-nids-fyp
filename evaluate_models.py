"""
Script to evaluate trained machine learning models for the Network Intrusion Detection System.
"""
import argparse
import os
import pandas as pd
from ml_ids_system import MLIntrusionDetectionSystem
from utils.helpers import setup_logging


def main():
    # Set up argument parser
    parser = argparse.ArgumentParser(description='Evaluate trained ML models for Network Intrusion Detection')
    parser.add_argument('--data', type=str, required=True, help='Path to evaluation data CSV file')
    parser.add_argument('--model-dir', type=str, default='models/saved', help='Directory to load models from')
    
    args = parser.parse_args()
    
    # Set up logging
    logger = setup_logging('evaluate_models.log')
    logger.info("Starting model evaluation")
    
    try:
        # Initialize the IDS system
        ids = MLIntrusionDetectionSystem(model_dir=args.model_dir)
        
        # Load trained models
        logger.info("Loading trained models")
        ids.load_models()
        
        # Prepare evaluation data
        logger.info(f"Loading evaluation data from {args.data}")
        X, y = ids.prepare_data(data_file=args.data)
        
        # Evaluate models
        logger.info("Evaluating models")
        results = ids.evaluate_models(X, y)
        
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
                
                # Print classification report
                if 'classification_report' in metrics:
                    print("  Classification Report:")
                    for class_label, class_metrics in metrics['classification_report'].items():
                        if isinstance(class_metrics, dict):
                            print(f"    {class_label}:")
                            for metric_name, value in class_metrics.items():
                                print(f"      {metric_name}: {value:.4f}")
        
        logger.info("Model evaluation completed successfully")
        
    except Exception as e:
        logger.error(f"Error during evaluation: {str(e)}")
        raise


if __name__ == "__main__":
    main()