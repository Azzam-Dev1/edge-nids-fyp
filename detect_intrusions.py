"""
Script to run real-time intrusion detection using trained models.
"""
import argparse
import os
import time
import json
from datetime import datetime
import pandas as pd
from ml_ids_system import MLIntrusionDetectionSystem
from utils.helpers import setup_logging
from feature_extractor.traffic_features import generate_sample_data


def main():
    # Set up argument parser
    parser = argparse.ArgumentParser(description='Run real-time intrusion detection')
    parser.add_argument('--model-dir', type=str, default='models/saved', help='Directory to load models from')
    parser.add_argument('--data-file', type=str, help='Path to data file for batch detection')
    parser.add_argument('--sample-data', action='store_true', help='Use sample data for detection')
    parser.add_argument('--sample-size', type=int, default=100, help='Number of sample records to generate')
    parser.add_argument('--continuous', action='store_true', help='Run in continuous detection mode')
    parser.add_argument('--delay', type=float, default=1.0, help='Delay between detections in continuous mode (seconds)')
    
    args = parser.parse_args()
    
    # Set up logging
    logger = setup_logging('detect_intrusions.log')
    logger.info("Starting intrusion detection system")
    
    try:
        # Initialize the IDS system
        ids = MLIntrusionDetectionSystem(model_dir=args.model_dir)
        
        # Load trained models
        logger.info("Loading trained models")
        ids.load_models()
        
        if args.continuous:
            # Continuous detection mode
            logger.info("Running in continuous detection mode")
            print("=== REAL-TIME INTRUSION DETECTION SYSTEM ===")
            print("Press Ctrl+C to stop")
            
            try:
                detection_count = 0
                malicious_count = 0
                
                while True:
                    # Generate or load sample data
                    if args.sample_data:
                        X, _ = ids.prepare_data(generate_sample=True, sample_size=1)
                    elif args.data_file:
                        # In a real implementation, this would read from a live data source
                        X, _ = ids.prepare_data(data_file=args.data_file)
                        if len(X) > detection_count:
                            X = X.iloc[[detection_count % len(X)]]  # Get one record
                        else:
                            X, _ = ids.prepare_data(generate_sample=True, sample_size=1)
                    else:
                        # Generate single sample
                        X, _ = ids.prepare_data(generate_sample=True, sample_size=1)
                    
                    # Detect intrusion
                    result = ids.detect_intrusion(X.values)
                    
                    # Display result
                    detection_count += 1
                    if result['is_malicious']:
                        malicious_count += 1
                        print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] ALERT: Malicious traffic detected "
                              f"(Confidence: {result['ensemble_probability']:.2%})")
                    else:
                        print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Benign traffic detected "
                              f"(Confidence: {(1-result['ensemble_probability']):.2%})")
                    
                    # Display statistics
                    if detection_count % 10 == 0:
                        malicious_rate = malicious_count / detection_count * 100
                        print(f"--- Statistics: {detection_count} detections, {malicious_count} malicious ({malicious_rate:.1f}%) ---")
                    
                    # Wait before next detection
                    time.sleep(args.delay)
                    
            except KeyboardInterrupt:
                logger.info("Continuous detection stopped by user")
                print("\nContinuous detection stopped")
                
        elif args.data_file or args.sample_data:
            # Batch detection mode
            logger.info("Running in batch detection mode")
            
            # Prepare data
            if args.data_file:
                logger.info(f"Loading data from {args.data_file}")
                X, y = ids.prepare_data(data_file=args.data_file)
            elif args.sample_data:
                logger.info(f"Generating sample data with {args.sample_size} samples")
                X, y = ids.prepare_data(generate_sample=True, sample_size=args.sample_size)
            else:
                raise ValueError("Either --data-file or --sample-data must be specified")
            
            # Detect intrusions for all samples
            print("=== BATCH INTRUSION DETECTION RESULTS ===")
            malicious_count = 0
            
            for idx, (_, row) in enumerate(X.iterrows()):
                result = ids.detect_intrusion([row.values])
                
                if result['is_malicious']:
                    malicious_count += 1
                    status = "MALICIOUS"
                else:
                    status = "BENIGN"
                
                print(f"Sample {idx+1:3d}: {status} (Confidence: {result['ensemble_probability']:.2%})")
                
                # If we have actual labels, show accuracy
                if y is not None and idx < len(y):
                    actual = "MALICIOUS" if y.iloc[idx] == 1 else "BENIGN"
                    correct = (result['is_malicious'] == bool(y.iloc[idx]))
                    print(f"          Actual: {actual} - {'✓' if correct else '✗'}")
            
            # Print summary
            total_samples = len(X)
            malicious_rate = malicious_count / total_samples * 100
            print(f"\n=== SUMMARY ===")
            print(f"Total samples: {total_samples}")
            print(f"Malicious detections: {malicious_count} ({malicious_rate:.1f}%)")
            
        else:
            logger.error("No data source specified")
            print("Error: Please specify either --data-file or --sample-data")
            return 1
            
        logger.info("Intrusion detection completed successfully")
        return 0
        
    except Exception as e:
        logger.error(f"Error during intrusion detection: {str(e)}")
        print(f"Error: {str(e)}")
        return 1


if __name__ == "__main__":
    exit(main())