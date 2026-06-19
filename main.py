"""
Main entry point for the ML-based Network Intrusion Detection System.
"""
import argparse
import sys
from utils.helpers import setup_logging


def main():
    # Set up argument parser
    parser = argparse.ArgumentParser(description='ML-based Network Intrusion Detection System')
    parser.add_argument('command', choices=['train', 'evaluate', 'detect', 'test'], 
                        help='Command to execute')
    parser.add_argument('--data', type=str, help='Path to data file')
    parser.add_argument('--model-dir', type=str, default='models/saved', help='Directory for models')
    parser.add_argument('--sample-data', action='store_true', help='Use sample data')
    parser.add_argument('--sample-size', type=int, default=10000, help='Sample size for generation')
    parser.add_argument('--test-size', type=float, default=0.2, help='Test set size')
    parser.add_argument('--tune', action='store_true', help='Perform hyperparameter tuning')
    parser.add_argument('--continuous', action='store_true', help='Run continuous detection')
    parser.add_argument('--delay', type=float, default=1.0, help='Delay between detections')
    
    # Parse arguments
    args = parser.parse_args()
    
    # Set up logging
    logger = setup_logging('main.log')
    logger.info(f"Executing command: {args.command}")
    
    try:
        if args.command == 'train':
            # Import and run training
            from train_models import main as train_main
            sys.argv = [sys.argv[0]]  # Clear argv for the imported module
            if args.data:
                sys.argv.extend(['--data', args.data])
            if args.sample_data:
                sys.argv.append('--sample-data')
            sys.argv.extend(['--sample-size', str(args.sample_size)])
            sys.argv.extend(['--test-size', str(args.test_size)])
            sys.argv.extend(['--model-dir', args.model_dir])
            if args.tune:
                sys.argv.append('--tune')
            train_main()
            
        elif args.command == 'evaluate':
            # Import and run evaluation
            if not args.data:
                print("Error: --data argument required for evaluation")
                return 1
                
            from evaluate_models import main as evaluate_main
            sys.argv = [sys.argv[0], '--data', args.data, '--model-dir', args.model_dir]
            evaluate_main()
            
        elif args.command == 'detect':
            # Import and run detection
            from detect_intrusions import main as detect_main
            sys.argv = [sys.argv[0]]
            if args.model_dir:
                sys.argv.extend(['--model-dir', args.model_dir])
            if args.data:
                sys.argv.extend(['--data-file', args.data])
            if args.sample_data:
                sys.argv.append('--sample-data')
            if args.continuous:
                sys.argv.append('--continuous')
            sys.argv.extend(['--sample-size', str(args.sample_size)])
            sys.argv.extend(['--delay', str(args.delay)])
            detect_main()
            
        elif args.command == 'test':
            # Import and run sample test
            from detect_sample import test_training_and_detection
            test_training_and_detection()
            
        else:
            print(f"Unknown command: {args.command}")
            return 1
            
        logger.info(f"Command {args.command} completed successfully")
        return 0
        
    except Exception as e:
        logger.error(f"Error executing command {args.command}: {str(e)}")
        print(f"Error: {str(e)}")
        return 1


if __name__ == "__main__":
    exit(main())