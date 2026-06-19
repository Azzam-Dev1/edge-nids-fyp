#!/usr/bin/env python3
"""
Final Dataset Preparation Script

This script processes separate malware and benign Zeek logs to create
a properly labeled training dataset with JA3/JA4 fingerprinting features.
"""

import os
import sys
import pandas as pd
import numpy as np
import logging
from typing import Tuple

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from feature_extractor.zeek_to_csv import EnhancedZeekFeatureExtractor

# Set up logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


def process_dataset(extractor: EnhancedZeekFeatureExtractor,
                   conn_log_path: str,
                   ssl_log_path: str,
                   label_value: int,
                   dataset_name: str) -> pd.DataFrame:
    """
    Process a dataset (malware or benign) and add labels.

    Args:
        extractor: EnhancedZeekFeatureExtractor instance
        conn_log_path: Path to conn.log file
        ssl_log_path: Path to ssl.log file
        label_value: Label to assign (0 for benign, 1 for malicious)
        dataset_name: Name for logging purposes

    Returns:
        pd.DataFrame: Processed dataset with labels
    """
    logger.info(f"Processing {dataset_name} dataset...")

    # Check if files exist
    if not os.path.exists(conn_log_path):
        logger.error(f"Connection log not found: {conn_log_path}")
        return pd.DataFrame()

    if not os.path.exists(ssl_log_path):
        logger.warning(f"SSL log not found: {ssl_log_path} - will proceed without JA3/JA4")
        ssl_log_path = None

    # Extract enhanced features
    try:
        features_df = extractor.extract_enhanced_features(conn_log_path, ssl_log_path)

        if features_df.empty:
            logger.warning(f"No features extracted from {dataset_name} dataset")
            return pd.DataFrame()

        # Add label column
        features_df['label'] = label_value

        logger.info(f"✅ {dataset_name} dataset: {len(features_df)} samples labeled as {label_value}")
        return features_df

    except Exception as e:
        logger.error(f"Error processing {dataset_name} dataset: {str(e)}")
        return pd.DataFrame()


def prepare_final_dataset(malware_dir: str = "malware_pcaps",
                         benign_dir: str = "benign_pcaps",
                         dos_dir: str = "cic_dos_pcaps",
                         friday_dir: str = "cic_friday_pcaps",
                         output_file: str = "ultimate_fyp_dataset.csv",
                         models_dir: str = "models/saved") -> bool:
    """
    Prepare the ultimate training dataset by combining malware, benign, DoS, and Botnet/DDoS samples.

    Args:
        malware_dir: Directory containing NetSupport RAT Zeek logs
        benign_dir: Directory containing benign Zeek logs
        dos_dir: Directory containing CIC DoS attack Zeek logs
        friday_dir: Directory containing CIC Friday Botnet/DDoS attack Zeek logs
        output_file: Output CSV filename
        models_dir: Directory to save encoders

    Returns:
        bool: Success status
    """
    logger.info("Starting ultimate dataset preparation with four attack categories...")

    # Initialize enhanced extractor
    extractor = EnhancedZeekFeatureExtractor(models_dir=models_dir)

    # Define log file paths for all four datasets
    malware_conn = os.path.join(malware_dir, "conn.log")
    malware_ssl = os.path.join(malware_dir, "ssl.log")

    benign_conn = os.path.join(benign_dir, "conn.log")
    benign_ssl = os.path.join(benign_dir, "ssl.log")

    dos_conn = os.path.join(dos_dir, "conn.log")
    dos_ssl = os.path.join(dos_dir, "ssl.log")  # May not exist for DoS attacks

    friday_conn = os.path.join(friday_dir, "conn.log")
    friday_ssl = os.path.join(friday_dir, "ssl.log")  # May not exist for Botnet/DDoS attacks

    # Process NetSupport RAT malware dataset (label = 1)
    logger.info("=" * 60)
    malware_df = process_dataset(
        extractor=extractor,
        conn_log_path=malware_conn,
        ssl_log_path=malware_ssl,
        label_value=1,
        dataset_name="NETSUPPORT RAT MALWARE"
    )

    # Process benign dataset (label = 0)
    logger.info("=" * 60)
    benign_df = process_dataset(
        extractor=extractor,
        conn_log_path=benign_conn,
        ssl_log_path=benign_ssl,
        label_value=0,
        dataset_name="BENIGN WEB TRAFFIC"
    )

    # Process CIC DoS dataset (label = 1)
    logger.info("=" * 60)
    dos_df = process_dataset(
        extractor=extractor,
        conn_log_path=dos_conn,
        ssl_log_path=dos_ssl,  # Will be handled gracefully if missing
        label_value=1,
        dataset_name="CIC DOS ATTACKS"
    )

    # Process CIC Friday Botnet/DDoS dataset (label = 1)
    logger.info("=" * 60)
    friday_df = process_dataset(
        extractor=extractor,
        conn_log_path=friday_conn,
        ssl_log_path=friday_ssl,  # Will be handled gracefully if missing
        label_value=1,
        dataset_name="CIC FRIDAY BOTNET/DDOS"
    )

    # Validate datasets
    datasets = [
        ("NetSupport RAT", malware_df),
        ("Benign Traffic", benign_df),
        ("DoS Attacks", dos_df),
        ("Botnet/DDoS", friday_df)
    ]

    non_empty_datasets = [(name, df) for name, df in datasets if not df.empty]

    if len(non_empty_datasets) == 0:
        logger.error("All datasets are empty - cannot create training data")
        return False

    if len(non_empty_datasets) == 1:
        logger.error("Only one dataset available - need at least benign and malicious samples")
        return False

    # Check for benign samples
    has_benign = not benign_df.empty
    has_malicious = not malware_df.empty or not dos_df.empty or not friday_df.empty

    if not has_benign:
        logger.error("No benign samples - cannot train without negative class")
        return False

    if not has_malicious:
        logger.error("No malicious samples - cannot train without positive class")
        return False

    # Combine datasets
    logger.info("=" * 60)
    logger.info("Combining all four datasets...")

    try:
        # Collect all non-empty dataframes
        dataframes_to_combine = [df for name, df in non_empty_datasets]

        # Ensure all dataframes have the same columns
        all_columns = set()
        for df in dataframes_to_combine:
            all_columns.update(df.columns)
        all_columns = list(all_columns)

        # Align columns across all dataframes
        aligned_dataframes = []
        for i, (name, df) in enumerate(non_empty_datasets):
            logger.info(f"Aligning columns for {name} dataset...")

            # Add missing columns with appropriate defaults
            for col in all_columns:
                if col not in df.columns:
                    if col in ['ja3_encoded', 'ja4_encoded']:
                        df[col] = 0  # Default for missing fingerprint data
                    else:
                        df[col] = 0  # Default for other missing features

            # Reorder columns to match
            df_aligned = df[all_columns].copy()
            aligned_dataframes.append(df_aligned)

            logger.info(f"  {name}: {len(df_aligned)} samples with {len(df_aligned.columns)} features")

        # Concatenate all datasets
        final_df = pd.concat(aligned_dataframes, ignore_index=True)

        # Shuffle the combined dataset
        final_df = final_df.sample(frac=1, random_state=42).reset_index(drop=True)

        # Calculate comprehensive statistics
        total_samples = len(final_df)
        malicious_samples = (final_df['label'] == 1).sum()
        benign_samples = (final_df['label'] == 0).sum()

        # Break down malicious samples by type
        malware_count = len(malware_df) if not malware_df.empty else 0
        dos_count = len(dos_df) if not dos_df.empty else 0
        friday_count = len(friday_df) if not friday_df.empty else 0

        logger.info("=" * 60)
        logger.info("ULTIMATE DATASET STATISTICS")
        logger.info("=" * 60)
        logger.info(f"Total samples: {total_samples}")
        logger.info(f"")
        logger.info(f"MALICIOUS SAMPLES: {malicious_samples} ({malicious_samples/total_samples*100:.1f}%)")
        logger.info(f"  ├─ NetSupport RAT: {malware_count}")
        logger.info(f"  ├─ DoS Attacks: {dos_count}")
        logger.info(f"  └─ Botnet/DDoS: {friday_count}")
        logger.info(f"")
        logger.info(f"BENIGN SAMPLES: {benign_samples} ({benign_samples/total_samples*100:.1f}%)")
        logger.info(f"")
        logger.info(f"Features: {len(final_df.columns)-1} (excluding label)")

        # Check class balance
        balance_ratio = min(malicious_samples, benign_samples) / max(malicious_samples, benign_samples)
        logger.info(f"Class balance ratio: {balance_ratio:.3f} (1.0 = perfect balance)")

        if balance_ratio < 0.1:
            logger.warning("⚠️  Severe class imbalance detected - consider balancing techniques")
        elif balance_ratio < 0.3:
            logger.warning("⚠️  Moderate class imbalance detected")
        else:
            logger.info("✅ Reasonable class balance achieved")

        # Save to CSV
        final_df.to_csv(output_file, index=False)
        logger.info("=" * 60)
        logger.info(f"✅ Ultimate training dataset saved to: {output_file}")

        # Log feature breakdown for reference
        feature_columns = [col for col in final_df.columns if col != 'label']

        # Categorize features
        statistical_features = [col for col in feature_columns if col not in ['ja3_encoded', 'ja4_encoded']]
        fingerprint_features = [col for col in feature_columns if col in ['ja3_encoded', 'ja4_encoded']]

        logger.info(f"")
        logger.info(f"FEATURE BREAKDOWN:")
        logger.info(f"  Statistical features: {len(statistical_features)}")
        logger.info(f"  Fingerprint features: {len(fingerprint_features)}")
        logger.info(f"  Total features: {len(feature_columns)}")

        return True

    except Exception as e:
        logger.error(f"Error combining datasets: {str(e)}")
        return False


def main():
    """
    Main function for ultimate dataset preparation.
    """
    import argparse

    parser = argparse.ArgumentParser(description='Prepare ultimate training dataset from malware, benign, DoS, and Botnet/DDoS attack logs')
    parser.add_argument('--malware-dir', type=str, default='malware_pcaps',
                       help='Directory containing NetSupport RAT malware Zeek logs')
    parser.add_argument('--benign-dir', type=str, default='benign_pcaps',
                       help='Directory containing benign web traffic Zeek logs')
    parser.add_argument('--dos-dir', type=str, default='cic_dos_pcaps',
                       help='Directory containing CIC DoS attack Zeek logs')
    parser.add_argument('--friday-dir', type=str, default='cic_friday_pcaps',
                       help='Directory containing CIC Friday Botnet/DDoS attack Zeek logs')
    parser.add_argument('--output', type=str, default='ultimate_fyp_dataset.csv',
                       help='Output CSV filename')
    parser.add_argument('--models-dir', type=str, default='models/saved',
                       help='Directory to save JA3/JA4 encoders')

    args = parser.parse_args()

    print("🎯 Ultimate FYP Training Dataset Preparation")
    print("=" * 60)
    print("Combining four attack categories:")
    print("  1. NetSupport RAT Malware (Label: 1)")
    print("  2. Benign Web Traffic (Label: 0)")
    print("  3. CIC DoS Attacks (Label: 1)")
    print("  4. CIC Friday Botnet/DDoS (Label: 1)")
    print("=" * 60)

    try:
        success = prepare_final_dataset(
            malware_dir=args.malware_dir,
            benign_dir=args.benign_dir,
            dos_dir=args.dos_dir,
            friday_dir=args.friday_dir,
            output_file=args.output,
            models_dir=args.models_dir
        )

        if success:
            print("\n" + "=" * 60)
            print("✅ ULTIMATE DATASET PREPARATION COMPLETED!")
            print("=" * 60)
            print(f"✅ Training data ready: {args.output}")
            print("✅ JA3/JA4 encoders saved for live detection")
            print("✅ Multi-attack detection capability enabled")
            print("")
            print("DATASET INCLUDES:")
            print("  🦠 NetSupport RAT malware patterns")
            print("  🌐 Normal web browsing behavior")
            print("  💥 DoS attack signatures")
            print("  🤖 Botnet/DDoS attack patterns")
            print("")
            print("NEXT STEPS:")
            print(f"  1. Train models: python3 train_enhanced_models.py --data {args.output}")
            print("  2. Deploy detection: python3 enhanced_live_detection.py")
            print("  3. Update auto_run.py to use enhanced_live_detection.py")
            print("=" * 60)
        else:
            print("\n" + "=" * 60)
            print("❌ DATASET PREPARATION FAILED!")
            print("=" * 60)
            print("Check the logs above for details.")
            print("Common issues:")
            print("  - Missing conn.log files in directories")
            print("  - Empty or corrupted Zeek logs")
            print("  - Insufficient disk space")

    except Exception as e:
        logger.error(f"Fatal error in ultimate dataset preparation: {str(e)}")
        print(f"\n❌ Fatal error: {str(e)}")
        print("Please check the error logs and try again.")


if __name__ == "__main__":
    main()