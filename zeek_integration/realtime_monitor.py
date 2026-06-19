"""
Real-time Network Monitor for ML-Based Intrusion Detection System

This module implements live network traffic monitoring using Zeek and provides
real-time feature extraction and classification.
"""

import os
import time
import json
import threading
import queue
import subprocess
import logging
from datetime import datetime
from typing import Optional, Dict, Any
import pandas as pd

# Try to import inotify for Linux, fallback to polling for other systems
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False
    logging.warning("watchdog not available, using polling instead")

from zeek_integration.zeek_parser import ZeekLogParser
from ml_ids_system import MLIntrusionDetectionSystem

# Set up logging
logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)


class ZeekLogHandler:
    """
    Handler for Zeek log file changes using watchdog.
    """
    
    def __init__(self, monitor):
        """
        Initialize the log handler.
        
        Args:
            monitor (RealTimeNetworkMonitor): Parent monitor instance
        """
        self.monitor = monitor
    
    def on_modified(self, event):
        """
        Handle file modification events.
        
        Args:
            event: File system event
        """
        if not event.is_directory and event.src_path.endswith('.log'):
            logging.debug(f"Log file modified: {event.src_path}")
            self.monitor.process_log_update(event.src_path)


class RealTimeNetworkMonitor:
    """
    Real-time network traffic monitor using Zeek.
    """
    
    def __init__(self, interface: str = "eth0", zeek_log_dir: str = "/opt/zeek/logs/current"):
        """
        Initialize the real-time network monitor.
        
        Args:
            interface (str): Network interface to monitor
            zeek_log_dir (str): Path to Zeek logs directory
        """
        self.interface = interface
        self.zeek_log_dir = zeek_log_dir
        self.zeek_process = None
        self.log_parser = ZeekLogParser(zeek_log_dir)
        self.ids_system = None
        self.observer = None
        self.log_queue = queue.Queue()
        self.running = False
        self.detection_thread = None
        
        # Load trained ML models if available
        try:
            self.ids_system = MLIntrusionDetectionSystem()
            self.ids_system.load_models()
            logger.info("Loaded trained ML models for real-time detection")
        except Exception as e:
            logger.warning(f"Could not load ML models: {str(e)}")
            logger.info("Real-time monitor will run without ML detection")
    
    def start_zeek_capture(self) -> bool:
        """
        Start Zeek network capture on the specified interface.
        
        Returns:
            bool: True if successful, False otherwise
        """
        try:
            logger.info(f"Starting Zeek capture on interface: {self.interface}")
            
            # Command to start Zeek in background
            cmd = [
                "sudo", "/opt/zeek/bin/zeek",
                "-i", self.interface,
                "-C",  # Do not checksum packets
                "local"
            ]
            
            # Start Zeek process
            self.zeek_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self.zeek_log_dir
            )
            
            # Check if process started successfully
            time.sleep(2)
            if self.zeek_process.poll() is not None:
                # Process has terminated
                stdout, stderr = self.zeek_process.communicate()
                logger.error(f"Zeek failed to start: {stderr.decode()}")
                return False
            
            logger.info("Zeek capture started successfully")
            return True
            
        except Exception as e:
            logger.error(f"Error starting Zeek capture: {str(e)}")
            return False
    
    def stop_zeek_capture(self):
        """
        Stop Zeek network capture.
        """
        if self.zeek_process and self.zeek_process.poll() is None:
            logger.info("Stopping Zeek capture...")
            self.zeek_process.terminate()
            try:
                self.zeek_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.zeek_process.kill()
            logger.info("Zeek capture stopped")
    
    def start_log_monitoring(self):
        """
        Start monitoring Zeek log files for changes.
        """
        if WATCHDOG_AVAILABLE:
            # Use watchdog for efficient file monitoring
            logger.info("Starting watchdog-based log monitoring")
            self.observer = Observer()
            handler = ZeekLogHandler(self)
            self.observer.schedule(handler, self.zeek_log_dir, recursive=False)
            self.observer.start()
        else:
            # Use polling as fallback
            logger.info("Starting polling-based log monitoring")
            self._start_polling_monitor()
    
    def _start_polling_monitor(self):
        """
        Start polling-based log monitoring.
        """
        def poll_logs():
            last_modified = {}
            
            while self.running:
                try:
                    # Check all log files in directory
                    for filename in os.listdir(self.zeek_log_dir):
                        if filename.endswith('.log'):
                            filepath = os.path.join(self.zeek_log_dir, filename)
                            if os.path.isfile(filepath):
                                mtime = os.path.getmtime(filepath)
                                if filename not in last_modified or mtime > last_modified[filename]:
                                    last_modified[filename] = mtime
                                    logger.debug(f"Log file updated: {filename}")
                                    self.process_log_update(filepath)
                    
                    time.sleep(1)  # Check every second
                except Exception as e:
                    logger.error(f"Error in polling monitor: {str(e)}")
                    time.sleep(5)  # Wait longer on error
        
        # Start polling thread
        polling_thread = threading.Thread(target=poll_logs, daemon=True)
        polling_thread.start()
    
    def stop_log_monitoring(self):
        """
        Stop monitoring Zeek log files.
        """
        if self.observer:
            self.observer.stop()
            self.observer.join()
    
    def process_log_update(self, log_file_path: str):
        """
        Process updates to a Zeek log file.
        
        Args:
            log_file_path (str): Path to the updated log file
        """
        try:
            logger.debug(f"Processing log update: {log_file_path}")
            
            # Extract features from the updated log
            features = self.extract_features_from_log(log_file_path)
            
            if not features.empty:
                # Add to processing queue
                self.log_queue.put(features)
                
                # Process immediately if not running detection thread
                if not self.detection_thread or not self.detection_thread.is_alive():
                    self._process_features_batch()
            
        except Exception as e:
            logger.error(f"Error processing log update: {str(e)}")
    
    def extract_features_from_log(self, log_file_path: str) -> pd.DataFrame:
        """
        Extract features from a specific Zeek log file.
        
        Args:
            log_file_path (str): Path to the log file
            
        Returns:
            pd.DataFrame: Extracted features
        """
        filename = os.path.basename(log_file_path)
        
        if filename == 'conn.log':
            return self.log_parser.parse_conn_log(log_file_path)
        elif filename == 'ssl.log':
            return self.log_parser.parse_ssl_log(log_file_path)
        elif filename == 'x509.log':
            return self.log_parser.parse_x509_log(log_file_path)
        elif filename == 'files.log':
            return self.log_parser.parse_files_log(log_file_path)
        else:
            logger.debug(f"Unknown log file type: {filename}")
            return pd.DataFrame()
    
    def _process_features_batch(self):
        """
        Process a batch of features for intrusion detection.
        """
        features_batch = []
        
        # Collect all available features from queue
        while not self.log_queue.empty():
            try:
                features = self.log_queue.get_nowait()
                if not features.empty:
                    features_batch.append(features)
            except queue.Empty:
                break
        
        if not features_batch:
            return
        
        # Combine all features
        combined_features = pd.concat(features_batch, ignore_index=True)
        
        # Perform intrusion detection if models are loaded
        if self.ids_system and self.ids_system.is_trained:
            self._perform_intrusion_detection(combined_features)
        else:
            # Log basic statistics
            self._log_network_statistics(combined_features)
    
    def _perform_intrusion_detection(self, features_df: pd.DataFrame):
        """
        Perform intrusion detection on extracted features.
        
        Args:
            features_df (pd.DataFrame): Network features to analyze
        """
        try:
            logger.info(f"Analyzing {len(features_df)} network flows for intrusions...")
            
            # Process each flow individually for real-time detection
            for idx, row in features_df.iterrows():
                try:
                    # Convert row to feature vector (simplified)
                    # In a real implementation, this would involve proper feature engineering
                    feature_vector = row.values.reshape(1, -1)
                    
                    # Perform detection
                    result = self.ids_system.detect_intrusion(feature_vector)
                    
                    # Handle alerts
                    if result['is_malicious']:
                        self._handle_intrusion_alert(row, result)
                        
                except Exception as e:
                    logger.error(f"Error detecting intrusion for flow {idx}: {str(e)}")
                    
        except Exception as e:
            logger.error(f"Error in intrusion detection: {str(e)}")
    
    def _log_network_statistics(self, features_df: pd.DataFrame):
        """
        Log basic network statistics when ML models are not available.
        
        Args:
            features_df (pd.DataFrame): Network features to analyze
        """
        try:
            total_flows = len(features_df)
            if 'proto' in features_df.columns:
                protocol_counts = features_df['proto'].value_counts()
            else:
                protocol_counts = "Unknown"
            
            logger.info(f"Network Statistics - Flows: {total_flows}, Protocols: {protocol_counts}")
            
        except Exception as e:
            logger.error(f"Error logging network statistics: {str(e)}")
    
    def _handle_intrusion_alert(self, flow_data: pd.Series, detection_result: Dict[str, Any]):
        """
        Handle an intrusion detection alert.
        
        Args:
            flow_data (pd.Series): Network flow data that triggered the alert
            detection_result (Dict): Detection results from ML models
        """
        try:
            # Extract relevant flow information
            src_addr = flow_data.get('id.orig_h', 'Unknown')
            dst_addr = flow_data.get('id.resp_h', 'Unknown')
            proto = flow_data.get('proto', 'Unknown')
            confidence = detection_result['ensemble_probability']
            
            # Create alert message
            alert_msg = (
                f"INTRUSION DETECTED: Malicious traffic from {src_addr} to {dst_addr} "
                f"({proto} protocol) with {confidence:.1%} confidence"
            )
            
            # Log the alert
            logger.warning(alert_msg)
            
            # In a real implementation, this would:
            # 1. Send email/SMS notifications
            # 2. Integrate with firewall to block traffic
            # 3. Store alert in database
            # 4. Correlate with other security events
            
            # For now, just print to console
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{timestamp}] SECURITY ALERT: {alert_msg}")
            
        except Exception as e:
            logger.error(f"Error handling intrusion alert: {str(e)}")
    
    def start_monitoring(self) -> bool:
        """
        Start real-time network monitoring.
        
        Returns:
            bool: True if successful, False otherwise
        """
        try:
            logger.info("Starting real-time network monitoring...")
            
            # Start Zeek capture
            if not self.start_zeek_capture():
                return False
            
            # Start log monitoring
            self.running = True
            self.start_log_monitoring()
            
            # Start detection thread
            self.detection_thread = threading.Thread(target=self._detection_worker, daemon=True)
            self.detection_thread.start()
            
            logger.info("Real-time network monitoring started successfully")
            return True
            
        except Exception as e:
            logger.error(f"Error starting real-time monitoring: {str(e)}")
            self.stop_monitoring()
            return False
    
    def _detection_worker(self):
        """
        Worker thread for processing detection queue.
        """
        while self.running:
            try:
                self._process_features_batch()
                time.sleep(0.1)  # Small delay to prevent busy waiting
            except Exception as e:
                logger.error(f"Error in detection worker: {str(e)}")
                time.sleep(1)
    
    def stop_monitoring(self):
        """
        Stop real-time network monitoring.
        """
        logger.info("Stopping real-time network monitoring...")
        
        self.running = False
        
        # Stop Zeek capture
        self.stop_zeek_capture()
        
        # Stop log monitoring
        self.stop_log_monitoring()
        
        # Wait for detection thread to finish
        if self.detection_thread and self.detection_thread.is_alive():
            self.detection_thread.join(timeout=5)
        
        logger.info("Real-time network monitoring stopped")
    
    def run_continuous_monitoring(self):
        """
        Run continuous network monitoring until interrupted.
        """
        try:
            if not self.start_monitoring():
                logger.error("Failed to start monitoring")
                return
            
            logger.info("Continuous monitoring running. Press Ctrl+C to stop.")
            
            # Keep running until interrupted
            while self.running:
                time.sleep(1)
                
        except KeyboardInterrupt:
            logger.info("Received interrupt signal")
        except Exception as e:
            logger.error(f"Error in continuous monitoring: {str(e)}")
        finally:
            self.stop_monitoring()


def main():
    """
    Main function to demonstrate real-time network monitoring.
    """
    import argparse
    
    # Parse command line arguments
    parser = argparse.ArgumentParser(description='Real-time Network Monitor for ML-based IDS')
    parser.add_argument('--interface', '-i', default='eth0', help='Network interface to monitor')
    parser.add_argument('--log-dir', '-l', default='/opt/zeek/logs/current', 
                       help='Zeek log directory')
    parser.add_argument('--continuous', '-c', action='store_true', 
                       help='Run continuous monitoring')
    
    args = parser.parse_args()
    
    # Initialize monitor
    monitor = RealTimeNetworkMonitor(
        interface=args.interface,
        zeek_log_dir=args.log_dir
    )
    
    if args.continuous:
        # Run continuous monitoring
        monitor.run_continuous_monitoring()
    else:
        # Run single detection cycle
        if monitor.start_monitoring():
            logger.info("Monitoring started. Waiting for network activity...")
            time.sleep(30)  # Monitor for 30 seconds
            monitor.stop_monitoring()
        else:
            logger.error("Failed to start monitoring")


if __name__ == "__main__":
    main()