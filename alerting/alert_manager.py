"""
Alert Manager for ML-Based Network Intrusion Detection System

This module implements real-time alerting with multi-channel delivery,
alert correlation, deduplication, and incident response workflows.
"""

import json
import smtplib
import logging
import threading
import time
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, List, Optional, Any
import requests
import sqlite3
from dataclasses import dataclass, asdict
from enum import Enum

# Set up logging
logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)


class AlertSeverity(Enum):
    """Alert severity levels."""
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"
    EMERGENCY = "emergency"


class AlertType(Enum):
    """Types of security alerts."""
    MALICIOUS_TRAFFIC = "malicious_traffic"
    ANOMALOUS_BEHAVIOR = "anomalous_behavior"
    MODEL_DEGRADATION = "model_degradation"
    SYSTEM_HEALTH = "system_health"
    TLS_FINGERPRINT = "tls_fingerprint"
    CONNECTION_FLOOD = "connection_flood"


@dataclass
class SecurityAlert:
    """Security alert data structure."""
    timestamp: datetime
    alert_type: AlertType
    severity: AlertSeverity
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: str
    protocol: str
    confidence: float
    message: str
    details: Dict[str, Any]
    alert_id: str = None
    acknowledged: bool = False
    resolved: bool = False


class AlertManager:
    """
    Manages security alerts for the ML-based IDS.
    """
    
    def __init__(self, config_file: str = "alerting/config.json"):
        """
        Initialize the alert manager.
        
        Args:
            config_file (str): Path to configuration file
        """
        self.config = self._load_config(config_file)
        self.alerts_db = self._initialize_database()
        self.alert_cache = {}  # For deduplication
        self.correlation_window = timedelta(minutes=5)
        
        # Alert delivery channels
        self.email_enabled = self.config.get("email", {}).get("enabled", False)
        self.sms_enabled = self.config.get("sms", {}).get("enabled", False)
        self.webhook_enabled = self.config.get("webhook", {}).get("enabled", False)
        self.syslog_enabled = self.config.get("syslog", {}).get("enabled", False)
        
        # Start alert processing thread
        self.running = True
        self.alert_queue = []
        self.alert_lock = threading.Lock()
        self.processing_thread = threading.Thread(target=self._process_alerts, daemon=True)
        self.processing_thread.start()
    
    def _load_config(self, config_file: str) -> Dict:
        """
        Load alerting configuration.
        
        Args:
            config_file (str): Path to configuration file
            
        Returns:
            Dict: Configuration dictionary
        """
        try:
            with open(config_file, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            logger.warning(f"Configuration file {config_file} not found, using defaults")
            return self._get_default_config()
        except Exception as e:
            logger.error(f"Error loading configuration: {str(e)}")
            return self._get_default_config()
    
    def _get_default_config(self) -> Dict:
        """
        Get default alerting configuration.
        
        Returns:
            Dict: Default configuration
        """
        return {
            "email": {
                "enabled": False,
                "smtp_server": "localhost",
                "smtp_port": 587,
                "username": "",
                "password": "",
                "from_address": "ids@localhost",
                "to_addresses": ["admin@localhost"]
            },
            "sms": {
                "enabled": False,
                "api_url": "",
                "api_key": "",
                "from_number": "",
                "to_numbers": []
            },
            "webhook": {
                "enabled": False,
                "url": "",
                "method": "POST",
                "headers": {}
            },
            "syslog": {
                "enabled": True,
                "server": "localhost",
                "port": 514
            },
            "thresholds": {
                "malicious_confidence": 0.8,
                "warning_confidence": 0.6,
                "alert_cooldown": 300  # seconds
            }
        }
    
    def _initialize_database(self) -> sqlite3.Connection:
        """
        Initialize the alerts database.
        
        Returns:
            sqlite3.Connection: Database connection
        """
        try:
            conn = sqlite3.connect("alerts.db", check_same_thread=False)
            cursor = conn.cursor()
            
            # Create alerts table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    alert_type TEXT,
                    severity TEXT,
                    source_ip TEXT,
                    destination_ip TEXT,
                    source_port INTEGER,
                    destination_port TEXT,
                    protocol TEXT,
                    confidence REAL,
                    message TEXT,
                    details TEXT,
                    alert_id TEXT UNIQUE,
                    acknowledged BOOLEAN DEFAULT FALSE,
                    resolved BOOLEAN DEFAULT FALSE
                )
            """)
            
            # Create index for performance
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp 
                ON alerts(timestamp)
            """)
            
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_alerts_source_ip 
                ON alerts(source_ip)
            """)
            
            conn.commit()
            return conn
            
        except Exception as e:
            logger.error(f"Error initializing database: {str(e)}")
            raise
    
    def create_alert(self, alert_type: AlertType, severity: AlertSeverity,
                    source_ip: str, destination_ip: str, source_port: int,
                    destination_port: str, protocol: str, confidence: float,
                    message: str, details: Dict[str, Any] = None) -> SecurityAlert:
        """
        Create a security alert.
        
        Args:
            alert_type (AlertType): Type of alert
            severity (AlertSeverity): Alert severity
            source_ip (str): Source IP address
            destination_ip (str): Destination IP address
            source_port (int): Source port
            destination_port (str): Destination port
            protocol (str): Network protocol
            confidence (float): Confidence level (0.0-1.0)
            message (str): Alert message
            details (Dict): Additional alert details
            
        Returns:
            SecurityAlert: Created alert object
        """
        alert = SecurityAlert(
            timestamp=datetime.now(),
            alert_type=alert_type,
            severity=severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol=protocol,
            confidence=confidence,
            message=message,
            details=details or {}
        )
        
        # Generate unique alert ID
        alert.alert_id = self._generate_alert_id(alert)
        
        return alert
    
    def _generate_alert_id(self, alert: SecurityAlert) -> str:
        """
        Generate a unique ID for an alert.
        
        Args:
            alert (SecurityAlert): Alert object
            
        Returns:
            str: Unique alert ID
        """
        # Create ID based on key attributes to help with deduplication
        id_string = f"{alert.alert_type.value}_{alert.source_ip}_{alert.destination_ip}_{alert.protocol}"
        return f"alert_{hash(id_string) % 1000000}_{int(alert.timestamp.timestamp())}"
    
    def process_alert(self, alert: SecurityAlert) -> bool:
        """
        Process a security alert (deduplicate, correlate, deliver).
        
        Args:
            alert (SecurityAlert): Alert to process
            
        Returns:
            bool: True if alert was processed, False if deduplicated
        """
        # Check if alert should be deduplicated
        if self._should_deduplicate(alert):
            logger.debug(f"Deduplicated alert: {alert.alert_id}")
            return False
        
        # Add to cache to prevent future duplicates
        self._add_to_cache(alert)
        
        # Store in database
        self._store_alert(alert)
        
        # Add to processing queue
        with self.alert_lock:
            self.alert_queue.append(alert)
        
        logger.info(f"Processed alert: {alert.alert_id} - {alert.message}")
        return True
    
    def _should_deduplicate(self, alert: SecurityAlert) -> bool:
        """
        Check if an alert should be deduplicated.
        
        Args:
            alert (SecurityAlert): Alert to check
            
        Returns:
            bool: True if alert should be deduplicated
        """
        # Create cache key
        cache_key = f"{alert.alert_type.value}_{alert.source_ip}_{alert.destination_ip}"
        
        # Check if we've seen a similar alert recently
        if cache_key in self.alert_cache:
            last_alert_time = self.alert_cache[cache_key]
            cooldown = self.config.get("thresholds", {}).get("alert_cooldown", 300)
            
            if datetime.now() - last_alert_time < timedelta(seconds=cooldown):
                return True
        
        return False
    
    def _add_to_cache(self, alert: SecurityAlert):
        """
        Add alert to deduplication cache.
        
        Args:
            alert (SecurityAlert): Alert to add
        """
        cache_key = f"{alert.alert_type.value}_{alert.source_ip}_{alert.destination_ip}"
        self.alert_cache[cache_key] = alert.timestamp
    
    def _store_alert(self, alert: SecurityAlert):
        """
        Store alert in database.
        
        Args:
            alert (SecurityAlert): Alert to store
        """
        try:
            cursor = self.alerts_db.cursor()
            
            cursor.execute("""
                INSERT OR IGNORE INTO alerts 
                (timestamp, alert_type, severity, source_ip, destination_ip,
                 source_port, destination_port, protocol, confidence,
                 message, details, alert_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert.timestamp.isoformat(),
                alert.alert_type.value,
                alert.severity.value,
                alert.source_ip,
                alert.destination_ip,
                alert.source_port,
                alert.destination_port,
                alert.protocol,
                alert.confidence,
                alert.message,
                json.dumps(alert.details),
                alert.alert_id
            ))
            
            self.alerts_db.commit()
            
        except Exception as e:
            logger.error(f"Error storing alert: {str(e)}")
    
    def _process_alerts(self):
        """
        Process alerts in the queue (runs in separate thread).
        """
        while self.running:
            try:
                # Get alerts from queue
                alerts_to_process = []
                with self.alert_lock:
                    if self.alert_queue:
                        alerts_to_process = self.alert_queue.copy()
                        self.alert_queue.clear()
                
                # Process each alert
                for alert in alerts_to_process:
                    self._deliver_alert(alert)
                
                # Sleep briefly to prevent busy waiting
                time.sleep(0.1)
                
            except Exception as e:
                logger.error(f"Error in alert processing thread: {str(e)}")
                time.sleep(1)
    
    def _deliver_alert(self, alert: SecurityAlert):
        """
        Deliver alert through configured channels.
        
        Args:
            alert (SecurityAlert): Alert to deliver
        """
        # Log to syslog if enabled
        if self.syslog_enabled:
            self._send_syslog_alert(alert)
        
        # Send email if enabled and meets threshold
        if self.email_enabled and self._meets_threshold(alert):
            self._send_email_alert(alert)
        
        # Send SMS if enabled and critical
        if self.sms_enabled and alert.severity in [AlertSeverity.CRITICAL, AlertSeverity.EMERGENCY]:
            self._send_sms_alert(alert)
        
        # Send webhook if enabled
        if self.webhook_enabled:
            self._send_webhook_alert(alert)
    
    def _meets_threshold(self, alert: SecurityAlert) -> bool:
        """
        Check if alert meets configured thresholds.
        
        Args:
            alert (SecurityAlert): Alert to check
            
        Returns:
            bool: True if alert meets thresholds
        """
        confidence_threshold = self.config.get("thresholds", {}).get("malicious_confidence", 0.8)
        return alert.confidence >= confidence_threshold
    
    def _send_email_alert(self, alert: SecurityAlert):
        """
        Send alert via email.
        
        Args:
            alert (SecurityAlert): Alert to send
        """
        try:
            email_config = self.config.get("email", {})
            
            # Create message
            msg = MIMEMultipart()
            msg['From'] = email_config.get("from_address", "ids@localhost")
            msg['To'] = ", ".join(email_config.get("to_addresses", ["admin@localhost"]))
            msg['Subject'] = f"Security Alert: {alert.alert_type.value.replace('_', ' ').title()}"
            
            # Create body
            body = f"""
Security Alert Generated: {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')}
Alert Type: {alert.alert_type.value.replace('_', ' ').title()}
Severity: {alert.severity.value.title()}
Source: {alert.source_ip}:{alert.source_port}
Destination: {alert.destination_ip}:{alert.destination_port}
Protocol: {alert.protocol}
Confidence: {alert.confidence:.2%}

Message: {alert.message}

Details:
{json.dumps(alert.details, indent=2)}

This is an automated alert from the ML-Based Network Intrusion Detection System.
"""
            
            msg.attach(MIMEText(body, 'plain'))
            
            # Send email
            server = smtplib.SMTP(
                email_config.get("smtp_server", "localhost"),
                email_config.get("smtp_port", 587)
            )
            server.starttls()
            server.login(
                email_config.get("username", ""),
                email_config.get("password", "")
            )
            server.send_message(msg)
            server.quit()
            
            logger.info(f"Email alert sent for {alert.alert_id}")
            
        except Exception as e:
            logger.error(f"Error sending email alert: {str(e)}")
    
    def _send_sms_alert(self, alert: SecurityAlert):
        """
        Send alert via SMS.
        
        Args:
            alert (SecurityAlert): Alert to send
        """
        try:
            sms_config = self.config.get("sms", {})
            
            # Create message
            message = f"SECURITY ALERT: {alert.alert_type.value} from {alert.source_ip} (confidence: {alert.confidence:.1%})"
            
            # Send via API (simplified)
            api_url = sms_config.get("api_url", "")
            if api_url:
                payload = {
                    "from": sms_config.get("from_number", ""),
                    "to": sms_config.get("to_numbers", []),
                    "message": message
                }
                
                response = requests.post(
                    api_url,
                    headers={"Authorization": f"Bearer {sms_config.get('api_key', '')}"},
                    json=payload
                )
                
                if response.status_code == 200:
                    logger.info(f"SMS alert sent for {alert.alert_id}")
                else:
                    logger.error(f"Error sending SMS alert: {response.status_code}")
            
        except Exception as e:
            logger.error(f"Error sending SMS alert: {str(e)}")
    
    def _send_webhook_alert(self, alert: SecurityAlert):
        """
        Send alert via webhook.
        
        Args:
            alert (SecurityAlert): Alert to send
        """
        try:
            webhook_config = self.config.get("webhook", {})
            
            # Prepare payload
            payload = {
                "alert": asdict(alert),
                "timestamp": alert.timestamp.isoformat(),
                "alert_type": alert.alert_type.value,
                "severity": alert.severity.value,
                "confidence": alert.confidence
            }
            
            # Send webhook
            method = webhook_config.get("method", "POST").upper()
            headers = webhook_config.get("headers", {})
            
            if method == "POST":
                response = requests.post(
                    webhook_config.get("url", ""),
                    headers=headers,
                    json=payload
                )
            elif method == "PUT":
                response = requests.put(
                    webhook_config.get("url", ""),
                    headers=headers,
                    json=payload
                )
            else:
                logger.error(f"Unsupported webhook method: {method}")
                return
            
            if response.status_code in [200, 201, 204]:
                logger.info(f"Webhook alert sent for {alert.alert_id}")
            else:
                logger.error(f"Error sending webhook alert: {response.status_code}")
                
        except Exception as e:
            logger.error(f"Error sending webhook alert: {str(e)}")
    
    def _send_syslog_alert(self, alert: SecurityAlert):
        """
        Send alert to syslog.
        
        Args:
            alert (SecurityAlert): Alert to send
        """
        try:
            # In a real implementation, this would send to syslog
            # For now, we'll just log it
            logger.warning(f"SYSLOG ALERT: {alert.alert_id} - {alert.message}")
            
        except Exception as e:
            logger.error(f"Error sending syslog alert: {str(e)}")
    
    def correlate_alerts(self) -> List[Dict]:
        """
        Correlate alerts to identify patterns and potential incidents.
        
        Returns:
            List[Dict]: List of correlated incidents
        """
        try:
            cursor = self.alerts_db.cursor()
            
            # Find alerts within correlation window
            correlation_time = datetime.now() - self.correlation_window
            
            cursor.execute("""
                SELECT source_ip, COUNT(*) as alert_count, 
                       GROUP_CONCAT(alert_type) as alert_types,
                       AVG(confidence) as avg_confidence
                FROM alerts 
                WHERE timestamp > ? AND resolved = 0
                GROUP BY source_ip
                HAVING alert_count > 1
                ORDER BY alert_count DESC
            """, (correlation_time.isoformat(),))
            
            results = cursor.fetchall()
            
            incidents = []
            for row in results:
                incident = {
                    "source_ip": row[0],
                    "alert_count": row[1],
                    "alert_types": list(set(row[2].split(','))),
                    "avg_confidence": row[3],
                    "correlation_time": self.correlation_window.total_seconds()
                }
                incidents.append(incident)
            
            return incidents
            
        except Exception as e:
            logger.error(f"Error correlating alerts: {str(e)}")
            return []
    
    def get_recent_alerts(self, limit: int = 50) -> List[SecurityAlert]:
        """
        Get recent alerts from database.
        
        Args:
            limit (int): Maximum number of alerts to return
            
        Returns:
            List[SecurityAlert]: List of recent alerts
        """
        try:
            cursor = self.alerts_db.cursor()
            
            cursor.execute("""
                SELECT timestamp, alert_type, severity, source_ip, destination_ip,
                       source_port, destination_port, protocol, confidence,
                       message, details, alert_id, acknowledged, resolved
                FROM alerts
                ORDER BY timestamp DESC
                LIMIT ?
            """, (limit,))
            
            rows = cursor.fetchall()
            
            alerts = []
            for row in rows:
                alert = SecurityAlert(
                    timestamp=datetime.fromisoformat(row[0]),
                    alert_type=AlertType(row[1]),
                    severity=AlertSeverity(row[2]),
                    source_ip=row[3],
                    destination_ip=row[4],
                    source_port=row[5],
                    destination_port=row[6],
                    protocol=row[7],
                    confidence=row[8],
                    message=row[9],
                    details=json.loads(row[10]) if row[10] else {},
                    alert_id=row[11],
                    acknowledged=bool(row[12]),
                    resolved=bool(row[13])
                )
                alerts.append(alert)
            
            return alerts
            
        except Exception as e:
            logger.error(f"Error retrieving alerts: {str(e)}")
            return []
    
    def acknowledge_alert(self, alert_id: str) -> bool:
        """
        Acknowledge an alert.
        
        Args:
            alert_id (str): ID of alert to acknowledge
            
        Returns:
            bool: True if successful
        """
        try:
            cursor = self.alerts_db.cursor()
            
            cursor.execute("""
                UPDATE alerts 
                SET acknowledged = 1 
                WHERE alert_id = ?
            """, (alert_id,))
            
            self.alerts_db.commit()
            
            logger.info(f"Alert acknowledged: {alert_id}")
            return True
            
        except Exception as e:
            logger.error(f"Error acknowledging alert: {str(e)}")
            return False
    
    def resolve_alert(self, alert_id: str) -> bool:
        """
        Mark an alert as resolved.
        
        Args:
            alert_id (str): ID of alert to resolve
            
        Returns:
            bool: True if successful
        """
        try:
            cursor = self.alerts_db.cursor()
            
            cursor.execute("""
                UPDATE alerts 
                SET resolved = 1 
                WHERE alert_id = ?
            """, (alert_id,))
            
            self.alerts_db.commit()
            
            logger.info(f"Alert resolved: {alert_id}")
            return True
            
        except Exception as e:
            logger.error(f"Error resolving alert: {str(e)}")
            return False
    
    def get_alert_statistics(self) -> Dict[str, Any]:
        """
        Get alert statistics.
        
        Returns:
            Dict: Alert statistics
        """
        try:
            cursor = self.alerts_db.cursor()
            
            # Total alerts
            cursor.execute("SELECT COUNT(*) FROM alerts")
            total_alerts = cursor.fetchone()[0]
            
            # Alerts by severity
            cursor.execute("""
                SELECT severity, COUNT(*) 
                FROM alerts 
                GROUP BY severity
            """)
            severity_counts = dict(cursor.fetchall())
            
            # Unresolved alerts
            cursor.execute("SELECT COUNT(*) FROM alerts WHERE resolved = 0")
            unresolved_alerts = cursor.fetchone()[0]
            
            # Acknowledged alerts
            cursor.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 1")
            acknowledged_alerts = cursor.fetchone()[0]
            
            return {
                "total_alerts": total_alerts,
                "severity_counts": severity_counts,
                "unresolved_alerts": unresolved_alerts,
                "acknowledged_alerts": acknowledged_alerts
            }
            
        except Exception as e:
            logger.error(f"Error getting alert statistics: {str(e)}")
            return {}
    
    def shutdown(self):
        """
        Shutdown the alert manager gracefully.
        """
        logger.info("Shutting down alert manager...")
        self.running = False
        
        # Wait for processing thread to finish
        if self.processing_thread.is_alive():
            self.processing_thread.join(timeout=5)
        
        # Close database connection
        if self.alerts_db:
            self.alerts_db.close()
        
        logger.info("Alert manager shutdown complete")


def main():
    """
    Main function to demonstrate alert manager functionality.
    """
    # Initialize alert manager
    alert_manager = AlertManager()
    
    # Create and process a sample alert
    alert = alert_manager.create_alert(
        alert_type=AlertType.MALICIOUS_TRAFFIC,
        severity=AlertSeverity.CRITICAL,
        source_ip="192.168.1.100",
        destination_ip="10.0.0.1",
        source_port=12345,
        destination_port="443",
        protocol="TCP",
        confidence=0.95,
        message="Malicious TLS traffic detected with JA3 fingerprint",
        details={
            "ja3_hash": "e7eca2b48439ac91573031520b6d82b8",
            "tls_version": "TLS1.2",
            "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256"
        }
    )
    
    # Process the alert
    if alert_manager.process_alert(alert):
        print(f"Alert processed successfully: {alert.alert_id}")
    else:
        print(f"Alert was deduplicated: {alert.alert_id}")
    
    # Show alert statistics
    stats = alert_manager.get_alert_statistics()
    print(f"Alert statistics: {stats}")
    
    # Get recent alerts
    recent_alerts = alert_manager.get_recent_alerts(5)
    print(f"Recent alerts: {len(recent_alerts)}")
    
    # Correlate alerts
    incidents = alert_manager.correlate_alerts()
    print(f"Correlated incidents: {len(incidents)}")
    
    # Shutdown
    alert_manager.shutdown()


if __name__ == "__main__":
    main()