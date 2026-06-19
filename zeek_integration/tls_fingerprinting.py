"""
TLS Fingerprinting for ML-Based Network Intrusion Detection System

This module implements JA3 and JA4 fingerprinting for TLS traffic analysis.
"""

import hashlib
import json
import re
from typing import Dict, List, Optional, Tuple
import logging

# Set up logging
logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)


class TLSFingerprinter:
    """
    TLS fingerprinting implementation for network traffic analysis.
    """
    
    def __init__(self):
        """
        Initialize the TLS fingerprinter.
        """
        self.ja3_cache = {}
        self.ja4_cache = {}
    
    def calculate_ja3(self, tls_version: str, cipher_suites: List[str], 
                     extensions: List[str], elliptic_curves: List[str] = None,
                     ec_point_formats: List[str] = None) -> str:
        """
        Calculate JA3 fingerprint from TLS handshake parameters.
        
        JA3 fingerprint format: TLSVersion,CipherSuites,Extensions,EllipticCurves,ECPointFormats
        
        Args:
            tls_version (str): TLS version string
            cipher_suites (List[str]): List of cipher suite hex codes
            extensions (List[str]): List of extension hex codes
            elliptic_curves (List[str]): List of elliptic curve hex codes
            ec_point_formats (List[str]): List of EC point format hex codes
            
        Returns:
            str: JA3 fingerprint string
        """
        try:
            # Convert parameters to JA3 format
            version_str = str(tls_version) if tls_version else "0"
            
            # Join cipher suites with hyphens
            ciphers_str = "-".join(cipher_suites) if cipher_suites else ""
            
            # Join extensions with hyphens
            extensions_str = "-".join(extensions) if extensions else ""
            
            # Join elliptic curves with hyphens
            curves_str = "-".join(elliptic_curves) if elliptic_curves else ""
            
            # Join EC point formats with hyphens
            points_str = "-".join(ec_point_formats) if ec_point_formats else ""
            
            # Create JA3 string
            ja3_str = f"{version_str},{ciphers_str},{extensions_str},{curves_str},{points_str}"
            
            # Calculate MD5 hash
            ja3_hash = hashlib.md5(ja3_str.encode()).hexdigest()
            
            # Cache the result
            self.ja3_cache[ja3_str] = ja3_hash
            
            return ja3_hash
            
        except Exception as e:
            logger.error(f"Error calculating JA3 fingerprint: {str(e)}")
            return "0" * 32
    
    def calculate_ja3s(self, tls_version: str, cipher_suite: str, 
                      extensions: List[str]) -> str:
        """
        Calculate JA3S (server-side) fingerprint from TLS server hello.
        
        JA3S fingerprint format: TLSVersion,CipherSuite,Extensions
        
        Args:
            tls_version (str): TLS version string
            cipher_suite (str): Selected cipher suite hex code
            extensions (List[str]): List of extension hex codes
            
        Returns:
            str: JA3S fingerprint string
        """
        try:
            # Convert parameters to JA3S format
            version_str = str(tls_version) if tls_version else "0"
            cipher_str = str(cipher_suite) if cipher_suite else "0"
            extensions_str = "-".join(extensions) if extensions else ""
            
            # Create JA3S string
            ja3s_str = f"{version_str},{cipher_str},{extensions_str}"
            
            # Calculate MD5 hash
            ja3s_hash = hashlib.md5(ja3s_str.encode()).hexdigest()
            
            return ja3s_hash
            
        except Exception as e:
            logger.error(f"Error calculating JA3S fingerprint: {str(e)}")
            return "0" * 32
    
    def calculate_ja4(self, tls_version: str, cipher_suites: List[str],
                     extensions: List[str], is_client_hello: bool = True) -> str:
        """
        Calculate JA4 fingerprint (newer standard) from TLS handshake.
        
        JA4 fingerprint format: [qT][0-3][0-3][0-1]_[A-Z0-9]{2}_[A-Z0-9]{2}
        
        Where:
        - qT: q=QUIC, T=TLS
        - First digit: TLS version (0=SSLv3, 1=TLS1.0, 2=TLS1.1, 3=TLS1.2, 4=TLS1.3)
        - Second digit: 0-3 for cipher suites count ranges
        - Third digit: 0-1 for SNI presence
        - Fourth part: First two bytes of first cipher suite
        - Fifth part: First two bytes of first extension
        
        Args:
            tls_version (str): TLS version string
            cipher_suites (List[str]): List of cipher suite hex codes
            extensions (List[str]): List of extension hex codes
            is_client_hello (bool): Whether this is from client hello
            
        Returns:
            str: JA4 fingerprint string
        """
        try:
            # Determine protocol (TLS for now)
            protocol = "T"
            
            # Map TLS version to digit
            version_map = {
                "SSLv3": 0,
                "TLSv10": 1,
                "TLSv11": 2,
                "TLSv12": 3,
                "TLSv13": 4
            }
            version_digit = version_map.get(str(tls_version), 0)
            
            # Determine cipher suites count range
            cipher_count = len(cipher_suites) if cipher_suites else 0
            if cipher_count <= 5:
                cipher_range = 0
            elif cipher_count <= 10:
                cipher_range = 1
            elif cipher_count <= 20:
                cipher_range = 2
            else:
                cipher_range = 3
            
            # Check for SNI presence (simplified)
            sni_present = 1 if extensions and any(ext in extensions for ext in ["0000", "0"]) else 0
            
            # Get first cipher suite bytes
            first_cipher = cipher_suites[0] if cipher_suites else "0000"
            first_cipher_bytes = first_cipher[:4] if len(first_cipher) >= 4 else first_cipher.ljust(4, "0")
            
            # Get first extension bytes
            first_extension = extensions[0] if extensions else "0000"
            first_extension_bytes = first_extension[:4] if len(first_extension) >= 4 else first_extension.ljust(4, "0")
            
            # Create JA4 string
            ja4_str = f"{protocol}{version_digit}{cipher_range}{sni_present}_{first_cipher_bytes}_{first_extension_bytes}"
            
            # Cache the result
            self.ja4_cache[f"{tls_version}:{cipher_suites}:{extensions}:{is_client_hello}"] = ja4_str
            
            return ja4_str
            
        except Exception as e:
            logger.error(f"Error calculating JA4 fingerprint: {str(e)}")
            return "T000_0000_0000"
    
    def parse_zeek_ja3(self, ja3_field: str) -> Optional[Dict[str, str]]:
        """
        Parse JA3 field from Zeek logs.
        
        Args:
            ja3_field (str): JA3 field from Zeek ssl.log
            
        Returns:
            Optional[Dict[str, str]]: Parsed JA3 components or None if invalid
        """
        try:
            if not ja3_field or ja3_field == "-":
                return None
            
            # Check if it's already a hash
            if re.match(r'^[a-f0-9]{32}$', ja3_field):
                return {"hash": ja3_field}
            
            # Try to parse as JA3 string format
            parts = ja3_field.split(',')
            if len(parts) == 5:
                return {
                    "version": parts[0],
                    "ciphers": parts[1],
                    "extensions": parts[2],
                    "curves": parts[3],
                    "points": parts[4],
                    "hash": hashlib.md5(ja3_field.encode()).hexdigest()
                }
            
            return None
            
        except Exception as e:
            logger.error(f"Error parsing Zeek JA3 field: {str(e)}")
            return None
    
    def get_fingerprint_statistics(self) -> Dict[str, int]:
        """
        Get statistics about calculated fingerprints.
        
        Returns:
            Dict[str, int]: Fingerprint statistics
        """
        return {
            "ja3_cache_size": len(self.ja3_cache),
            "ja4_cache_size": len(self.ja4_cache)
        }
    
    def clear_cache(self):
        """
        Clear fingerprint caches.
        """
        self.ja3_cache.clear()
        self.ja4_cache.clear()
        logger.info("TLS fingerprint caches cleared")


class FingerprintDatabase:
    """
    Database for storing and managing TLS fingerprints.
    """
    
    def __init__(self, db_path: str = "tls_fingerprints.db"):
        """
        Initialize the fingerprint database.
        
        Args:
            db_path (str): Path to database file
        """
        self.db_path = db_path
        self.fingerprints = {}  # In-memory storage for now
        self.load_database()
    
    def load_database(self):
        """
        Load fingerprint database from file.
        """
        try:
            # In a real implementation, this would load from a persistent database
            logger.info("Loading TLS fingerprint database")
            # For now, we'll just initialize with empty storage
            self.fingerprints = {}
        except Exception as e:
            logger.error(f"Error loading fingerprint database: {str(e)}")
    
    def save_database(self):
        """
        Save fingerprint database to file.
        """
        try:
            # In a real implementation, this would save to a persistent database
            logger.info("Saving TLS fingerprint database")
        except Exception as e:
            logger.error(f"Error saving fingerprint database: {str(e)}")
    
    def add_fingerprint(self, fingerprint: str, metadata: Dict) -> bool:
        """
        Add a fingerprint to the database.
        
        Args:
            fingerprint (str): Fingerprint hash
            metadata (Dict): Associated metadata
            
        Returns:
            bool: True if successful, False otherwise
        """
        try:
            self.fingerprints[fingerprint] = metadata
            self.save_database()
            return True
        except Exception as e:
            logger.error(f"Error adding fingerprint to database: {str(e)}")
            return False
    
    def lookup_fingerprint(self, fingerprint: str) -> Optional[Dict]:
        """
        Look up a fingerprint in the database.
        
        Args:
            fingerprint (str): Fingerprint hash to look up
            
        Returns:
            Optional[Dict]: Fingerprint metadata or None if not found
        """
        return self.fingerprints.get(fingerprint)
    
    def is_known_malicious(self, fingerprint: str) -> bool:
        """
        Check if a fingerprint is known to be malicious.
        
        Args:
            fingerprint (str): Fingerprint hash to check
            
        Returns:
            bool: True if known malicious, False otherwise
        """
        metadata = self.lookup_fingerprint(fingerprint)
        if metadata:
            return metadata.get("malicious", False)
        return False
    
    def get_database_stats(self) -> Dict[str, int]:
        """
        Get database statistics.
        
        Returns:
            Dict[str, int]: Database statistics
        """
        malicious_count = sum(1 for fp in self.fingerprints.values() if fp.get("malicious", False))
        
        return {
            "total_fingerprints": len(self.fingerprints),
            "malicious_fingerprints": malicious_count,
            "benign_fingerprints": len(self.fingerprints) - malicious_count
        }


def main():
    """
    Main function to demonstrate TLS fingerprinting functionality.
    """
    # Initialize fingerprinter
    fingerprinter = TLSFingerprinter()
    
    # Example TLS parameters
    tls_version = "TLSv12"
    cipher_suites = ["009c", "c02f", "c030", "009d", "009e"]
    extensions = ["0000", "0017", "000a", "000b", "0023"]
    elliptic_curves = ["0017", "0018", "0019"]
    ec_point_formats = ["01"]
    
    # Calculate fingerprints
    ja3_hash = fingerprinter.calculate_ja3(
        tls_version, cipher_suites, extensions, elliptic_curves, ec_point_formats
    )
    
    ja3s_hash = fingerprinter.calculate_ja3s(tls_version, "c02f", extensions)
    
    ja4_hash = fingerprinter.calculate_ja4(tls_version, cipher_suites, extensions)
    
    # Print results
    print("TLS Fingerprinting Results:")
    print(f"JA3:  {ja3_hash}")
    print(f"JA3S: {ja3s_hash}")
    print(f"JA4:  {ja4_hash}")
    
    # Show statistics
    stats = fingerprinter.get_fingerprint_statistics()
    print(f"\nFingerprint Cache Statistics:")
    for key, value in stats.items():
        print(f"  {key}: {value}")
    
    # Example Zeek JA3 parsing
    zeek_ja3 = "769,49195-49199-49196-49200-47-49171-49172-156-157-47,0-23-65281-10-11,29-23-24,0"
    parsed = fingerprinter.parse_zeek_ja3(zeek_ja3)
    print(f"\nParsed Zeek JA3: {parsed}")


if __name__ == "__main__":
    main()