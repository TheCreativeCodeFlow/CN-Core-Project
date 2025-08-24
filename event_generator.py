"""
Synthetic Event Generator for Network Session Analysis

This module generates synthetic network events for testing the anomaly detection system.
It creates both normal sessions and various types of anomalous sessions.
"""

import random
import time
from typing import List, Dict, Any, Tuple
from dataclasses import dataclass

from event_schema import NetworkEvent


@dataclass
class SessionTemplate:
    """Template for generating a session"""
    session_id: str
    src: str
    dst: str
    start_time: float
    events: List[str]
    is_normal: bool
    anomaly_type: str = "none"
    description: str = ""


class EventGenerator:
    """
    Generates synthetic network events for testing
    
    Features:
    - Normal TCP sessions (3-way handshake + data + teardown)
    - Various anomaly types (early data, missing ACK, RST attacks, etc.)
    - Configurable anomaly rates
    - Realistic timing and IP addresses
    """
    
    def __init__(self, base_time: float = None):
        """
        Initialize the event generator
        
        Args:
            base_time: Base timestamp for events (defaults to current time)
        """
        self.base_time = base_time or time.time()
        self.session_counter = 0
        
        # IP address pools for realistic simulation
        self.client_ips = [
            "192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13",
            "192.168.1.14", "192.168.1.15", "192.168.1.16", "192.168.1.17",
            "10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13"
        ]
        
        self.server_ips = [
            "192.168.1.100", "192.168.1.101", "192.168.1.102",
            "10.0.0.100", "10.0.0.101", "10.0.0.102",
            "172.16.0.10", "172.16.0.11", "172.16.0.12"
        ]
        
        # Timing parameters (in seconds)
        self.min_delay = 0.01  # 10ms minimum between events
        self.max_delay = 0.1   # 100ms maximum between events
        self.data_interval = 0.05  # 50ms between data packets
    
    def generate_normal_tcp_session(self, session_id: str = None, 
                                  src: str = None, dst: str = None,
                                  start_time: float = None) -> List[NetworkEvent]:
        """
        Generate a normal TCP session with 3-way handshake, data exchange, and teardown
        
        Args:
            session_id: Session identifier (auto-generated if None)
            src: Source IP (randomly selected if None)
            dst: Destination IP (randomly selected if None)
            start_time: Start timestamp (auto-generated if None)
            
        Returns:
            List of NetworkEvent objects representing the session
        """
        if session_id is None:
            session_id = f"normal_session_{self.session_counter}"
            self.session_counter += 1
        
        if src is None:
            src = random.choice(self.client_ips)
        
        if dst is None:
            dst = random.choice(self.server_ips)
        
        if start_time is None:
            start_time = self.base_time + random.uniform(0, 10)
        
        events = []
        current_time = start_time
        
        # 3-way handshake
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="syn"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=dst,
            dst=src,
            event="syn_ack"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="ack"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        # Data exchange (1-5 data packets)
        num_data_packets = random.randint(1, 5)
        for i in range(num_data_packets):
            events.append(NetworkEvent(
                timestamp=current_time,
                session_id=session_id,
                src=src,
                dst=dst,
                event="data",
                meta={"packet_id": i + 1, "size": random.randint(100, 1500)}
            ))
            current_time += random.uniform(self.data_interval, self.data_interval * 2)
        
        # Teardown
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="fin"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=dst,
            dst=src,
            event="ack"
        ))
        
        return events
    
    def generate_early_data_anomaly(self, session_id: str = None,
                                   src: str = None, dst: str = None,
                                   start_time: float = None) -> List[NetworkEvent]:
        """
        Generate a session with data before connection establishment
        
        This creates an anomaly where data is sent before the 3-way handshake completes
        """
        if session_id is None:
            session_id = f"early_data_anomaly_{self.session_counter}"
            self.session_counter += 1
        
        if src is None:
            src = random.choice(self.client_ips)
        
        if dst is None:
            dst = random.choice(self.server_ips)
        
        if start_time is None:
            start_time = self.base_time + random.uniform(0, 10)
        
        events = []
        current_time = start_time
        
        # Start handshake
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="syn"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        # ANOMALY: Data before connection established
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="data",
            meta={"packet_id": 1, "size": random.randint(100, 1500), "anomaly": "early_data"}
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        # Continue with normal handshake
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=dst,
            dst=src,
            event="syn_ack"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="ack"
        ))
        
        return events
    
    def generate_missing_ack_anomaly(self, session_id: str = None,
                                    src: str = None, dst: str = None,
                                    start_time: float = None) -> List[NetworkEvent]:
        """
        Generate a session that's missing the final ACK (incomplete teardown)
        """
        if session_id is None:
            session_id = f"missing_ack_anomaly_{self.session_counter}"
            self.session_counter += 1
        
        if src is None:
            src = random.choice(self.client_ips)
        
        if dst is None:
            dst = random.choice(self.server_ips)
        
        if start_time is None:
            start_time = self.base_time + random.uniform(0, 10)
        
        events = []
        current_time = start_time
        
        # Normal handshake
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="syn"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=dst,
            dst=src,
            event="syn_ack"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="ack"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        # Some data
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="data",
            meta={"packet_id": 1, "size": random.randint(100, 1500)}
        ))
        current_time += random.uniform(self.data_interval, self.data_interval * 2)
        
        # FIN sent
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="fin"
        ))
        
        # ANOMALY: Missing final ACK - session will timeout
        
        return events
    
    def generate_rst_attack_anomaly(self, session_id: str = None,
                                   src: str = None, dst: str = None,
                                   start_time: float = None) -> List[NetworkEvent]:
        """
        Generate a session with RST attack (connection reset during data transfer)
        """
        if session_id is None:
            session_id = f"rst_attack_anomaly_{self.session_counter}"
            self.session_counter += 1
        
        if src is None:
            src = random.choice(self.client_ips)
        
        if dst is None:
            dst = random.choice(self.server_ips)
        
        if start_time is None:
            start_time = self.base_time + random.uniform(0, 10)
        
        events = []
        current_time = start_time
        
        # Normal handshake
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="syn"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=dst,
            dst=src,
            event="syn_ack"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="ack"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        # Data exchange
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="data",
            meta={"packet_id": 1, "size": random.randint(100, 1500)}
        ))
        current_time += random.uniform(self.data_interval, self.data_interval * 2)
        
        # ANOMALY: RST attack during data transfer
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="rst",
            meta={"anomaly": "rst_attack", "attack_type": "connection_reset"}
        ))
        
        return events
    
    def generate_duplicate_syn_anomaly(self, session_id: str = None,
                                     src: str = None, dst: str = None,
                                     start_time: float = None) -> List[NetworkEvent]:
        """
        Generate a session with duplicate SYN (SYN flood attack pattern)
        """
        if session_id is None:
            session_id = f"duplicate_syn_anomaly_{self.session_counter}"
            self.session_counter += 1
        
        if src is None:
            src = random.choice(self.client_ips)
        
        if dst is None:
            dst = random.choice(self.server_ips)
        
        if start_time is None:
            start_time = self.base_time + random.uniform(0, 10)
        
        events = []
        current_time = start_time
        
        # First SYN
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="syn"
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        # ANOMALY: Duplicate SYN before response
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="syn",
            meta={"anomaly": "duplicate_syn", "duplicate_count": 1}
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        # Another duplicate
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=src,
            dst=dst,
            event="syn",
            meta={"anomaly": "duplicate_syn", "duplicate_count": 2}
        ))
        current_time += random.uniform(self.min_delay, self.max_delay)
        
        # Normal response
        events.append(NetworkEvent(
            timestamp=current_time,
            session_id=session_id,
            src=dst,
            dst=src,
            event="syn_ack"
        ))
        
        return events
    
    def generate_dataset(self, num_normal: int = 10, num_anomalies: int = 5,
                        anomaly_types: List[str] = None) -> List[NetworkEvent]:
        """
        Generate a complete dataset with normal and anomalous sessions
        
        Args:
            num_normal: Number of normal sessions to generate
            num_anomalies: Number of anomalous sessions to generate
            anomaly_types: List of anomaly types to include
            
        Returns:
            List of all NetworkEvent objects
        """
        if anomaly_types is None:
            anomaly_types = ["early_data", "missing_ack", "rst_attack", "duplicate_syn"]
        
        all_events = []
        
        # Generate normal sessions
        print(f"Generating {num_normal} normal sessions...")
        for i in range(num_normal):
            events = self.generate_normal_tcp_session()
            all_events.extend(events)
        
        # Generate anomalous sessions
        print(f"Generating {num_anomalies} anomalous sessions...")
        for i in range(num_anomalies):
            anomaly_type = random.choice(anomaly_types)
            
            if anomaly_type == "early_data":
                events = self.generate_early_data_anomaly()
            elif anomaly_type == "missing_ack":
                events = self.generate_missing_ack_anomaly()
            elif anomaly_type == "rst_attack":
                events = self.generate_rst_attack_anomaly()
            elif anomaly_type == "duplicate_syn":
                events = self.generate_duplicate_syn_anomaly()
            else:
                # Fallback to normal session
                events = self.generate_normal_tcp_session()
            
            all_events.extend(events)
        
        # Sort all events by timestamp
        all_events.sort(key=lambda x: x.timestamp)
        
        print(f"Generated {len(all_events)} total events across {num_normal + num_anomalies} sessions")
        return all_events
    
    def generate_low_anomaly_dataset(self) -> List[NetworkEvent]:
        """Generate a dataset with low anomaly rate (good baseline)"""
        return self.generate_dataset(num_normal=20, num_anomalies=2)
    
    def generate_high_anomaly_dataset(self) -> List[NetworkEvent]:
        """Generate a dataset with high anomaly rate (for testing detection)"""
        return self.generate_dataset(num_normal=10, num_anomalies=15)
    
    def generate_mixed_dataset(self) -> List[NetworkEvent]:
        """Generate a dataset with mixed anomaly types"""
        return self.generate_dataset(
            num_normal=15,
            num_anomalies=10,
            anomaly_types=["early_data", "missing_ack", "rst_attack", "duplicate_syn"]
        )


if __name__ == "__main__":
    # Test the event generator
    print("Testing Event Generator...")
    
    generator = EventGenerator()
    
    # Generate a small test dataset
    print("\nGenerating test dataset...")
    events = generator.generate_dataset(num_normal=3, num_anomalies=2)
    
    print(f"\nGenerated {len(events)} events:")
    for event in events:
        print(f"  {event.timestamp:.2f}s: {event.session_id} {event.src} -> {event.dst} {event.event}")
    
    # Test individual anomaly types
    print("\nTesting individual anomaly types...")
    
    early_data_events = generator.generate_early_data_anomaly()
    print(f"Early data anomaly: {len(early_data_events)} events")
    
    missing_ack_events = generator.generate_missing_ack_anomaly()
    print(f"Missing ACK anomaly: {len(missing_ack_events)} events")
    
    rst_attack_events = generator.generate_rst_attack_anomaly()
    print(f"RST attack anomaly: {len(rst_attack_events)} events")
    
    duplicate_syn_events = generator.generate_duplicate_syn_anomaly()
    print(f"Duplicate SYN anomaly: {len(duplicate_syn_events)} events")
    
    # Generate and export a larger dataset
    print("\nGenerating larger dataset for testing...")
    large_dataset = generator.generate_mixed_dataset()
    
    # Export to CSV
    from event_schema import EventParser
    EventParser.export_events_to_csv(large_dataset, "synthetic_events.csv")
    print(f"Exported {len(large_dataset)} events to synthetic_events.csv")
    
    # Print summary
    sessions = set(event.session_id for event in large_dataset)
    print(f"Dataset contains {len(sessions)} unique sessions")
    
    # Count anomalies (events that would cause issues)
    anomaly_indicators = [e for e in large_dataset if e.event in ["rst", "data"] and 
                         any("anomaly" in str(e.meta) if e.meta else False)]
    print(f"Dataset contains {len(anomaly_indicators)} events with anomaly indicators")
