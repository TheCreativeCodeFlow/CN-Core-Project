"""
Anomaly Detector for Network Session Analysis

This module implements the core anomaly detection logic using the FSA engine.
"""

from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from datetime import datetime
import csv
import json
import time

from fsa_engine import TCPFSA, HTTPFSA, TCPState, TCPEvent, HTTPState, HTTPEvent, TransitionResult
from event_schema import NetworkEvent, SessionState, Sessionizer


@dataclass
class Anomaly:
    """
    Represents a detected anomaly with full context
    
    Fields:
    - timestamp: When the anomaly occurred
    - session_id: Which session had the anomaly
    - src/dst: Source and destination identifiers
    - event: The event that caused the anomaly
    - current_state: State when anomaly occurred
    - reason: Human-readable explanation
    - expected_events: What events were expected
    - severity: How severe the anomaly is
    """
    timestamp: float
    session_id: str
    src: str
    dst: str
    event: str
    current_state: str
    reason: str
    expected_events: List[str]
    severity: str = "MEDIUM"
    meta: Optional[Dict[str, Any]] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization"""
        return {
            'timestamp': self.timestamp,
            'session_id': self.session_id,
            'src': self.src,
            'dst': self.dst,
            'event': self.event,
            'current_state': self.current_state,
            'reason': self.reason,
            'expected_events': self.expected_events,
            'severity': self.severity,
            'meta': self.meta
        }
    
    def to_csv_row(self) -> List[str]:
        """Convert to CSV row format"""
        expected_str = ','.join(self.expected_events)
        meta_str = json.dumps(self.meta) if self.meta else ""
        return [
            str(self.timestamp),
            self.session_id,
            self.src,
            self.dst,
            self.event,
            self.current_state,
            self.reason,
            expected_str,
            self.severity,
            meta_str
        ]


class AnomalyDetector:
    """
    Main anomaly detection engine
    
    Responsibilities:
    - Process events through the FSA
    - Detect and record anomalies
    - Maintain anomaly statistics
    - Provide anomaly reporting
    """
    
    def __init__(self, protocol: str = "tcp"):
        """
        Initialize the anomaly detector
        
        Args:
            protocol: Protocol to use ("tcp" or "http")
        """
        self.protocol = protocol.lower()
        
        # Initialize appropriate FSA
        if self.protocol == "tcp":
            self.fsa = TCPFSA()
            self.state_enum = TCPState
            self.event_enum = TCPEvent
        elif self.protocol == "http":
            self.fsa = HTTPFSA()
            self.state_enum = HTTPState
            self.event_enum = HTTPEvent
        else:
            raise ValueError(f"Unsupported protocol: {protocol}")
        
        # Session management
        self.sessionizer = Sessionizer()
        
        # Anomaly tracking
        self.anomalies: List[Anomaly] = []
        self.anomaly_counter = 0
        
        # Statistics
        self.total_events = 0
        self.total_sessions = 0
        self.anomaly_count = 0
        
        # Configuration
        self.timeout_seconds = 300  # 5 minutes default timeout
        self.enable_timeouts = True
    
    def process_event(self, event: NetworkEvent) -> Tuple[bool, Optional[Anomaly]]:
        """
        Process a single event through the FSA
        
        Args:
            event: NetworkEvent to process
            
        Returns:
            Tuple of (is_valid, anomaly_if_any)
        """
        self.total_events += 1
        
        # Add event to sessionizer
        session_id = self.sessionizer.add_event(event)
        session = self.sessionizer.get_session(session_id)
        
        if not session:
            raise RuntimeError(f"Failed to create/get session {session_id}")
        
        # Get current state (or start state if new session)
        current_state_str = session.current_state
        if current_state_str == "START":
            current_state = self.fsa.start_state
            self.total_sessions += 1
        else:
            # Convert string state to enum
            try:
                current_state = self.state_enum(current_state_str)
            except ValueError:
                # Invalid state - create anomaly
                anomaly = Anomaly(
                    timestamp=event.timestamp,
                    session_id=session_id,
                    src=event.src,
                    dst=event.dst,
                    event=event.event,
                    current_state=current_state_str,
                    reason=f"Invalid state: {current_state_str}",
                    expected_events=[],
                    severity="HIGH"
                )
                self.anomalies.append(anomaly)
                self.anomaly_count += 1
                return False, anomaly
        
        # Convert event string to enum
        try:
            event_enum = self.event_enum(event.event)
        except ValueError:
            # Unknown event type - create anomaly
            anomaly = Anomaly(
                timestamp=event.timestamp,
                session_id=session_id,
                src=event.src,
                dst=event.dst,
                event=event.event,
                current_state=current_state_str,
                reason=f"Unknown event type: {event.event}",
                expected_events=self.fsa.get_expected_events(current_state),
                severity="MEDIUM"
            )
            self.anomalies.append(anomaly)
            self.anomaly_count += 1
            return False, anomaly
        
        # Execute FSA step
        result = self.fsa.step(current_state, event_enum)
        
        # Update session state
        session.add_event(event, result.next_state.value, result.is_valid, result.reason)
        
        # Check for anomalies
        if not result.is_valid:
            # Create anomaly record
            anomaly = Anomaly(
                timestamp=event.timestamp,
                session_id=session_id,
                src=event.src,
                dst=event.dst,
                event=event.event,
                current_state=current_state_str,
                reason=result.reason,
                expected_events=result.expected_events,
                severity="HIGH" if result.next_state == self.state_enum.ERROR else "MEDIUM",
                meta={
                    'next_state': result.next_state.value,
                    'protocol': self.protocol
                }
            )
            
            self.anomalies.append(anomaly)
            self.anomaly_count += 1
            session.add_anomaly(anomaly.to_dict())
            
            return False, anomaly
        
        return True, None
    
    def process_events(self, events: List[NetworkEvent]) -> List[Anomaly]:
        """
        Process a list of events
        
        Args:
            events: List of NetworkEvent objects
            
        Returns:
            List of detected anomalies
        """
        anomalies = []
        
        for event in events:
            is_valid, anomaly = self.process_event(event)
            if anomaly:
                anomalies.append(anomaly)
        
        return anomalies
    
    def check_timeouts(self) -> List[Anomaly]:
        """
        Check for session timeouts and create anomalies
        
        Returns:
            List of timeout anomalies
        """
        if not self.enable_timeouts:
            return []
        
        current_time = time.time()
        timeout_anomalies = []
        
        for session in self.sessionizer.get_active_sessions():
            if current_time - session.last_activity > self.timeout_seconds:
                # Session timed out
                anomaly = Anomaly(
                    timestamp=current_time,
                    session_id=session.session_id,
                    src=session.events[0].src if session.events else "unknown",
                    dst=session.events[0].dst if session.events else "unknown",
                    event="timeout",
                    current_state=session.current_state,
                    reason=f"Session timed out after {self.timeout_seconds} seconds of inactivity",
                    expected_events=self.fsa.get_expected_events(
                        self.state_enum(session.current_state) if hasattr(self.state_enum, session.current_state) else None
                    ),
                    severity="MEDIUM",
                    meta={
                        'timeout_seconds': self.timeout_seconds,
                        'last_activity': session.last_activity,
                        'protocol': self.protocol
                    }
                )
                
                timeout_anomalies.append(anomaly)
                self.anomalies.append(anomaly)
                self.anomaly_count += 1
                session.add_anomaly(anomaly.to_dict())
                
                # Mark session as inactive
                session.is_active = False
        
        return timeout_anomalies
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get current detection statistics"""
        return {
            'total_events': self.total_events,
            'total_sessions': self.total_sessions,
            'active_sessions': self.sessionizer.get_active_session_count(),
            'anomaly_count': self.anomaly_count,
            'anomaly_rate': self.anomaly_count / max(self.total_events, 1),
            'protocol': self.protocol,
            'timestamp': time.time()
        }
    
    def get_anomalies_by_session(self, session_id: str) -> List[Anomaly]:
        """Get all anomalies for a specific session"""
        return [a for a in self.anomalies if a.session_id == session_id]
    
    def get_anomalies_by_severity(self, severity: str) -> List[Anomaly]:
        """Get all anomalies of a specific severity"""
        return [a for a in self.anomalies if a.severity.upper() == severity.upper()]
    
    def get_anomalies_by_time_range(self, start_time: float, end_time: float) -> List[Anomaly]:
        """Get anomalies within a time range"""
        return [a for a in self.anomalies if start_time <= a.timestamp <= end_time]
    
    def export_anomalies_to_csv(self, filename: str):
        """Export all anomalies to CSV file"""
        with open(filename, 'w', newline='') as csvfile:
            fieldnames = ['timestamp', 'session_id', 'src', 'dst', 'event', 
                         'current_state', 'reason', 'expected_events', 'severity', 'meta']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            
            writer.writeheader()
            for anomaly in self.anomalies:
                writer.writerow(anomaly.to_dict())
    
    def get_fsa_graph(self) -> Dict[str, Any]:
        """Get the FSA transition graph for visualization"""
        return self.fsa.get_transition_graph()
    
    def reset(self):
        """Reset the detector state"""
        self.sessionizer = Sessionizer()
        self.anomalies = []
        self.anomaly_counter = 0
        self.total_events = 0
        self.total_sessions = 0
        self.anomaly_count = 0


class AnomalyAnalyzer:
    """Helper class for analyzing anomaly patterns and trends"""
    
    @staticmethod
    def analyze_anomaly_patterns(anomalies: List[Anomaly]) -> Dict[str, Any]:
        """Analyze patterns in anomalies"""
        if not anomalies:
            return {}
        
        # Group by anomaly type
        by_event = {}
        by_state = {}
        by_severity = {}
        by_session = {}
        
        for anomaly in anomalies:
            # By event
            event = anomaly.event
            by_event[event] = by_event.get(event, 0) + 1
            
            # By state
            state = anomaly.current_state
            by_state[state] = by_state.get(state, 0) + 1
            
            # By severity
            severity = anomaly.severity
            by_severity[severity] = by_severity.get(severity, 0) + 1
            
            # By session
            session = anomaly.session_id
            by_session[session] = by_session.get(session, 0) + 1
        
        # Time-based analysis
        timestamps = [a.timestamp for a in anomalies]
        if timestamps:
            time_range = max(timestamps) - min(timestamps)
            avg_time_between = time_range / max(len(timestamps) - 1, 1)
        else:
            time_range = 0
            avg_time_between = 0
        
        return {
            'total_anomalies': len(anomalies),
            'by_event': by_event,
            'by_state': by_state,
            'by_severity': by_severity,
            'by_session': by_session,
            'time_range': time_range,
            'avg_time_between': avg_time_between,
            'most_common_event': max(by_event.items(), key=lambda x: x[1])[0] if by_event else None,
            'most_common_state': max(by_state.items(), key=lambda x: x[1])[0] if by_state else None,
            'most_common_severity': max(by_severity.items(), key=lambda x: x[1])[0] if by_severity else None
        }


if __name__ == "__main__":
    # Test the anomaly detector
    print("Testing Anomaly Detector...")
    
    # Create detector
    detector = AnomalyDetector(protocol="tcp")
    
    # Test normal session
    normal_events = [
        NetworkEvent(1.0, "session_1", "192.168.1.1", "192.168.1.2", "syn"),
        NetworkEvent(1.1, "session_1", "192.168.1.2", "192.168.1.1", "syn_ack"),
        NetworkEvent(1.2, "session_1", "192.168.1.1", "192.168.1.2", "ack"),
        NetworkEvent(1.3, "session_1", "192.168.1.1", "192.168.1.2", "data"),
        NetworkEvent(1.4, "session_1", "192.168.1.1", "192.168.1.2", "fin"),
        NetworkEvent(1.5, "session_1", "192.168.1.2", "192.168.1.1", "ack"),
    ]
    
    print("Processing normal session...")
    anomalies = detector.process_events(normal_events)
    print(f"Normal session produced {len(anomalies)} anomalies")
    
    # Test anomalous session
    anomalous_events = [
        NetworkEvent(2.0, "session_2", "192.168.1.3", "192.168.1.4", "syn"),
        NetworkEvent(2.1, "session_2", "192.168.1.3", "192.168.1.4", "data"),  # Data before connection!
        NetworkEvent(2.2, "session_2", "192.168.1.4", "192.168.1.3", "syn_ack"),
    ]
    
    print("Processing anomalous session...")
    anomalies = detector.process_events(anomalous_events)
    print(f"Anomalous session produced {len(anomalies)} anomalies")
    
    # Print statistics
    stats = detector.get_statistics()
    print(f"\nStatistics: {stats}")
    
    # Print anomalies
    print(f"\nDetected {len(detector.anomalies)} total anomalies:")
    for anomaly in detector.anomalies:
        print(f"  {anomaly.session_id}: {anomaly.reason}")
    
    # Test timeout detection
    print("\nTesting timeout detection...")
    timeout_anomalies = detector.check_timeouts()
    print(f"Timeout check found {len(timeout_anomalies)} timeout anomalies")
    
    # Export anomalies
    detector.export_anomalies_to_csv("test_anomalies.csv")
    print("Exported anomalies to test_anomalies.csv")
    
    # Clean up test file
    import os
    os.remove("test_anomalies.csv")
    print("Cleaned up test file")
