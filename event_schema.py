"""
Event Schema and Sessionizer for Network Session Analysis

This module defines the event schema and handles sessionization of events.
"""

from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
from datetime import datetime
import csv
import json
from enum import Enum


class EventType(Enum):
    """Event types for the FSA alphabet"""
    # TCP-like events
    SYN = "syn"
    SYN_ACK = "syn_ack"
    DATA = "data"
    FIN = "fin"
    ACK = "ack"
    RST = "rst"
    
    # HTTP-like events
    REQ = "req"
    RESP_2XX = "resp_2xx"
    RESP_4XX = "resp_4xx"
    RESP_5XX = "resp_5xx"
    TIMEOUT = "timeout"


@dataclass
class NetworkEvent:
    """
    Network event record - single source of truth for all events
    
    This schema is used for:
    - Simulated logs
    - Parsed traffic data
    - Anomaly detection
    - Dashboard visualization
    """
    timestamp: float  # Unix timestamp
    session_id: str  # Unique session identifier
    src: str         # Source identifier (IP/service)
    dst: str         # Destination identifier
    event: str       # Event label from FSA alphabet
    meta: Optional[Dict[str, Any]] = None  # Additional fields
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization"""
        return asdict(self)
    
    def to_csv_row(self) -> List[str]:
        """Convert to CSV row format"""
        if self.meta:
            # Convert Python dict to proper JSON with double quotes
            meta_str = json.dumps(self.meta, ensure_ascii=False)
        else:
            meta_str = ""
        return [
            str(self.timestamp),
            self.session_id,
            self.src,
            self.dst,
            self.event,
            meta_str
        ]
    
    @classmethod
    def from_csv_row(cls, row: List[str]) -> 'NetworkEvent':
        """Create NetworkEvent from CSV row"""
        timestamp = float(row[0])
        session_id = row[1]
        src = row[2]
        dst = row[3]
        event = row[4]
        meta = json.loads(row[5]) if row[5] else None
        
        return cls(
            timestamp=timestamp,
            session_id=session_id,
            src=src,
            dst=dst,
            event=event,
            meta=meta
        )
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'NetworkEvent':
        """Create NetworkEvent from dictionary"""
        return cls(
            timestamp=data['timestamp'],
            session_id=data['session_id'],
            src=data['src'],
            dst=data['dst'],
            event=data['event'],
            meta=data.get('meta')
        )


class SessionState:
    """Represents the state of a single network session"""
    
    def __init__(self, session_id: str, start_time: float):
        self.session_id = session_id
        self.start_time = start_time
        self.current_state = "START"  # Will be updated by FSA
        self.events: List[NetworkEvent] = []
        self.state_history: List[Dict[str, Any]] = []
        self.last_activity = start_time
        self.is_active = True
        self.anomalies: List[Dict[str, Any]] = []
    
    def add_event(self, event: NetworkEvent, new_state: str, is_valid: bool, reason: str):
        """Add an event to the session and update state"""
        self.events.append(event)
        self.current_state = new_state
        self.last_activity = event.timestamp
        
        # Record state transition
        transition = {
            'timestamp': event.timestamp,
            'event': event.event,
            'from_state': self.state_history[-1]['to_state'] if self.state_history else 'START',
            'to_state': new_state,
            'is_valid': is_valid,
            'reason': reason
        }
        self.state_history.append(transition)
        
        # Mark as inactive if reached terminal state
        if new_state in ['CLOSED', 'COMPLETE', 'ERROR']:
            self.is_active = False
    
    def add_anomaly(self, anomaly: Dict[str, Any]):
        """Add an anomaly to the session"""
        self.anomalies.append(anomaly)
    
    def get_duration(self) -> float:
        """Get session duration in seconds"""
        if not self.events:
            return 0.0
        return self.events[-1].timestamp - self.start_time
    
    def get_event_count(self) -> int:
        """Get total number of events in session"""
        return len(self.events)
    
    def get_anomaly_count(self) -> int:
        """Get total number of anomalies in session"""
        return len(self.anomalies)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert session to dictionary for serialization"""
        return {
            'session_id': self.session_id,
            'start_time': self.start_time,
            'current_state': self.current_state,
            'duration': self.get_duration(),
            'event_count': self.get_event_count(),
            'anomaly_count': self.get_anomaly_count(),
            'is_active': self.is_active,
            'events': [event.to_dict() for event in self.events],
            'state_history': self.state_history,
            'anomalies': self.anomalies
        }


class Sessionizer:
    """
    Groups events into sessions and maintains per-session state
    
    Responsibilities:
    - Group events by session_id
    - Ensure ordering by timestamp per session
    - Initialize per-session state to FSA start state
    - Track session lifecycle
    """
    
    def __init__(self):
        self.sessions: Dict[str, SessionState] = {}
        self.session_counter = 0
    
    def add_event(self, event: NetworkEvent) -> str:
        """
        Add an event to the appropriate session
        
        Args:
            event: NetworkEvent to add
            
        Returns:
            session_id of the session this event was added to
        """
        session_id = event.session_id
        
        # Create new session if it doesn't exist
        if session_id not in self.sessions:
            self.sessions[session_id] = SessionState(session_id, event.timestamp)
        
        # Add event to session (ordering will be handled by caller)
        self.sessions[session_id].events.append(event)
        self.sessions[session_id].last_activity = event.timestamp
        
        return session_id
    
    def get_session(self, session_id: str) -> Optional[SessionState]:
        """Get session by ID"""
        return self.sessions.get(session_id)
    
    def get_all_sessions(self) -> List[SessionState]:
        """Get all sessions"""
        return list(self.sessions.values())
    
    def get_active_sessions(self) -> List[SessionState]:
        """Get only active sessions"""
        return [s for s in self.sessions.values() if s.is_active]
    
    def get_session_count(self) -> int:
        """Get total number of sessions"""
        return len(self.sessions)
    
    def get_active_session_count(self) -> int:
        """Get number of active sessions"""
        return len(self.get_active_sessions())
    
    def cleanup_inactive_sessions(self, max_age_seconds: float = 3600):
        """Remove old inactive sessions to free memory"""
        current_time = datetime.now().timestamp()
        to_remove = []
        
        for session_id, session in self.sessions.items():
            if not session.is_active and (current_time - session.last_activity) > max_age_seconds:
                to_remove.append(session_id)
        
        for session_id in to_remove:
            del self.sessions[session_id]
    
    def export_sessions_to_csv(self, filename: str):
        """Export all sessions to CSV file"""
        with open(filename, 'w', newline='') as csvfile:
            fieldnames = ['session_id', 'start_time', 'current_state', 'duration', 
                         'event_count', 'anomaly_count', 'is_active']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            
            writer.writeheader()
            for session in self.sessions.values():
                writer.writerow({
                    'session_id': session.session_id,
                    'start_time': session.start_time,
                    'current_state': session.current_state,
                    'duration': session.get_duration(),
                    'event_count': session.get_event_count(),
                    'anomaly_count': session.get_anomaly_count(),
                    'is_active': session.is_active
                })


class EventParser:
    """Parses events from various input formats"""
    
    @staticmethod
    def parse_csv(filename: str) -> List[NetworkEvent]:
        """Parse events from CSV file"""
        events = []
        
        with open(filename, 'r', newline='') as csvfile:
            reader = csv.reader(csvfile)
            header = next(reader)  # Skip header
            
            for row in reader:
                try:
                    event = NetworkEvent.from_csv_row(row)
                    events.append(event)
                except (ValueError, IndexError) as e:
                    print(f"Warning: Skipping invalid row {row}: {e}")
                    continue
        
        # Sort events by timestamp
        events.sort(key=lambda x: x.timestamp)
        return events
    
    @staticmethod
    def export_events_to_csv(events: List[NetworkEvent], filename: str):
        """Export events to CSV file"""
        with open(filename, 'w', newline='') as csvfile:
            fieldnames = ['timestamp', 'session_id', 'src', 'dst', 'event', 'meta']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            
            writer.writeheader()
            for event in events:
                writer.writerow(event.to_dict())


if __name__ == "__main__":
    # Test the event schema and sessionizer
    print("Testing Event Schema and Sessionizer...")
    
    # Create some test events
    events = [
        NetworkEvent(1.0, "session_1", "192.168.1.1", "192.168.1.2", "syn"),
        NetworkEvent(1.1, "session_1", "192.168.1.2", "192.168.1.1", "syn_ack"),
        NetworkEvent(1.2, "session_1", "192.168.1.1", "192.168.1.2", "ack"),
        NetworkEvent(1.3, "session_1", "192.168.1.1", "192.168.1.2", "data"),
        NetworkEvent(1.4, "session_1", "192.168.1.1", "192.168.1.2", "fin"),
        NetworkEvent(1.5, "session_1", "192.168.1.2", "192.168.1.1", "ack"),
    ]
    
    # Test sessionizer
    sessionizer = Sessionizer()
    for event in events:
        sessionizer.add_event(event)
    
    print(f"Created {sessionizer.get_session_count()} session(s)")
    
    # Test CSV export
    EventParser.export_events_to_csv(events, "test_events.csv")
    print("Exported events to test_events.csv")
    
    # Test CSV import
    loaded_events = EventParser.parse_csv("test_events.csv")
    print(f"Loaded {len(loaded_events)} events from CSV")
    
    # Clean up test file
    import os
    os.remove("test_events.csv")
    print("Cleaned up test file")
