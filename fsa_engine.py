"""
Finite State Automaton Engine for Network Session Analysis

This module implements a deterministic finite state automaton (DFSA) for modeling
network protocol sessions and detecting anomalous state transitions.
"""

from typing import Dict, List, Set, Tuple, Optional
from dataclasses import dataclass
from enum import Enum
import json


class TCPState(Enum):
    """TCP-like protocol states"""
    START = "START"
    SYN_SENT = "SYN_SENT"
    ESTABLISHED = "ESTABLISHED"
    DATA = "DATA"
    FIN_WAIT = "FIN_WAIT"
    CLOSED = "CLOSED"
    ERROR = "ERROR"


class TCPEvent(Enum):
    """TCP-like protocol events"""
    SYN = "syn"
    SYN_ACK = "syn_ack"
    DATA = "data"
    FIN = "fin"
    ACK = "ack"
    RST = "rst"


@dataclass
class TransitionResult:
    """Result of a state transition"""
    next_state: TCPState
    is_valid: bool
    reason: str
    expected_events: List[str]


class TCPFSA:
    """
    TCP-like Finite State Automaton
    
    States: START -> SYN_SENT -> ESTABLISHED -> DATA -> FIN_WAIT -> CLOSED
    Events: syn, syn_ack, data, fin, ack, rst
    """
    
    def __init__(self):
        # Define the transition function δ(state, event) -> next_state
        self.transitions = {
            # START state transitions
            (TCPState.START, TCPEvent.SYN): TCPState.SYN_SENT,
            (TCPState.START, TCPEvent.RST): TCPState.ERROR,
            
            # SYN_SENT state transitions
            (TCPState.SYN_SENT, TCPEvent.SYN_ACK): TCPState.ESTABLISHED,
            (TCPState.SYN_SENT, TCPEvent.RST): TCPState.CLOSED,
            (TCPState.SYN_SENT, TCPEvent.SYN): TCPState.ERROR,  # Duplicate SYN
            (TCPState.SYN_SENT, TCPEvent.DATA): TCPState.ERROR,  # Data before connection
            (TCPState.SYN_SENT, TCPEvent.FIN): TCPState.ERROR,   # FIN before connection
            (TCPState.SYN_SENT, TCPEvent.ACK): TCPState.ERROR,   # ACK without SYN_ACK
            
            # ESTABLISHED state transitions
            (TCPState.ESTABLISHED, TCPEvent.DATA): TCPState.DATA,
            (TCPState.ESTABLISHED, TCPEvent.FIN): TCPState.FIN_WAIT,
            (TCPState.ESTABLISHED, TCPEvent.RST): TCPState.CLOSED,
            (TCPState.ESTABLISHED, TCPEvent.SYN): TCPState.ERROR,  # New SYN on established
            (TCPState.ESTABLISHED, TCPEvent.SYN_ACK): TCPState.ERROR,  # SYN_ACK on established
            
            # DATA state transitions
            (TCPState.DATA, TCPEvent.DATA): TCPState.DATA,  # Stay in DATA state
            (TCPState.DATA, TCPEvent.FIN): TCPState.FIN_WAIT,
            (TCPState.DATA, TCPEvent.RST): TCPState.CLOSED,
            (TCPState.DATA, TCPEvent.SYN): TCPState.ERROR,
            (TCPState.DATA, TCPEvent.SYN_ACK): TCPState.ERROR,
            
            # FIN_WAIT state transitions
            (TCPState.FIN_WAIT, TCPEvent.ACK): TCPState.CLOSED,
            (TCPState.FIN_WAIT, TCPEvent.RST): TCPState.CLOSED,
            (TCPState.FIN_WAIT, TCPEvent.DATA): TCPState.ERROR,  # Data after FIN
            (TCPState.FIN_WAIT, TCPEvent.SYN): TCPState.ERROR,
            (TCPState.FIN_WAIT, TCPEvent.SYN_ACK): TCPState.ERROR,
            
            # CLOSED state transitions (terminal state)
            (TCPState.CLOSED, TCPEvent.SYN): TCPState.ERROR,  # Any event after CLOSED is error
            (TCPState.CLOSED, TCPEvent.SYN_ACK): TCPState.ERROR,
            (TCPState.CLOSED, TCPEvent.DATA): TCPState.ERROR,
            (TCPState.CLOSED, TCPEvent.FIN): TCPState.ERROR,
            (TCPState.CLOSED, TCPEvent.ACK): TCPState.ERROR,
            (TCPState.CLOSED, TCPEvent.RST): TCPState.ERROR,
            
            # ERROR state transitions (terminal error state)
            (TCPState.ERROR, TCPEvent.SYN): TCPState.ERROR,  # Any event after ERROR is error
            (TCPState.ERROR, TCPEvent.SYN_ACK): TCPState.ERROR,
            (TCPState.ERROR, TCPEvent.DATA): TCPState.ERROR,
            (TCPState.ERROR, TCPEvent.FIN): TCPState.ERROR,
            (TCPState.ERROR, TCPEvent.ACK): TCPState.ERROR,
            (TCPState.ERROR, TCPEvent.RST): TCPState.ERROR,
        }
        
        # Define start and accept states
        self.start_state = TCPState.START
        self.accept_states = {TCPState.CLOSED}
        self.error_states = {TCPState.ERROR}
        
        # Define expected events for each state (for human-readable error messages)
        self.expected_events = {
            TCPState.START: [TCPEvent.SYN],
            TCPState.SYN_SENT: [TCPEvent.SYN_ACK, TCPEvent.RST],
            TCPState.ESTABLISHED: [TCPEvent.DATA, TCPEvent.FIN, TCPEvent.RST],
            TCPState.DATA: [TCPEvent.DATA, TCPEvent.FIN, TCPEvent.RST],
            TCPState.FIN_WAIT: [TCPEvent.ACK, TCPEvent.RST],
            TCPState.CLOSED: [],  # No events expected
            TCPState.ERROR: [],   # No events expected
        }
    
    def step(self, current_state: TCPState, event: TCPEvent) -> TransitionResult:
        """
        Execute one step of the FSA
        
        Args:
            current_state: Current state of the session
            event: Incoming event
            
        Returns:
            TransitionResult with next state, validity, reason, and expected events
        """
        # Check if transition is defined
        if (current_state, event) in self.transitions:
            next_state = self.transitions[(current_state, event)]
            is_valid = next_state not in self.error_states
            
            if is_valid:
                reason = f"Valid transition: {current_state.value} + {event.value} -> {next_state.value}"
            else:
                reason = f"Invalid transition: {current_state.value} + {event.value} -> {next_state.value}"
            
            expected = [e.value for e in self.expected_events[current_state]]
            
            return TransitionResult(
                next_state=next_state,
                is_valid=is_valid,
                reason=reason,
                expected_events=expected
            )
        else:
            # Undefined transition - this is always an error
            expected = [e.value for e in self.expected_events[current_state]]
            reason = f"Undefined transition: {current_state.value} + {event.value}. Expected: {expected}"
            
            return TransitionResult(
                next_state=TCPState.ERROR,
                is_valid=False,
                reason=reason,
                expected_events=expected
            )
    
    def is_accept_state(self, state: TCPState) -> bool:
        """Check if a state is an accept state"""
        return state in self.accept_states
    
    def is_error_state(self, state: TCPState) -> bool:
        """Check if a state is an error state"""
        return state in self.error_states
    
    def get_expected_events(self, state: TCPState) -> List[str]:
        """Get list of expected events for a given state"""
        return [e.value for e in self.expected_events.get(state, [])]
    
    def get_transition_graph(self) -> Dict:
        """Get the transition graph for visualization"""
        graph = {
            "nodes": [{"id": state.value, "label": state.value} for state in TCPState],
            "edges": []
        }
        
        for (from_state, event), to_state in self.transitions.items():
            edge = {
                "from": from_state.value,
                "to": to_state.value,
                "label": event.value,
                "is_valid": to_state not in self.error_states
            }
            graph["edges"].append(edge)
        
        return graph


# HTTP-like FSA for comparison
class HTTPState(Enum):
    """HTTP-like protocol states"""
    START = "START"
    REQ_SENT = "REQ_SENT"
    RESP_RECEIVED = "RESP_RECEIVED"
    COMPLETE = "COMPLETE"
    ERROR = "ERROR"


class HTTPEvent(Enum):
    """HTTP-like protocol events"""
    REQ = "req"
    RESP_2XX = "resp_2xx"
    RESP_4XX = "resp_4xx"
    RESP_5XX = "resp_5xx"
    TIMEOUT = "timeout"


class HTTPFSA:
    """
    HTTP-like Finite State Automaton
    
    States: START -> REQ_SENT -> RESP_RECEIVED -> COMPLETE
    Events: req, resp_2xx, resp_4xx, resp_5xx, timeout
    """
    
    def __init__(self):
        self.transitions = {
            (HTTPState.START, HTTPEvent.REQ): HTTPState.REQ_SENT,
            (HTTPState.REQ_SENT, HTTPEvent.RESP_2XX): HTTPState.RESP_RECEIVED,
            (HTTPState.REQ_SENT, HTTPEvent.RESP_4XX): HTTPState.RESP_RECEIVED,
            (HTTPState.REQ_SENT, HTTPEvent.RESP_5XX): HTTPState.RESP_RECEIVED,
            (HTTPState.REQ_SENT, HTTPEvent.TIMEOUT): HTTPState.ERROR,
            (HTTPState.RESP_RECEIVED, HTTPEvent.REQ): HTTPState.COMPLETE,
        }
        
        self.start_state = HTTPState.START
        self.accept_states = {HTTPState.COMPLETE}
        self.error_states = {HTTPState.ERROR}
        
        self.expected_events = {
            HTTPState.START: [HTTPEvent.REQ],
            HTTPState.REQ_SENT: [HTTPEvent.RESP_2XX, HTTPEvent.RESP_4XX, HTTPEvent.RESP_5XX, HTTPEvent.TIMEOUT],
            HTTPState.RESP_RECEIVED: [HTTPEvent.REQ],
            HTTPState.COMPLETE: [],
            HTTPState.ERROR: [],
        }
    
    def step(self, current_state: HTTPState, event: HTTPEvent) -> TransitionResult:
        """Execute one step of the HTTP FSA"""
        if (current_state, event) in self.transitions:
            next_state = self.transitions[(current_state, event)]
            is_valid = next_state not in self.error_states
            
            if is_valid:
                reason = f"Valid transition: {current_state.value} + {event.value} -> {next_state.value}"
            else:
                reason = f"Invalid transition: {current_state.value} + {event.value} -> {next_state.value}"
            
            expected = [e.value for e in self.expected_events[current_state]]
            
            return TransitionResult(
                next_state=next_state,
                is_valid=is_valid,
                reason=reason,
                expected_events=expected
            )
        else:
            expected = [e.value for e in self.expected_events[current_state]]
            reason = f"Undefined transition: {current_state.value} + {event.value}. Expected: {expected}"
            
            return TransitionResult(
                next_state=HTTPState.ERROR,
                is_valid=False,
                reason=reason,
                expected_events=expected
            )
    
    def is_accept_state(self, state: HTTPState) -> bool:
        return state in self.accept_states
    
    def is_error_state(self, state: HTTPState) -> bool:
        return state in self.error_states
    
    def get_expected_events(self, state: HTTPState) -> List[str]:
        return [e.value for e in self.expected_events.get(state, [])]
    
    def get_transition_graph(self) -> Dict:
        """Get the transition graph for visualization"""
        graph = {
            "nodes": [{"id": state.value, "label": state.value} for state in HTTPState],
            "edges": []
        }
        
        for (from_state, event), to_state in self.transitions.items():
            edge = {
                "from": from_state.value,
                "to": to_state.value,
                "label": event.value,
                "is_valid": to_state not in self.error_states
            }
            graph["edges"].append(edge)
        
        return graph


if __name__ == "__main__":
    # Test the FSA
    fsa = TCPFSA()
    
    # Test valid transitions
    result = fsa.step(TCPState.START, TCPEvent.SYN)
    print(f"START + SYN -> {result.next_state.value} (valid: {result.is_valid})")
    
    result = fsa.step(TCPState.SYN_SENT, TCPEvent.SYN_ACK)
    print(f"SYN_SENT + SYN_ACK -> {result.next_state.value} (valid: {result.is_valid})")
    
    # Test invalid transitions
    result = fsa.step(TCPState.START, TCPEvent.DATA)
    print(f"START + DATA -> {result.next_state.value} (valid: {result.is_valid})")
    print(f"Reason: {result.reason}")
    
    # Get transition graph
    graph = fsa.get_transition_graph()
    print(f"\nTransition graph has {len(graph['nodes'])} nodes and {len(graph['edges'])} edges")
