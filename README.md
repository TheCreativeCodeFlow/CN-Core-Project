# 🔍 Network Anomaly Detection System

A prototype system that models network sessions using Finite State Automata (FSA) to detect anomalous behavior in network traffic. This system ingests sequences of events, maintains per-session state, and flags illegal/abnormal transitions with detailed explanations.

## 🎯 Project Overview

This system demonstrates how Finite State Automata can be used to enforce network protocol semantics and detect various types of anomalies:

- **Invalid state transitions** (e.g., data before connection establishment)
- **Protocol violations** (e.g., duplicate SYN packets, RST attacks)
- **Incomplete sessions** (e.g., missing final ACK)
- **Timing anomalies** (e.g., session timeouts)

## 🏗️ Architecture

The system is built with a modular architecture:

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Event Source  │───▶│   Sessionizer   │───▶│   FSA Engine    │
│   (CSV/Stream)  │    │                 │    │                 │
└─────────────────┘    └─────────────────┘    └─────────────────┘
                                │                       │
                                ▼                       ▼
                       ┌─────────────────┐    ┌─────────────────┐
                       │   Anomaly       │    │   Dashboard     │
                       │   Detector      │    │   (Visualization)│
                       └─────────────────┘    └─────────────────┘
```

### Core Components

1. **FSA Engine** (`fsa_engine.py`)
   - Implements TCP-like and HTTP-like Finite State Automata
   - Defines valid state transitions and event alphabet
   - Provides deterministic transition function δ(state, event) → next_state

2. **Event Schema** (`event_schema.py`)
   - Defines standardized event format for all network events
   - Handles sessionization and event grouping
   - Manages CSV import/export functionality

3. **Anomaly Detector** (`anomaly_detector.py`)
   - Processes events through the FSA
   - Detects and records anomalies with full context
   - Maintains detection statistics and metrics

4. **Event Generator** (`event_generator.py`)
   - Creates synthetic network events for testing
   - Generates both normal and anomalous sessions
   - Supports various anomaly types and rates

5. **Dashboard** (`dashboard.py`)
   - Web-based visualization interface using Dash
   - Real-time metrics and anomaly display
   - Interactive FSA graph visualization

## 🚀 Quick Start

### Prerequisites

- Python 3.8+
- pip (Python package installer)

### Installation

1. **Clone or download the project files**

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the complete demo:**
   ```bash
   python main.py --demo
   ```

4. **Start the web dashboard:**
   ```bash
   python main.py --dashboard
   ```
   Then open http://localhost:8050 in your browser

## 📊 FSA Models

### TCP-like Protocol

**States:**
- `START` → `SYN_SENT` → `ESTABLISHED` → `DATA` → `FIN_WAIT` → `CLOSED`

**Events:**
- `syn`, `syn_ack`, `ack`, `data`, `fin`, `rst`

**Valid Transitions:**
- `START + syn` → `SYN_SENT`
- `SYN_SENT + syn_ack` → `ESTABLISHED`
- `ESTABLISHED + data` → `DATA`
- `DATA + fin` → `FIN_WAIT`
- `FIN_WAIT + ack` → `CLOSED`

**Anomaly Examples:**
- `START + data` → **ERROR** (data before connection)
- `SYN_SENT + data` → **ERROR** (data before handshake complete)
- `ESTABLISHED + syn` → **ERROR** (duplicate SYN)

### HTTP-like Protocol

**States:**
- `START` → `REQ_SENT` → `RESP_RECEIVED` → `COMPLETE`

**Events:**
- `req`, `resp_2xx`, `resp_4xx`, `resp_5xx`, `timeout`

## 🧪 Testing and Usage

### Command Line Interface

The system provides a comprehensive CLI for testing different components:

```bash
# Run complete system demonstration
python main.py --demo

# Start web dashboard
python main.py --dashboard

# Test individual components
python main.py --test-fsa          # Test FSA engine
python main.py --test-generation   # Test event generation
python main.py --test-detection    # Test anomaly detection
python main.py --test-parsing      # Test CSV parsing
```

### Event Generation

Generate synthetic datasets with different anomaly rates:

```python
from event_generator import EventGenerator

generator = EventGenerator()

# Low anomaly rate (good baseline)
low_anomaly_events = generator.generate_low_anomaly_dataset()

# High anomaly rate (for testing detection)
high_anomaly_events = generator.generate_high_anomaly_dataset()

# Mixed anomaly types
mixed_events = generator.generate_mixed_dataset()
```

### Anomaly Detection

Process events and detect anomalies:

```python
from anomaly_detector import AnomalyDetector
from event_schema import EventParser

# Create detector
detector = AnomalyDetector(protocol="tcp")

# Load events from CSV
events = EventParser.parse_csv("network_events.csv")

# Process events and detect anomalies
anomalies = detector.process_events(events)

# Get statistics
stats = detector.get_statistics()
print(f"Detected {stats['anomaly_count']} anomalies")
```

## 📁 File Structure

```
Core Project Testing/
├── README.md                 # This file
├── requirements.txt          # Python dependencies
├── main.py                  # Main application entry point
├── fsa_engine.py            # Finite State Automaton engine
├── event_schema.py          # Event schema and sessionizer
├── anomaly_detector.py      # Anomaly detection logic
├── event_generator.py       # Synthetic event generation
├── dashboard.py             # Web dashboard application
├── low_anomaly_dataset.csv  # Generated baseline dataset
├── high_anomaly_dataset.csv # Generated high anomaly dataset
├── mixed_dataset.csv        # Generated mixed dataset
└── detected_anomalies.csv   # Detection results
```

## 🔍 Anomaly Types Detected

### Primary Anomalies (Deterministic)

1. **Invalid Transitions**
   - Event not allowed in current state
   - Example: `START + data` → ERROR

2. **Protocol Violations**
   - Duplicate SYN packets
   - Data before connection establishment
   - RST attacks during data transfer

3. **Incomplete Sessions**
   - Missing final ACK after FIN
   - Sessions stuck in non-terminal states

### Secondary Anomalies (Optional)

1. **Timing Anomalies**
   - Session timeouts
   - Unusual inter-arrival times

2. **Frequency Anomalies**
   - Unusually high event rates
   - Suspicious patterns

## 📈 Dashboard Features

The web dashboard provides:

- **Real-time KPIs**: Total events, sessions, anomalies, anomaly rate
- **Anomalies Timeline**: Time-series visualization of detected anomalies
- **Session State Distribution**: Pie chart showing current session states
- **FSA Transition Graph**: Interactive visualization of the state machine
- **Anomalies Table**: Detailed list of detected anomalies with explanations
- **Session Inspector**: Overview of individual session states and events

## 🎯 Demo Script

For presentations and demonstrations:

1. **Start with baseline**: Generate low anomaly dataset
2. **Show normal behavior**: Demonstrate valid state transitions
3. **Introduce anomalies**: Generate high anomaly dataset
4. **Explain detection**: Show how FSA flags violations
5. **Analyze results**: Review anomaly patterns and statistics

## 🔧 Customization

### Adding New Protocols

To add support for a new protocol:

1. Define states and events in `fsa_engine.py`
2. Implement transition function
3. Add to `AnomalyDetector` protocol selection

### Custom Anomaly Rules

Extend anomaly detection by:

1. Adding new anomaly types in `anomaly_detector.py`
2. Implementing custom detection logic
3. Updating severity classifications

## 📊 Performance Metrics

The system tracks:

- **Precision**: True Positives / (True Positives + False Positives)
- **Recall**: True Positives / (True Positives + False Negatives)
- **F1 Score**: Harmonic mean of precision and recall
- **Processing Time**: Events per second throughput
- **Memory Usage**: Active sessions and event storage

## 🚧 Limitations and Future Work

### Current Limitations

- Single protocol per detector instance
- Basic timeout handling
- Limited statistical anomaly detection
- No machine learning integration

### Future Extensions

1. **Multi-protocol Support**
   - Automatic protocol detection
   - Multiple FSA instances

2. **Advanced Detection**
   - Machine learning classifiers
   - Behavioral analysis
   - Threat intelligence integration

3. **Real-time Processing**
   - Stream processing capabilities
   - Real network packet parsing
   - Live monitoring dashboards

4. **Scalability**
   - Distributed processing
   - Database persistence
   - API endpoints

## 🧪 Testing Strategy

### Test Cases

1. **Happy Path**: Normal sessions should produce zero anomalies
2. **Early Data**: Data before SYN_ACK should be flagged
3. **Missing ACK**: Incomplete teardown should be detected
4. **RST Attacks**: Connection resets should be flagged
5. **Duplicate Events**: Protocol violations should be caught

### Validation

- Deterministic test cases with known outcomes
- Ground truth datasets for accuracy measurement
- Performance benchmarking for scalability testing

## 📚 References

- **Finite State Automata**: Mathematical models for protocol validation
- **Network Security**: Anomaly detection in network traffic
- **Protocol Analysis**: Understanding network protocol semantics
- **Data Visualization**: Interactive dashboards for security monitoring

## 🤝 Contributing

This is a prototype system designed for educational and demonstration purposes. Feel free to:

- Extend the FSA models
- Add new anomaly types
- Improve the visualization
- Optimize performance
- Add real network packet parsing

## 📄 License

This project is provided as-is for educational and demonstration purposes.

---

**🎓 Perfect for:**
- Computer Science students studying automata theory
- Network security researchers
- Protocol analysis demonstrations
- Security monitoring system prototypes
- Academic presentations and vivas

**🔍 Key Benefits:**
- **Deterministic**: Every anomaly has a clear, explainable reason
- **Visual**: Interactive dashboard for understanding FSA behavior
- **Extensible**: Modular design for adding new protocols
- **Educational**: Demonstrates core concepts clearly
- **Practical**: Generates realistic test data and results
