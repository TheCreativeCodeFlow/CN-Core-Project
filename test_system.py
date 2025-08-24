#!/usr/bin/env python3
"""
Simple Test Script for Network Anomaly Detection System

This script demonstrates the core functionality without requiring the web dashboard.
"""

from fsa_engine import TCPFSA, TCPState, TCPEvent
from event_generator import EventGenerator
from anomaly_detector import AnomalyDetector, AnomalyAnalyzer
from event_schema import EventParser

def main():
    print("🔍 Network Anomaly Detection System - Simple Test")
    print("=" * 60)
    
    # 1. Test FSA Engine
    print("\n1. Testing FSA Engine...")
    fsa = TCPFSA()
    
    # Test normal TCP handshake
    print("   Normal TCP handshake:")
    result = fsa.step(TCPState.START, TCPEvent.SYN)
    print(f"     START + SYN -> {result.next_state.value} (valid: {result.is_valid})")
    
    result = fsa.step(TCPState.SYN_SENT, TCPEvent.SYN_ACK)
    print(f"     SYN_SENT + SYN_ACK -> {result.next_state.value} (valid: {result.is_valid})")
    
    result = fsa.step(TCPState.ESTABLISHED, TCPEvent.ACK)
    print(f"     ESTABLISHED + ACK -> {result.next_state.value} (valid: {result.is_valid})")
    
    # Test anomaly: data before connection
    print("\n   Anomaly: Data before connection established")
    result = fsa.step(TCPState.START, TCPEvent.DATA)
    print(f"     START + DATA -> {result.next_state.value} (valid: {result.is_valid})")
    print(f"     Reason: {result.reason}")
    
    # 2. Generate test events
    print("\n2. Generating test events...")
    generator = EventGenerator()
    
    # Generate a small dataset with anomalies
    events = generator.generate_dataset(num_normal=3, num_anomalies=2)
    print(f"   Generated {len(events)} events across {len(set(e.session_id for e in events))} sessions")
    
    # Show some example events
    print("\n   Example events:")
    for i, event in enumerate(events[:5]):
        print(f"     {i+1}. {event.timestamp:.2f}s: {event.session_id} {event.src} -> {event.dst} {event.event}")
    
    # 3. Test anomaly detection
    print("\n3. Testing anomaly detection...")
    detector = AnomalyDetector(protocol="tcp")
    
    # Process events
    anomalies = detector.process_events(events)
    
    # Get statistics
    stats = detector.get_statistics()
    print(f"   Total events processed: {stats['total_events']}")
    print(f"   Total sessions: {stats['total_sessions']}")
    print(f"   Anomalies detected: {stats['anomaly_count']}")
    print(f"   Anomaly rate: {stats['anomaly_rate']:.1%}")
    
    # 4. Analyze anomalies
    if anomalies:
        print("\n4. Anomaly analysis...")
        analysis = AnomalyAnalyzer.analyze_anomaly_patterns(anomalies)
        
        print(f"   Most common anomaly event: {analysis.get('most_common_event', 'N/A')}")
        print(f"   Most common anomaly state: {analysis.get('most_common_state', 'N/A')}")
        print(f"   Most common severity: {analysis.get('most_common_severity', 'N/A')}")
        
        print("\n   Example anomalies:")
        for i, anomaly in enumerate(anomalies[:3]):
            print(f"     {i+1}. {anomaly.session_id}: {anomaly.reason}")
    
    # 5. Export results
    print("\n5. Exporting results...")
    detector.export_anomalies_to_csv("test_results.csv")
    print("   Anomalies exported to test_results.csv")
    
    # 6. Test CSV parsing
    print("\n6. Testing CSV parsing...")
    try:
        parsed_events = EventParser.parse_csv("test_results.csv")
        print(f"   Successfully parsed {len(parsed_events)} anomalies from CSV")
    except Exception as e:
        print(f"   CSV parsing error: {e}")
    
    print("\n✅ Test completed successfully!")
    print("\n📊 Generated files:")
    print("   - test_results.csv (detection results)")
    
    print("\n🚀 To run the full demo:")
    print("   python main.py --demo")
    
    print("\n🌐 To start the web dashboard:")
    print("   python main.py --dashboard")

if __name__ == "__main__":
    main()
