"""
Main Application Entry Point

This script demonstrates the complete network anomaly detection system
and provides a command-line interface for testing.
"""

import argparse
import sys
import time
from pathlib import Path

from fsa_engine import TCPFSA, HTTPFSA, TCPState, TCPEvent, HTTPState, HTTPEvent
from event_schema import EventParser, NetworkEvent
from anomaly_detector import AnomalyDetector, AnomalyAnalyzer
from event_generator import EventGenerator
from dashboard import NetworkAnomalyDashboard


def test_fsa_engine():
    """Test the FSA engine with sample transitions"""
    print("🔧 Testing FSA Engine...")
    
    # Test TCP FSA
    print("\n📡 Testing TCP-like FSA:")
    tcp_fsa = TCPFSA()
    
    # Test valid transitions
    print("  Testing valid transitions:")
    result = tcp_fsa.step(tcp_fsa.start_state, TCPEvent.SYN)
    print(f"    START + SYN -> {result.next_state.value} (valid: {result.is_valid})")
    
    result = tcp_fsa.step(TCPState.SYN_SENT, TCPEvent.SYN_ACK)
    print(f"    SYN_SENT + SYN_ACK -> {result.next_state.value} (valid: {result.is_valid})")
    
    # Test invalid transitions
    print("  Testing invalid transitions:")
    result = tcp_fsa.step(TCPState.START, TCPEvent.DATA)
    print(f"    START + DATA -> {result.next_state.value} (valid: {result.is_valid})")
    print(f"    Reason: {result.reason}")
    
    # Test HTTP FSA
    print("\n🌐 Testing HTTP-like FSA:")
    http_fsa = HTTPFSA()
    
    result = http_fsa.step(http_fsa.start_state, HTTPEvent.REQ)
    print(f"    START + REQ -> {result.next_state.value} (valid: {result.is_valid})")
    
    print("✅ FSA Engine tests completed\n")


def test_event_generation():
    """Test event generation and create sample datasets"""
    print("🎲 Testing Event Generation...")
    
    generator = EventGenerator()
    
    # Generate different types of datasets
    print("  Generating low anomaly dataset...")
    low_anomaly_events = generator.generate_low_anomaly_dataset()
    print(f"    Generated {len(low_anomaly_events)} events")
    
    print("  Generating high anomaly dataset...")
    high_anomaly_events = generator.generate_high_anomaly_dataset()
    print(f"    Generated {len(high_anomaly_events)} events")
    
    print("  Generating mixed dataset...")
    mixed_events = generator.generate_mixed_dataset()
    print(f"    Generated {len(mixed_events)} events")
    
    # Export datasets
    print("  Exporting datasets...")
    EventParser.export_events_to_csv(low_anomaly_events, "low_anomaly_dataset.csv")
    EventParser.export_events_to_csv(high_anomaly_events, "high_anomaly_dataset.csv")
    EventParser.export_events_to_csv(mixed_events, "mixed_dataset.csv")
    print("    Datasets exported to CSV files")
    
    print("✅ Event Generation tests completed\n")


def test_anomaly_detection():
    """Test the complete anomaly detection pipeline"""
    print("🚨 Testing Anomaly Detection...")
    
    # Create detector
    detector = AnomalyDetector(protocol="tcp")
    
    # Generate test events
    generator = EventGenerator()
    test_events = generator.generate_mixed_dataset()
    
    print(f"  Processing {len(test_events)} events...")
    
    # Process events
    start_time = time.time()
    anomalies = detector.process_events(test_events)
    processing_time = time.time() - start_time
    
    # Get statistics
    stats = detector.get_statistics()
    
    print(f"  Processing completed in {processing_time:.3f} seconds")
    print(f"  Total events: {stats['total_events']}")
    print(f"  Total sessions: {stats['total_sessions']}")
    print(f"  Anomalies detected: {stats['anomaly_count']}")
    print(f"  Anomaly rate: {stats['anomaly_rate']:.1%}")
    
    # Analyze anomalies
    if anomalies:
        print("\n  Anomaly Analysis:")
        analysis = AnomalyAnalyzer.analyze_anomaly_patterns(anomalies)
        
        print(f"    Most common event causing anomalies: {analysis.get('most_common_event', 'N/A')}")
        print(f"    Most common state for anomalies: {analysis.get('most_common_state', 'N/A')}")
        print(f"    Most common severity: {analysis.get('most_common_severity', 'N/A')}")
        
        # Show some example anomalies
        print("\n  Example Anomalies:")
        for i, anomaly in enumerate(anomalies[:3]):
            print(f"    {i+1}. {anomaly.session_id}: {anomaly.reason}")
    
    # Export anomalies
    detector.export_anomalies_to_csv("detected_anomalies.csv")
    print("    Anomalies exported to detected_anomalies.csv")
    
    print("✅ Anomaly Detection tests completed\n")


def test_csv_parsing():
    """Test CSV parsing functionality"""
    print("📁 Testing CSV Parsing...")
    
    # Generate a small dataset
    generator = EventGenerator()
    events = generator.generate_dataset(num_normal=2, num_anomalies=1)
    
    # Export to CSV
    csv_filename = "test_parsing.csv"
    EventParser.export_events_to_csv(events, csv_filename)
    print(f"  Exported {len(events)} events to {csv_filename}")
    
    # Parse from CSV
    parsed_events = EventParser.parse_csv(csv_filename)
    print(f"  Parsed {len(parsed_events)} events from {csv_filename}")
    
    # Verify parsing
    if len(events) == len(parsed_events):
        print("  ✅ Parsing successful - event counts match")
    else:
        print("  ❌ Parsing failed - event counts don't match")
    
    # Clean up
    import os
    os.remove(csv_filename)
    print(f"  Cleaned up {csv_filename}")
    
    print("✅ CSV Parsing tests completed\n")


def run_demo():
    """Run a complete demonstration of the system"""
    print("🎬 Running Complete System Demo...")
    
    # Test all components
    test_fsa_engine()
    test_event_generation()
    test_anomaly_detection()
    test_csv_parsing()
    
    print("🎉 Demo completed successfully!")
    print("\n📊 Generated files:")
    print("  - low_anomaly_dataset.csv (baseline dataset)")
    print("  - high_anomaly_dataset.csv (high anomaly rate)")
    print("  - mixed_dataset.csv (mixed anomaly types)")
    print("  - detected_anomalies.csv (detection results)")
    
    print("\n🚀 To start the dashboard, run:")
    print("  python dashboard.py")
    
    print("\n📚 For more information, see the README.md file")


def start_dashboard():
    """Start the web dashboard"""
    print("🌐 Starting Network Anomaly Detection Dashboard...")
    print("  Dashboard will be available at: http://localhost:8050")
    print("  Press Ctrl+C to stop the dashboard")
    
    try:
        dashboard = NetworkAnomalyDashboard()
        dashboard.run(debug=False, port=8050)
    except KeyboardInterrupt:
        print("\n🛑 Dashboard stopped by user")
    except Exception as e:
        print(f"\n❌ Error starting dashboard: {e}")


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="Network Anomaly Detection System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --demo              # Run complete system demo
  python main.py --dashboard         # Start web dashboard
  python main.py --test-fsa          # Test FSA engine only
  python main.py --test-generation   # Test event generation only
  python main.py --test-detection    # Test anomaly detection only
        """
    )
    
    parser.add_argument(
        "--demo", 
        action="store_true", 
        help="Run complete system demonstration"
    )
    
    parser.add_argument(
        "--dashboard", 
        action="store_true", 
        help="Start the web dashboard"
    )
    
    parser.add_argument(
        "--test-fsa", 
        action="store_true", 
        help="Test FSA engine only"
    )
    
    parser.add_argument(
        "--test-generation", 
        action="store_true", 
        help="Test event generation only"
    )
    
    parser.add_argument(
        "--test-detection", 
        action="store_true", 
        help="Test anomaly detection only"
    )
    
    parser.add_argument(
        "--test-parsing", 
        action="store_true", 
        help="Test CSV parsing only"
    )
    
    args = parser.parse_args()
    
    # If no arguments provided, show help
    if not any(vars(args).values()):
        parser.print_help()
        return
    
    print("🔍 Network Anomaly Detection System")
    print("=" * 50)
    
    try:
        if args.demo:
            run_demo()
        elif args.dashboard:
            start_dashboard()
        elif args.test_fsa:
            test_fsa_engine()
        elif args.test_generation:
            test_event_generation()
        elif args.test_detection:
            test_anomaly_detection()
        elif args.test_parsing:
            test_csv_parsing()
        
    except KeyboardInterrupt:
        print("\n🛑 Operation interrupted by user")
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
