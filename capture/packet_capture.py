from datetime import datetime

from scapy.all import sniff
from analysis.packet_parser import analyze_packet
from analysis.flow_tracker import FlowTracker
from analysis.protocol_stats import TrafficStats 
from analysis.network_context import(get_local_ip_addresses, classify_traffic_direction)
from analysis.traffic_characteristics import TrafficCharacteristics
from analysis.service_identifier import identify_service
from analysis.traffic_pattern_analyzer import TrafficPatternAnalyzer
from analysis.flow_feature_extractor import FlowFeatureExtractor

flow_tracker=FlowTracker(timeout=60)
traffic_stats=TrafficStats()
traffic_characteristics = TrafficCharacteristics()
traffic_pattern_analyzer = TrafficPatternAnalyzer()
local_ips = get_local_ip_addresses()
flow_feature_extractor = FlowFeatureExtractor()

def packet_callback(packet):

    # Extract packet information
    data = analyze_packet(packet)

    #identify service
    service_info=identify_service(data)

    print("\n======== SERVICE INTELLIGENCE ========")
    print("Service          :",service_info["service"])
    print("Detection Method :",service_info["detection_method"])
    print("Confidence :",service_info["confidence"])
    
    # Update protocol statistics
    traffic_stats.update(data)

    # Identify traffic direction
    direction = classify_traffic_direction(data, local_ips)

    # Traffic Pattern Analysis
    alerts = traffic_pattern_analyzer.analyze(data, direction)
    
    for alert in alerts:
        print("\n========== NYX INVESTIGATION ALERT ==========")
        print("Type        :", alert["type"])
        print("Severity    :", alert["severity"])
        print("Description :", alert["description"])
        print("Evidence    :", alert["evidence"])
        print("Timestamp   :", alert["timestamp"])
        print("=" * 50)

    print("Traffic Direction:", direction)

    # Update traffic characteristics
    traffic_characteristics.update(data, direction)

    # Track network flows
    # Track network flows
    flow = flow_tracker.update_flow(data)
    
    if flow is not None:
    
        features = flow_feature_extractor.update(
            flow, data, direction
        )
    
        print("Updated Flow:", flow)
    
        print("\n======== FLOW FEATURES ========")
    
        print("Flow ID:", features["flow_id"])
        print("Packets:", features["packet_count"])
        print("Total Bytes:", features["total_bytes"])
        print("Duration:", features["duration_seconds"])
        print("Average Packet Size:", features["average_packet_size"])
        print("Packets Per Second:", features["packets_per_second"])
        print("Inbound Bytes:", features["inbound_bytes"])
        print("Outbound Bytes:", features["outbound_bytes"])
    
        print("-" * 50)
print("Starting packet capture...")
print("Press Ctrl+C to stop.\n")

capture_start = datetime.now()
try:
    sniff(prn=packet_callback,store=False)

except KeyboardInterrupt:
    print("\nCapture stopped.")

finally:
    capture_end = datetime.now()
    traffic_pattern_analyzer.cleanup()

    print("\n======== NYX TRAFFIC SUMMARY ========")
    print(traffic_stats.get_summary())

    print("\n======== TRAFFIC CHARACTERISTICS ========")
    print(traffic_characteristics.get_summary(capture_start, capture_end))

    print("\n======== ACTIVE FLOWS ========")
    for flow in flow_tracker.get_active_flows():
        print(flow)

