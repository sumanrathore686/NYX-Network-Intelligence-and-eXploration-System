
from analysis.traffic_characteristics import TrafficCharacteristics

# Create an object
tracker = TrafficCharacteristics()

# Simulate three captured packets
packets = [
    {
        "size": 500,
        "timestamp": "2026-11-21T10:00:00"
    },
    {
        "size": 200,
        "timestamp": "2026-11-21T10:00:02"
    },
    {
        "size": 800,
        "timestamp": "2026-11-21T10:00:05"
    }
]

directions = ["Inbound", "Outbound", "Inbound"]

# Process each packet
for packet, direction in zip(packets, directions):
    tracker.update(packet, direction)

# Display results
print("\n========== TRAFFIC CHARACTERISTICS ==========")

summary = tracker.get_summary()

for key, value in summary.items():
    print(f"{key}: {value}")
