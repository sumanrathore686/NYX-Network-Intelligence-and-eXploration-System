from collections import Counter


class TrafficStats: # updates statistics every time a packet arrives

    def __init__(self): # runs when TrafficStats()
        self.total_packets = 0 # variables, packet counter
        self.total_bytes = 0 #bytes counter

        self.protocols = Counter() # protocol counter
        self.destinations = Counter()
        self.ports = Counter()

    def update(self, packet_data):

        self.total_packets += 1
        self.total_bytes += packet_data.get("size", 0)

        protocol = packet_data.get("protocol")

        if protocol:
            self.protocols[protocol] += 1 # for eg: protocol=TCP then self.protocols["TCP"]

        destination = packet_data.get("dst_ip")

        if destination:
            self.destinations[destination] += 1

        destination_port = packet_data.get("dst_port")

        if destination_port:
            self.ports[destination_port] += 1

    def get_summary(self):

        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "protocols": self.protocols,
            "top_destinations": self.destinations.most_common(10),
            "top_ports": self.ports.most_common(10)
        }