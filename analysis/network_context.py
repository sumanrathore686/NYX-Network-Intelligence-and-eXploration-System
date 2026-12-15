import ipaddress 
import psutil
import socket

def classify_ip(ip):
    address = ipaddress.ip_address(ip)
    if address.is_multicast:
        return "Multicast"
    if address.is_loopback:
        return "Loopback"
    if address.is_private:
        return "Private"
    if address.is_link_local:
        return "Link-local"
    if address.is_reserved:
        return "Reserved"
    return "Public"


def get_interface_addresses():

    interfaces = psutil.net_if_addrs()
    interface_stats = psutil.net_if_stats()

    for interface_name, addresses in interfaces.items():

        stats = interface_stats.get(interface_name)

        status = "Up" if stats and stats.isup else "Down"

        print(f"\nInterface: {interface_name}")
        print(f"Status: {status}")

        for address in addresses:

            if address.family == socket.AF_INET:
                ip = ipaddress.ip_address(address.address)

                if ip.is_link_local:
                    print("IPv4:", address.address, "(Link-local)")
                else:
                    print("IPv4:", address.address)

            elif address.family == socket.AF_INET6:
                ip = ipaddress.ip_address(address.address.split("%")[0])

                if ip.is_link_local:
                    print("IPv6:", address.address, "(Link-local)")
                else:
                    print("IPv6:", address.address)


def get_local_ip_addresses():

    local_ips = set()

    interfaces = psutil.net_if_addrs() # returns a dictionary of network interfaces and their addresses

    for addresses in interfaces.values():

        for address in addresses:

            if address.family in (socket.AF_INET, socket.AF_INET6):

                ip = address.address.split("%")[0]
                local_ips.add(ip)

    return local_ips


def get_local_networks():
    networks = set()
    for addresses in psutil.net_if_addrs().values():
        for address in addresses:
            if address.family not in (socket.AF_INET, socket.AF_INET6):
                continue
            try:
                interface = ipaddress.ip_interface(
                    f"{address.address.split('%')[0]}/{address.netmask}"
                )
            except (TypeError, ValueError):
                continue
            if (
                interface.network.prefixlen > 0
                and not interface.ip.is_unspecified
                and not interface.ip.is_multicast
            ):
                networks.add(interface.network)
    return networks


def classify_traffic_direction(packet_data, local_ips):

    src_ip = packet_data.get("src_ip")
    dst_ip = packet_data.get("dst_ip")

    if not src_ip or not dst_ip:
        return "Unknown"

    try:
        src = ipaddress.ip_address(src_ip)
        dst = ipaddress.ip_address(dst_ip)
    except ValueError:
        return "Unknown"

    if src.is_multicast or dst.is_multicast:
        return "Multicast"
    if src.is_loopback and dst.is_loopback:
        return "Host-local"
    if src_ip == dst_ip:
        return "Host-local"
    if str(src) == "255.255.255.255" or str(dst) == "255.255.255.255":
        return "Broadcast"

    src_is_local = src_ip in local_ips
    dst_is_local = dst_ip in local_ips

    if src_is_local and dst_is_local:
        return "Local"

    elif src_is_local:
        return "Outbound"

    elif dst_is_local:
        return "Inbound"

    else:
        return "Other/Unknown"

