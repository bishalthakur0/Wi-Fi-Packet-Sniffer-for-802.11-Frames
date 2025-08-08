# Wi-Fi Packet Sniffer for 802.11 Frames

import scapy.all as scapy
import time
from collections import defaultdict

# Global dictionary to store deauthentication frame counts per source MAC
deauth_counts = defaultdict(lambda: {'count': 0, 'last_seen': 0})
DEAUTH_THRESHOLD = 10  # Number of deauth frames to trigger an alert
DEAUTH_TIME_WINDOW = 5  # Time window in seconds for deauth detection

# Global dictionary to store BSSIDs seen for each SSID for spoofing detection
ssid_bssid_map = defaultdict(set)

def sniff_packets(interface):
    print(f"[*] Starting packet sniffing on interface: {interface}")
    scapy.sniff(iface=interface, store=False, prn=process_packet)

def process_packet(packet):
    # This function will be expanded to parse 802.11 frames
    if packet.haslayer(scapy.Dot11):
        print("\n[*] Detected 802.11 Frame:")
        # Management Frames
        if packet.type == 0:
            if packet.subtype == 8:  # Beacon Frame
                print("  Type: Management (Beacon Frame)")
                print(f"    SSID: {packet.info.decode('utf-8')}")
                print(f"    BSSID: {packet.addr2}")
                # Add more details like supported rates, security type if needed

                # Spoofing detection for Beacon frames
                ssid = packet.info.decode('utf-8')
                bssid = packet.addr2
                if bssid not in ssid_bssid_map[ssid]:
                    if len(ssid_bssid_map[ssid]) > 0:
                        print(f"[!!!] POSSIBLE SPOOFING DETECTED: SSID '{ssid}' seen from multiple BSSIDs!")
                        print(f"      Existing BSSIDs: {', '.join(ssid_bssid_map[ssid])}")
                        print(f"      New BSSID: {bssid}")
                    ssid_bssid_map[ssid].add(bssid)
            elif packet.subtype == 4:  # Probe Request
                print("  Type: Management (Probe Request)")
                print(f"    Client MAC: {packet.addr2}")
                print(f"    SSID: {packet.info.decode('utf-8') if packet.info else 'Broadcast'}")
            elif packet.subtype == 5:  # Probe Response
                print("  Type: Management (Probe Response)")
                print(f"    AP MAC: {packet.addr2}")
                print(f"    Client MAC: {packet.addr1}")
                print(f"    SSID: {packet.info.decode('utf-8')}")

                # Spoofing detection for Probe Response frames
                ssid = packet.info.decode('utf-8')
                bssid = packet.addr2
                if bssid not in ssid_bssid_map[ssid]:
                    if len(ssid_bssid_map[ssid]) > 0:
                        print(f"[!!!] POSSIBLE SPOOFING DETECTED: SSID '{ssid}' seen from multiple BSSIDs!")
                        print(f"      Existing BSSIDs: {', '.join(ssid_bssid_map[ssid])}")
                        print(f"      New BSSID: {bssid}")
                    ssid_bssid_map[ssid].add(bssid)
            elif packet.subtype == 11: # Authentication Frame
                print("  Type: Management (Authentication Frame)")
                print(f"    Source MAC: {packet.addr2}")
                print(f"    Destination MAC: {packet.addr1}")
        # Control Frames (e.g., Deauthentication)
        elif packet.type == 1:
            if packet.subtype == 12: # Deauthentication Frame
                print("  Type: Control (Deauthentication Frame)")
                print(f"    Source MAC: {packet.addr2}")
                print(f"    Destination MAC: {packet.addr1}")
                print(f"    Reason: {packet.reason}")

                # Deauthentication attack detection
                src_mac = packet.addr2
                current_time = time.time()

                if current_time - deauth_counts[src_mac]['last_seen'] > DEAUTH_TIME_WINDOW:
                    deauth_counts[src_mac]['count'] = 0
                
                deauth_counts[src_mac]['count'] += 1
                deauth_counts[src_mac]['last_seen'] = current_time

                if deauth_counts[src_mac]['count'] >= DEAUTH_THRESHOLD:
                    print(f"[!!!] POSSIBLE DEAUTHENTICATION ATTACK DETECTED from {src_mac}!")
                    print(f"      {deauth_counts[src_mac]['count']} deauth frames in {DEAUTH_TIME_WINDOW} seconds.")

        # Data Frames
        elif packet.type == 2:
            print("  Type: Data Frame")
            print(f"    Source MAC: {packet.addr2}")
            print(f"    Destination MAC: {packet.addr1}")
            # Further parsing for data frames can be added here

        print(packet.summary())

def get_wireless_interfaces():
    interfaces = []
    # Scapy's 802.11 sniffing in monitor mode is primarily supported on Linux.
    # On Windows, direct 802.11 monitor mode sniffing with Scapy is generally not possible
    # without specialized hardware/drivers (e.g., Npcap with monitor mode support).
    # This function will list all available interfaces, but only those capable of 802.11
    # monitor mode (typically on Linux) will be useful for this sniffer.
    try:
        output = scapy.get_if_list()
        for iface in output:
            # On Linux, wireless interfaces often start with 'wl' or 'mon' when in monitor mode.
            # On Windows, this list will show all network adapters, but most won't support 802.11 monitor mode.
            interfaces.append(iface)
    except Exception as e:
        print(f"Error getting interfaces: {e}")
    return interfaces

if __name__ == "__main__":
    print("[*] Discovering wireless interfaces...")
    available_interfaces = get_wireless_interfaces()

    if not available_interfaces:
        print("[-] No network interfaces found. Please ensure your network adapter is connected and drivers are installed.")
        print("    On Windows, direct 802.11 monitor mode sniffing with Scapy is generally not possible.")
        print("    You might need specialized hardware/drivers (e.g., Npcap with monitor mode support) or a Linux environment (e.g., WSL2, VM) for full functionality.")
        exit()

    print("[*] Available wireless interfaces:")
    for i, iface in enumerate(available_interfaces):
        print(f"    {i+1}. {iface}")

    while True:
        try:
            choice = input("Please select an interface to sniff (number): ")
            interface_index = int(choice) - 1
            if 0 <= interface_index < len(available_interfaces):
                selected_interface = available_interfaces[interface_index]
                break
            else:
                print("Invalid choice. Please enter a valid number.")
        except ValueError:
            print("Invalid input. Please enter a number.")

    print(f"[*] Selected interface: {selected_interface}")
    print("[*] IMPORTANT: For 802.11 frame sniffing, this interface MUST be in monitor mode.")
    print("    On Windows, achieving true 802.11 monitor mode for Scapy can be challenging and often requires specific hardware and Npcap driver configurations.")
    print("    Consider using a Linux environment (e.g., WSL2, a virtual machine, or a dedicated Linux machine) for optimal results.")
    sniff_packets(selected_interface)