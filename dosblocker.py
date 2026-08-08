import os 
import sys 
import time 
from collections import defaultdict
from scapy.all import sniff, IP

THRESHOLD = 40
print(f"THRESHOLD: {THRESHOLD}")

# Global tracking structures
packet_count = defaultdict(int)
start_time = [time.time()]
blocked_ips = set()

def packet_callback(packet):
    # Process only IP packets
    if IP not in packet:
        return

    src_ip = packet[IP].src 
    packet_count[src_ip] += 1 
    current_time = time.time()
    time_interval = current_time - start_time[0]

    # Evaluate traffic every 1 second interval
    if time_interval >= 1.0:
        for ip, count in list(packet_count.items()):
            packet_rate = count / time_interval 
            print(f"IP: {ip}, Packet rate: {packet_rate:.2f} pkts/sec")
            
            if packet_rate > THRESHOLD and ip not in blocked_ips:
                print(f"[!] Blocking IP: {ip} (Rate: {packet_rate:.2f})")
                os.system(f"iptables -A INPUT -s {ip} -j DROP")
                blocked_ips.add(ip)

        # Reset counters globally AFTER checking all IPs in the interval
        packet_count.clear()
        start_time[0] = current_time

if __name__ == "__main__":
    # Check for Root/Admin Privileges (required for sniffing & iptables)
    if os.geteuid() != 0:
        print("[X] Error: This script requires root privileges to manipulate iptables.")
        sys.exit(1)

    print("[+] Monitoring network traffic...")
    sniff(filter="ip", prn=packet_callback, store=0)