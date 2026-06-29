
"""
Basic Network Packet Sniffer
Captures and analyzes network traffic packets
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from scapy.layers.http import HTTPRequest, HTTPResponse
import time
from datetime import datetime

# Configuration
INTERFACE = None  
PACKET_COUNT = 1  
FILTER = "ip"      

def packet_handler(packet):
    """Called for every captured packet"""
    
    timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    
    
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        ttl = packet[IP].ttl
        packet_len = len(packet)
        
       
        if TCP in packet:
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flags = packet[TCP].flags
            
          
            if dst_port == 80 or src_port == 80:
                protocol = "HTTP"
            
        elif UDP in packet:
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            
            
            if dst_port == 53 or src_port == 53:
                protocol = "DNS"
            
        elif ICMP in packet:
            protocol = "ICMP"
            src_port = dst_port = "-"
        
        else:
            protocol = "OTHER"
            src_port = dst_port = "-"
        
        
        payload_data = ""
        if Raw in packet:
            raw_bytes = bytes(packet[Raw])
            payload_data = raw_bytes[:100]  
            
            
            try:
                payload_text = payload_data.decode("utf-8", errors="replace")
               
                payload_text = "".join(c if c.isprintable() else "." for c in payload_text)
                payload_display = f"Payload: {payload_text}"
            except:
                payload_display = f"Payload (hex): {payload_data.hex()[:200]}"
        else:
            payload_display = "No payload data"
        
        
        print(f"\n{'='*80}")
        print(f"[{timestamp}] Protocol: {protocol}")
        print(f"  {src_ip}:{src_port}  -->  {dst_ip}:{dst_port}")
        print(f"  Length: {packet_len} bytes | TTL: {ttl}")
        
        if TCP in packet:
            print(f"  TCP Flags: {flags}")
        
        print(f"  {payload_display}")

    else:
        
        print(f"\n[Non-IP Packet] {packet.summary()}")

def main():
    print("=" * 80)
    print("  BASIC NETWORK SNIFFER v1.0")
    print(f"  Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Capturing {PACKET_COUNT} packets (0 = unlimited)")
    print(f"  Filter: {FILTER}")
    print("=" * 80)
    
    
    try:
       
        sniff(
            iface=INTERFACE,
            prn=packet_handler,
            filter=FILTER,
            count=PACKET_COUNT,
            store=False  
        )
    except KeyboardInterrupt:
        print("\n\n[!] Sniffer stopped by user")
    except PermissionError:
        print("\n[!] Permission denied. Run with sudo (Linux/Mac) or as Administrator (Windows)")
    except Exception as e:
        print(f"\n[!] Error: {e}")

if __name__ == "__main__":
    main()