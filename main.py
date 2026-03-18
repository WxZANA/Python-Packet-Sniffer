from scapy.all import sniff, IP, TCP, UDP, ICMP


def analyze_packet(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        print("\n=== Packet Captured ===")
        print(f"Source IP:      {src_ip}")
        print(f"Destination IP: {dst_ip}")
        print(f"Protocol:       {protocol}")

        if TCP in packet:
            print("Layer 4:        TCP")
            print(f"Source Port:    {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")

        elif UDP in packet:
            print("Layer 4:        UDP")
            print(f"Source Port:    {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")

        elif ICMP in packet:
            print("Layer 4:        ICMP")


def main():
    print("Starting packet sniffer...")
    print("Press Ctrl+C to stop.\n")

    sniff(prn=analyze_packet, store=False)


if __name__ == "__main__":
    main()
