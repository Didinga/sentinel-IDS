import time
from scapy.all import IP, TCP, send

# Targeting localhost (ourselves)
TARGET_IP = "127.0.0.1"
PORT_RANGE = range(1, 101)


def simulate_syn_scan(target_ip, port_range):
    """Send TCP SYN packets to a range of ports on the target IP."""
    print(f"[*] STARTED: Attack simulation on {target_ip}")
    print(f"[*] Sending TCP SYN packets to ports {port_range.start}-{port_range.stop - 1}...")

    for port in port_range:
        # Build the packet (IP layer + TCP SYN flag)
        pkt = IP(dst=target_ip) / TCP(dport=port, flags="S")

        # Send it (verbose=False suppresses Scapy's system output)
        send(pkt, verbose=False)

        if port % 20 == 0:
            print(f"[>] Scanned {port} ports...")

        # Short pause for smoother Dashboard updates
        time.sleep(0.1)

    print("\n[+] Simulation complete. Check the Ghost-Net Dashboard!")


if __name__ == "__main__":
    try:
        simulate_syn_scan(TARGET_IP, PORT_RANGE)
    except PermissionError:
        print("\n[!] ERROR: You need to run this as SUDO!")
    except Exception as e:
        print(f"\n[!] Unexpected error: {e}")
