# ============================================================
# Task 2: Port Status Checker
# Internship: VirtualWorks by Emogi | Cyber Security
# Author: Kalle Johnknox | ID: task2
# ============================================================

import socket
import sys

# Well-known port descriptions for common services
WELL_KNOWN_PORTS = {
    20: "FTP (Data Transfer)",
    21: "FTP (Control)",
    22: "SSH (Secure Shell)",
    23: "Telnet",
    25: "SMTP (Email Sending)",
    53: "DNS (Domain Name System)",
    67: "DHCP (Server)",
    68: "DHCP (Client)",
    80: "HTTP (Web)",
    110: "POP3 (Email)",
    119: "NNTP (News)",
    123: "NTP (Time Sync)",
    143: "IMAP (Email)",
    161: "SNMP",
    194: "IRC",
    443: "HTTPS (Secure Web)",
    445: "SMB (File Sharing)",
    3306: "MySQL Database",
    3389: "RDP (Remote Desktop)",
    5432: "PostgreSQL Database",
    5900: "VNC (Remote Desktop)",
    6379: "Redis",
    8080: "HTTP Alternate / Proxy",
    8443: "HTTPS Alternate",
    27017: "MongoDB",
}


def get_port_service(port):
    """Returns a human-readable service name for the port."""
    if port in WELL_KNOWN_PORTS:
        return WELL_KNOWN_PORTS[port]
    try:
        service = socket.getservbyport(port)
        return service.upper()
    except OSError:
        return "Unknown Service"


def check_port(host, port, timeout=3):
    """
    Checks if a given port is open or closed on the target host.
    Returns: (status: bool, message: str)
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()

        if result == 0:
            return True, "OPEN"
        else:
            return False, "CLOSED"

    except socket.gaierror:
        return None, "ERROR: Hostname could not be resolved."
    except socket.timeout:
        return None, "FILTERED/TIMEOUT: No response from port."
    except PermissionError:
        return None, "ERROR: Permission denied. Try running as administrator."
    except OSError as e:
        return None, f"ERROR: {e}"


def classify_risk(port, is_open):
    """Provides a basic risk assessment for open ports."""
    high_risk_ports = {23, 21, 139, 445, 3389, 5900}
    medium_risk_ports = {22, 25, 53, 80, 8080, 3306, 5432, 27017, 6379}

    if not is_open:
        return "✅ Port is closed — no exposure."
    if port in high_risk_ports:
        return "🔴 HIGH RISK — This port is often targeted by attackers. Restrict if not needed."
    elif port in medium_risk_ports:
        return "🟡 MODERATE RISK — Ensure this service is secured and access-controlled."
    else:
        return "🟢 LOW RISK — Monitor this port and ensure it's serving a known application."


def scan_multiple_ports(host, ports):
    """Scans a list of ports on the target host."""
    print(f"\n{'PORT':<8} {'SERVICE':<30} {'STATUS':<12} RISK")
    print("-" * 75)
    for port in ports:
        is_open, status = check_port(host, port)
        service = get_port_service(port)
        if is_open is True:
            risk = "🔴 HIGH" if port in {23, 21, 139, 445, 3389, 5900} else ("🟡 MEDIUM" if port in {22, 25, 53, 80, 8080, 3306, 5432} else "🟢 LOW")
            print(f"{port:<8} {service:<30} {'✅ OPEN':<12} {risk}")
        elif is_open is False:
            print(f"{port:<8} {service:<30} {'❌ CLOSED':<12} -")
        else:
            print(f"{port:<8} {service:<30} {status}")


def main():
    print("\n╔══════════════════════════════════════════════════════╗")
    print("║        PORT STATUS CHECKER                          ║")
    print("║        VirtualWorks by Emogi | Cyber Security       ║")
    print("╚══════════════════════════════════════════════════════╝")
    print("\nThis tool checks whether a specific port is OPEN or CLOSED.")
    print("Type 'quit' to exit.\n")

    while True:
        print("Options:")
        print("  1. Check a single port")
        print("  2. Scan common ports (quick scan)")
        print("  3. Quit")

        choice = input("\nEnter choice (1/2/3): ").strip()

        if choice == '3' or choice.lower() == 'quit':
            print("\n👋 Exiting Port Status Checker. Stay secure!")
            break

        host = input("Enter hostname or IP (e.g., localhost, 127.0.0.1, google.com): ").strip()
        if not host:
            print("⚠️  Please enter a valid hostname or IP.\n")
            continue

        if choice == '1':
            port_input = input("Enter port number (1-65535): ").strip()
            try:
                port = int(port_input)
                if not (1 <= port <= 65535):
                    raise ValueError
            except ValueError:
                print("⚠️  Invalid port number. Enter a number between 1 and 65535.\n")
                continue

            print(f"\n🔍 Checking {host}:{port} ...")
            print("=" * 55)
            is_open, status = check_port(host, port)
            service = get_port_service(port)

            print(f"  🌐 Target Host  : {host}")
            print(f"  🔌 Port Number  : {port}")
            print(f"  ⚙️  Service       : {service}")

            if is_open is True:
                print(f"  📡 Status       : ✅ OPEN")
            elif is_open is False:
                print(f"  📡 Status       : ❌ CLOSED")
            else:
                print(f"  📡 Status       : ⚠️  {status}")

            if is_open is not None:
                print(f"  🛡️  Risk Level   : {classify_risk(port, is_open)}")

            print("=" * 55)

        elif choice == '2':
            common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
                            3306, 3389, 5432, 5900, 6379, 8080, 27017]
            print(f"\n🔍 Scanning {len(common_ports)} common ports on '{host}' ...")
            print("=" * 75)
            scan_multiple_ports(host, common_ports)
            print("=" * 75)
            print("Scan complete.")
        else:
            print("⚠️  Invalid choice. Please enter 1, 2, or 3.\n")
            continue

        again = input("\nRun another check? (yes/no): ").strip().lower()
        if again not in ('yes', 'y'):
            print("\n👋 Goodbye! Secure your open ports.")
            break
        print()


if __name__ == "__main__":
    main()
