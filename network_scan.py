#!/usr/bin/env python3
"""
Network CI Scanner
Discovers hosts on local subnets, queries SNMP for hostname/serial/MAC,
and writes results to a timestamped Excel spreadsheet.

Usage:
    python3 network_scan.py [--community STRING] [--timeout SECS] [--workers N]

Requires root/sudo for ARP scanning via Scapy.
"""

import argparse
import ipaddress
import logging
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

try:
    import netifaces
except ImportError:
    sys.exit("Missing dependency: pip install netifaces")

try:
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter
except ImportError:
    sys.exit("Missing dependency: pip install openpyxl")

try:
    from pysnmp.hlapi import (
        CommunityData, ContextData, ObjectIdentity, ObjectType,
        SnmpEngine, UdpTransportTarget, getCmd, nextCmd,
    )
    SNMP_AVAILABLE = True
except ImportError:
    SNMP_AVAILABLE = False
    print("[warn] pysnmp not available — SNMP queries disabled. pip install pysnmp")

try:
    from scapy.all import ARP, Ether, srp, conf as scapy_conf  # noqa: F401
    SCAPY_AVAILABLE = True
    scapy_conf.verb = 0
except ImportError:
    SCAPY_AVAILABLE = False
    print("[warn] scapy not available — MAC resolution limited to ARP cache. pip install scapy")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# SNMP OIDs
# ---------------------------------------------------------------------------
OID_SYS_NAME    = "1.3.6.1.2.1.1.5.0"
OID_SYS_DESCR   = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT  = "1.3.6.1.2.1.1.2.0"
OID_SERIAL      = "1.3.6.1.2.1.47.1.1.1.1.11.1"   # Entity MIB chassis serial
OID_IF_MAC_BASE = "1.3.6.1.2.1.2.2.1.6"           # ifPhysAddress table


# ---------------------------------------------------------------------------
# Network interface / subnet detection
# ---------------------------------------------------------------------------

def get_local_subnets() -> list[ipaddress.IPv4Network]:
    """Return all unicast /prefix networks found on local interfaces."""
    subnets: list[ipaddress.IPv4Network] = []
    for iface in netifaces.interfaces():
        addrs = netifaces.ifaddresses(iface)
        ipv4_list = addrs.get(netifaces.AF_INET, [])
        for entry in ipv4_list:
            addr = entry.get("addr", "")
            netmask = entry.get("netmask", "")
            if not addr or addr.startswith("127."):
                continue
            try:
                net = ipaddress.IPv4Network(f"{addr}/{netmask}", strict=False)
                if net not in subnets:
                    subnets.append(net)
                    log.info("Discovered local subnet: %s (via %s)", net, iface)
            except ValueError:
                pass
    return subnets


# ---------------------------------------------------------------------------
# Host discovery
# ---------------------------------------------------------------------------

def ping(ip: str, timeout: float = 1.0) -> bool:
    """Single ICMP ping — OS-agnostic via subprocess."""
    cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip] if sys.platform != "win32" \
        else ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    try:
        result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout + 1)
        return result.returncode == 0
    except Exception:
        return False


def sweep_subnet(network: ipaddress.IPv4Network, workers: int = 50, timeout: float = 1.0) -> list[str]:
    """Ping-sweep a subnet and return list of responsive IPs."""
    hosts = list(network.hosts())
    log.info("Sweeping %s (%d hosts)...", network, len(hosts))
    live: list[str] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(ping, str(h), timeout): str(h) for h in hosts}
        for fut in as_completed(futures):
            ip = futures[fut]
            if fut.result():
                live.append(ip)
    log.info("  %d hosts responded on %s", len(live), network)
    return sorted(live, key=lambda x: ipaddress.IPv4Address(x))


# ---------------------------------------------------------------------------
# MAC resolution
# ---------------------------------------------------------------------------

def arp_scan_subnet(network: ipaddress.IPv4Network, timeout: float = 2.0) -> dict[str, str]:
    """Use Scapy ARP scan to build ip→mac mapping for a subnet."""
    if not SCAPY_AVAILABLE:
        return {}
    try:
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
        answered, _ = srp(pkt, timeout=timeout, iface_hint=str(list(network.hosts())[0]))
        return {rcv.psrc: rcv.hwsrc.upper() for _, rcv in answered}
    except Exception as e:
        log.debug("ARP scan failed for %s: %s", network, e)
        return {}


def mac_from_arp_cache(ip: str) -> str:
    """Fall back to the OS ARP cache for a single IP."""
    try:
        out = subprocess.check_output(["arp", "-n", ip], stderr=subprocess.DEVNULL).decode()
        for line in out.splitlines():
            parts = line.split()
            for part in parts:
                # MAC format: xx:xx:xx:xx:xx:xx or xx-xx-xx-xx-xx-xx
                if len(part) == 17 and (part.count(":") == 5 or part.count("-") == 5):
                    return part.upper().replace("-", ":")
    except Exception:
        pass
    return ""


# ---------------------------------------------------------------------------
# DNS / hostname
# ---------------------------------------------------------------------------

def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# SNMP helpers
# ---------------------------------------------------------------------------

def snmp_get(ip: str, oid: str, community: str, timeout: int, retries: int = 1) -> str:
    if not SNMP_AVAILABLE:
        return ""
    try:
        iterator = getCmd(
            SnmpEngine(),
            CommunityData(community, mpModel=1),  # SNMPv2c
            UdpTransportTarget((ip, 161), timeout=timeout, retries=retries),
            ContextData(),
            ObjectType(ObjectIdentity(oid)),
        )
        error_indication, error_status, _, var_binds = next(iterator)
        if error_indication or error_status:
            return ""
        for _, val in var_binds:
            return str(val).strip()
    except Exception:
        return ""
    return ""


def snmp_first_table_value(ip: str, base_oid: str, community: str, timeout: int) -> str:
    """Walk a table OID and return the first non-empty value."""
    if not SNMP_AVAILABLE:
        return ""
    try:
        for error_indication, error_status, _, var_binds in nextCmd(
            SnmpEngine(),
            CommunityData(community, mpModel=1),
            UdpTransportTarget((ip, 161), timeout=timeout, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity(base_oid)),
            lexicographicMode=False,
            maxRows=5,
        ):
            if error_indication or error_status:
                break
            for _, val in var_binds:
                v = str(val).strip()
                if v and v != "0x":
                    return v
    except Exception:
        pass
    return ""


def snmp_mac_from_iftable(ip: str, community: str, timeout: int) -> str:
    """Pull first non-zero MAC from ifPhysAddress table via SNMP."""
    raw = snmp_first_table_value(ip, OID_IF_MAC_BASE, community, timeout)
    if not raw:
        return ""
    # pysnmp returns hex bytes like "0x001122334455"
    if raw.startswith("0x") and len(raw) >= 14:
        hex_str = raw[2:]
        return ":".join(hex_str[i:i+2].upper() for i in range(0, 12, 2))
    return raw


# ---------------------------------------------------------------------------
# Per-host data collection
# ---------------------------------------------------------------------------

def collect_host(ip: str, mac_cache: dict[str, str], community: str, timeout: int) -> dict:
    record = {
        "IP Address":    ip,
        "Hostname":      "",
        "MAC Address":   "",
        "Serial Number": "",
        "System Descr":  "",
        "SNMP Reachable": False,
    }

    # DNS hostname (fast, no SNMP)
    record["Hostname"] = resolve_hostname(ip)

    # MAC — prefer pre-built ARP scan cache
    record["MAC Address"] = mac_cache.get(ip, "")

    # SNMP queries
    sys_name = snmp_get(ip, OID_SYS_NAME, community, timeout)
    if sys_name:
        record["SNMP Reachable"] = True
        if not record["Hostname"]:
            record["Hostname"] = sys_name
        record["System Descr"] = snmp_get(ip, OID_SYS_DESCR, community, timeout)[:120]
        record["Serial Number"] = snmp_get(ip, OID_SERIAL, community, timeout)

        if not record["MAC Address"]:
            record["MAC Address"] = snmp_mac_from_iftable(ip, community, timeout)

    # Last-resort: OS ARP cache
    if not record["MAC Address"]:
        record["MAC Address"] = mac_from_arp_cache(ip)

    return record


# ---------------------------------------------------------------------------
# Excel output
# ---------------------------------------------------------------------------

COLUMNS = [
    "IP Address",
    "Hostname",
    "MAC Address",
    "Serial Number",
    "System Descr",
    "SNMP Reachable",
    "Subnet",
]

HEADER_FILL = PatternFill("solid", fgColor="1F4E79")
HEADER_FONT = Font(bold=True, color="FFFFFF", name="Calibri", size=11)
ALT_FILL    = PatternFill("solid", fgColor="D6E4F0")
NORMAL_FILL = PatternFill("solid", fgColor="FFFFFF")


def write_excel(records: list[dict], output_path: str) -> None:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Network CI Inventory"

    # Header row
    for col_idx, col_name in enumerate(COLUMNS, start=1):
        cell = ws.cell(row=1, column=col_idx, value=col_name)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    ws.row_dimensions[1].height = 22

    # Data rows
    for row_idx, rec in enumerate(records, start=2):
        fill = ALT_FILL if row_idx % 2 == 0 else NORMAL_FILL
        for col_idx, col_name in enumerate(COLUMNS, start=1):
            val = rec.get(col_name, "")
            if isinstance(val, bool):
                val = "Yes" if val else "No"
            cell = ws.cell(row=row_idx, column=col_idx, value=val)
            cell.fill = fill
            cell.alignment = Alignment(vertical="center")

    # Column widths
    col_widths = {
        "IP Address": 16, "Hostname": 30, "MAC Address": 20,
        "Serial Number": 22, "System Descr": 50, "SNMP Reachable": 14, "Subnet": 20,
    }
    for col_idx, col_name in enumerate(COLUMNS, start=1):
        ws.column_dimensions[get_column_letter(col_idx)].width = col_widths.get(col_name, 18)

    # Freeze header + auto-filter
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions

    wb.save(output_path)
    log.info("Saved: %s", output_path)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="Network CI Scanner — SNMP + ARP discovery")
    parser.add_argument("--community", default="public",  help="SNMP community string (default: public)")
    parser.add_argument("--timeout",   default=2, type=int, help="SNMP/ping timeout in seconds (default: 2)")
    parser.add_argument("--workers",   default=50, type=int, help="Parallel scan threads (default: 50)")
    parser.add_argument("--output",    default="", help="Output .xlsx path (default: network_scan_<timestamp>.xlsx)")
    parser.add_argument("--no-arp",    action="store_true", help="Skip Scapy ARP scan (useful if not root)")
    args = parser.parse_args()

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_path = args.output or f"network_scan_{timestamp}.xlsx"

    # 1. Discover subnets
    subnets = get_local_subnets()
    if not subnets:
        sys.exit("No local subnets detected. Check your network interfaces.")

    all_records: list[dict] = []

    for subnet in subnets:
        log.info("=== Scanning subnet: %s ===", subnet)

        # 2. ARP scan (builds mac cache quickly)
        mac_cache: dict[str, str] = {}
        if not args.no_arp and SCAPY_AVAILABLE:
            log.info("Running ARP scan on %s...", subnet)
            mac_cache = arp_scan_subnet(subnet, timeout=args.timeout)
            log.info("  ARP resolved %d MACs", len(mac_cache))

        # 3. Ping sweep to find live hosts
        live_ips = sweep_subnet(subnet, workers=args.workers, timeout=args.timeout)

        # 4. Per-host data collection (SNMP + DNS)
        log.info("Collecting CI data for %d hosts...", len(live_ips))
        subnet_records: list[dict] = []
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = {
                pool.submit(collect_host, ip, mac_cache, args.community, args.timeout): ip
                for ip in live_ips
            }
            for fut in as_completed(futures):
                rec = fut.result()
                rec["Subnet"] = str(subnet)
                subnet_records.append(rec)
                status = "SNMP" if rec["SNMP Reachable"] else "ping-only"
                log.info("  %-16s  %-30s  %-20s  [%s]",
                         rec["IP Address"], rec["Hostname"] or "(no DNS)",
                         rec["MAC Address"] or "(no MAC)", status)

        # Sort by IP within each subnet
        subnet_records.sort(key=lambda r: ipaddress.IPv4Address(r["IP Address"]))
        all_records.extend(subnet_records)

    if not all_records:
        log.warning("No hosts found on any subnet.")
        return

    log.info("Total hosts discovered: %d", len(all_records))
    write_excel(all_records, output_path)
    print(f"\nDone. {len(all_records)} hosts written to: {output_path}")


if __name__ == "__main__":
    main()
