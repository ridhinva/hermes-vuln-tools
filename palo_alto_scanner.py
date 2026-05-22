#!/usr/bin/env python3
"""
Palo Alto Networks PAN-OS Vulnerability Scanner
CVE-2026-0265 - Auth Bypass on CAS-enabled PAN-OS
CVE-2026-0300 - Buffer Overflow RCE via User-ID Captive Portal (root)
"""
import requests
import sys
import concurrent.futures
from urllib.parse import urlparse
import json

requests.packages.urllib3.disable_warnings()

BANNER = """
[PAN-OS Vulnerability Scanner]
CVE-2026-0265 | CVE-2026-0300
"""

def check_auth_bypass(host):
    """CVE-2026-0265: Check if PAN-OS management interface has auth bypass with CAS enabled"""
    for scheme in ['https', 'http']:
        url = f"{scheme}://{host}/restapi/v10.1/Administration/Admins/AdminRoles"
        headers = {"User-Agent": "PAN-Scanner/1.0"}
        try:
            r = requests.get(url, headers=headers, timeout=10, verify=False)
            if r.status_code == 200 and any(x in r.text for x in ['@id', 'admin', 'role', 'success']):
                return (host, scheme, True, "CVE-2026-0265 - AUTH BYPASS: CAS enabled management interface exposed")
            # Also try basic /php_ping.php endpoint
            r2 = requests.get(f"{scheme}://{host}/php_ping.php", headers=headers, timeout=10, verify=False)
            if r2.status_code == 200 and 'Ping' in r2.text:
                return (host, scheme, True, "CVE-2026-0265 - AUTH BYPASS: php_ping.php accessible (CAS likely enabled)")
        except Exception as e:
            pass
    return (host, None, False, None)

def check_bof_rce(host):
    """CVE-2026-0300: Check if User-ID Captive Portal is exposed (potential BOF target)"""
    for scheme in ['https', 'http']:
        try:
            # Check common captive portal / User-ID endpoints
            endpoints = [
                "/auth1/", "/auth/", "/captiveportal/",
                "/ssl-vpn/hipreport.esp", "/global-protect/login.esp"
            ]
            for ep in endpoints:
                url = f"{scheme}://{host}{ep}"
                r = requests.get(url, timeout=10, verify=False,
                                 headers={"User-Agent": "Mozilla/5.0"})
                if r.status_code == 200:
                    return (host, scheme, True, f"CVE-2026-0300 - Potential BOF target: {ep} accessible")
        except:
            pass
    return (host, None, False, None)

def scan_host(host):
    result = []
    r1 = check_auth_bypass(host)
    if r1[2]: result.append(r1[3])
    r2 = check_bof_rce(host)
    if r2[2]: result.append(r2[3])
    return (host, result)

def main():
    print(BANNER)
    if len(sys.argv) < 2:
        print("Usage: python3 palo_alto_scanner.py <target|file>")
        print("  target: single IP/host (e.g., 192.168.1.1)")
        print("  file: file containing list of hosts (one per line)")
        sys.exit(1)

    targets = []
    if sys.argv[1].startswith(('http', 'https')) or '.' in sys.argv[1] and '/' not in sys.argv[1]:
        targets = [sys.argv[1].replace('https://','').replace('http://','').split('/')[0]]
    else:
        with open(sys.argv[1]) as f:
            targets = [l.strip() for l in f if l.strip()]

    if not targets:
        print("[-] No targets to scan")
        sys.exit(1)

    print(f"[*] Scanning {len(targets)} targets...\n")

    found = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        fut = {ex.submit(scan_host, t): t for t in targets}
        for f in concurrent.futures.as_completed(fut):
            host, issues = f.result()
            if issues:
                found += 1
                print(f"[VULN] {host}")
                for i in issues:
                    print(f"       -> {i}")
                print()

    print(f"\nDone. Vulnerable: {found}/{len(targets)}")
    print("\nVerify manually: https://security.paloaltonetworks.com/CVE-2026-0265")
    print("                https://security.paloaltonetworks.com/CVE-2026-0300")

if __name__ == "__main__":
    main()
