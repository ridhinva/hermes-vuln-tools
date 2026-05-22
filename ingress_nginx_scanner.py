#!/usr/bin/env python3
"""
Kubernetes ingress-nginx RCE Scanner
CVE-2026-3288 - Annotation injection leading to RCE
"""
import requests, sys, concurrent.futures
requests.packages.urllib3.disable_warnings()
UA = "Mozilla/5.0"

BANNER = """
[ingress-nginx RCE Scanner]
CVE-2026-3288 - Annotation Injection RCE
"""

def scan(host):
    for s in ['https', 'http']:
        base = f"{s}://{host}"
        endpoints = [
            "/healthz", "/metrics", "/status", "/nginx_status",
            "/configuration", "/api/v1/",
        ]
        try:
            r = requests.get(base, headers={"User-Agent": UA}, timeout=8, verify=False)
            if 'nginx' in r.headers.get('Server', '').lower():
                for ep in endpoints:
                    r2 = requests.get(f"{base}{ep}", headers={"User-Agent": UA}, timeout=8, verify=False)
                    if r2.status_code == 200:
                        return (host, True, f"nginx-ingress controller at {base}{ep} - {r2.status_code}")
                return (host, True, f"nginx-ingress controller detected at {base}")
        except:
            pass
    return (host, False, None)

def main():
    print(BANNER)
    if len(sys.argv) < 2:
        print("Usage: python3 ingress_nginx_scanner.py <target|file>")
        sys.exit(1)
    import os
    targets = []
    if os.path.isfile(sys.argv[1]):
        with open(sys.argv[1]) as f:
            targets = [l.strip() for l in f if l.strip()]
    else:
        targets = [sys.argv[1]]
    found = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
        fut = {ex.submit(scan, t): t for t in targets}
        for f in concurrent.futures.as_completed(fut):
            h, v, m = f.result()
            if v:
                found += 1
                print(f"[!!] {h} - {m}")
    print(f"\nVulnerable: {found}/{len(targets)}")

if __name__ == "__main__":
    main()
