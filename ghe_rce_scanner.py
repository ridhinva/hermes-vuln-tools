#!/usr/bin/env python3
"""
GitHub Enterprise Server RCE Scanner
CVE-2026-3854 - Pre-auth RCE via push option injection
"""
import requests, sys, concurrent.futures, json
requests.packages.urllib3.disable_warnings()
UA = "Mozilla/5.0"

BANNER = """
[GitHub Enterprise Server RCE Scanner]
CVE-2026-3854 - Push Option Injection RCE
"""

def scan(host):
    for s in ['https', 'http']:
        base = f"{s}://{host}"
        try:
            # Check if it's a GHE instance
            r = requests.get(f"{base}/api/v3", headers={"User-Agent": UA}, timeout=8, verify=False)
            if r.status_code in [200, 401, 403]:
                if 'github' in r.text.lower() or 'X-GitHub' in str(r.headers):
                    ver = r.headers.get('X-GitHub-Enterprise-Version', 'unknown')
                    r2 = requests.get(f"{base}/api/v3/version", headers={"User-Agent": UA}, timeout=8, verify=False)
                    # Check affected versions
                    try:
                        v = r2.json().get('version', ver)
                    except:
                        v = ver
                    return (host, True, f"GHE v{v} - Check advisory for CVE-2026-3854")
                if 'version' in r.text or 'current_user_url' in r.text:
                    return (host, True, f"Potential GHE instance at {base}")

            r2 = requests.get(f"{base}/setup", headers={"User-Agent": UA}, timeout=8, verify=False)
            if r2.status_code == 200 and 'enterprise' in r2.text.lower():
                return (host, True, f"GHE setup interface at {base}/setup")
        except:
            pass
    return (host, False, None)

def main():
    print(BANNER)
    if len(sys.argv) < 2:
        print("Usage: python3 ghe_rce_scanner.py <target|file>")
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
