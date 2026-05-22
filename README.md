# Hermes Vuln Tools - May 2026

Trending CVE scanners for bug bounty hunters and pentesters.

## Tools

```
palo_alto_scanner.py      PAN-OS CVE-2026-0265 / CVE-2026-0300
wp_mass_scanner.py        WordPress mass vuln scanner (11 CVEs)
beyondtrust_scanner.py    BeyondTrust CVE-2026-1731 pre-auth RCE
ghe_rce_scanner.py        GHE Server CVE-2026-3854 RCE
ingress_nginx_scanner.py  ingress-nginx CVE-2026-3288 RCE
```

## Usage

Single target:
```
python3 palo_alto_scanner.py 192.168.1.1
```

Mass scan from file:
```
python3 wp_mass_scanner.py targets.txt
```

## CVE Reference

| CVE | Product | Type |
|-----|---------|------|
| CVE-2026-0265 | PAN-OS | Auth Bypass |
| CVE-2026-0300 | PAN-OS (User-ID) | BOF RCE (root) |
| CVE-2026-1357 | WPvivid Backup | Unauthenticated RCE |
| CVE-2026-1492 | User Registration WP | Admin Creation |
| CVE-2026-2991 | KiviCare WP | Auth Bypass |
| CVE-2026-0920 | LA-Studio Element Kit | Admin Creation |
| CVE-2026-0740 | Ninja Forms WP | File Upload RCE |
| CVE-2026-0911 | Hustle WP | File Upload RCE |
| CVE-2026-1306 | midi-Synth WP | File Upload RCE |
| CVE-2026-1405 | Slider Future WP | File Upload RCE |
| CVE-2026-1555 | WebStack WP | File Upload RCE |
| CVE-2026-3891 | Pix for WooCommerce WP | File Upload RCE |
| CVE-2026-3844 | Breeze Cache WP | File Upload RCE |
| CVE-2026-1731 | BeyondTrust RS/PRA | Pre-auth RCE |
| CVE-2026-3854 | GitHub Enterprise Server | RCE |
| CVE-2026-3288 | ingress-nginx | Annotation RCE |
| CVE-2026-2005 | PostgreSQL | Heap Overflow RCE |
| CVE-2026-0073 | Android ADBD | Auth Bypass RCE |
| CVE-2026-2587 | Glassfish | EL Injection RCE |
| CVE-2026-3888 | snapd (Linux) | LPE (root) |
