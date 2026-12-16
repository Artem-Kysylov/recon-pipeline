# Automated Recon Pipeline

A lightweight Python orchestrator that chains four standalone security reconnaissance tools into a single automated workflow and saves a unified, timestamped audit report.

## Pipeline Architecture

Instead of running each tool manually and copying targets between commands, `recon.py` automates the data flow across four stages:

```text
Target Domain
      │
      ▼
[1/4] subdomain_enum.py   ──► Discovers live subdomains (passive + DNS brute-force)
      │
      ▼  (parses & deduplicates [LIVE] hosts)
[2/4] port_scanner.py     ──► Scans critical TCP ports & grabs service banners
[3/4] header_scanner.py   ──► Audits HTTP security headers & assigns a grade
[4/4] config_checker.py   ──► Probes for exposed configs, backups & sensitive files
      │
      ▼
reports/<domain>_<timestamp>.txt