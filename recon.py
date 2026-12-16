"""
Automated Recon Pipeline Orchestrator.
Chains subdomain_enum -> port_scanner -> headers_scanner -> config_checker
and saves a full timestamped report.
"""

import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")

SCRIPTS = {
    "subdomains": BASE_DIR / "subdomain_enum" / "subdomain_enum.py",
    "ports": BASE_DIR / "port_scanner" / "port_scanner.py",
    "headers": BASE_DIR / "headers_scanner" / "header_scanner.py",
    "configs": BASE_DIR / "config_checker" / "config_checker.py",
}


def normalize_domain(raw: str) -> str:
    """Strip protocol and trailing paths from the target domain."""
    cleaned = re.sub(r"^https?://", "", raw.strip(), flags=re.IGNORECASE)
    return cleaned.split("/")[0].lower()


def run_stage(
    title: str,
    script_path: Path,
    args: list[str],
    report_lines: list[str],
) -> str:
    """Execute a single pipeline stage, stream stdout live, and record output."""
    banner = f"\n{'#' * 76}\n# STAGE: {title}\n{'#' * 76}\n"
    print(banner, end="", flush=True)
    report_lines.append(banner)

    if not script_path.exists():
        err = f"[!] Script not found: {script_path}\n"
        print(err, end="", flush=True)
        report_lines.append(err)
        return ""

    stage_output: list[str] = []
    process = subprocess.Popen(
        [sys.executable, "-u", str(script_path), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    if process.stdout is not None:
        for line in process.stdout:
            print(line, end="", flush=True)
            report_lines.append(line)
            stage_output.append(line)

    process.wait()
    return "".join(stage_output)


def extract_live_hosts(root_domain: str, enum_output: str) -> list[str]:
    """Parse live subdomains from subdomain_enum output and deduplicate."""
    hosts = [root_domain]
    for raw_line in enum_output.splitlines():
        clean_line = ANSI_ESCAPE_RE.sub("", raw_line)
        match = re.search(r"^\s*([a-zA-Z0-9.-]+)\s+\[LIVE", clean_line)
        if match:
            host = match.group(1).lower()
            if host not in hosts:
                hosts.append(host)
    return hosts


def main() -> None:
    if len(sys.argv) > 1:
        raw_target = sys.argv[1]
    else:
        raw_target = input("Enter target domain (e.g., syntaxlabsapp.com): ")

    domain = normalize_domain(raw_target)
    if not domain:
        print("[!] No domain provided. Exiting.")
        sys.exit(1)

    report_lines: list[str] = []
    started_at = datetime.now()

    # 1. Subdomain enumeration
    enum_out = run_stage(
        "1/4 Subdomain Enumeration",
        SCRIPTS["subdomains"],
        [domain],
        report_lines,
    )
    targets = extract_live_hosts(domain, enum_out)

    targets_str = ", ".join(targets)
    summary_msg = f"\n[*] Targets queued for scanning ({len(targets)}): {targets_str}\n"
    print(summary_msg, flush=True)
    report_lines.append(summary_msg)

    # 2. Port scanning
    run_stage("2/4 Port Scanning", SCRIPTS["ports"], targets, report_lines)

    # 3. Security headers audit
    run_stage("3/4 Security Headers Audit", SCRIPTS["headers"], targets, report_lines)

    # 4. Sensitive files and config check
    run_stage(
        "4/4 Sensitive Files & Config Check",
        SCRIPTS["configs"],
        targets,
        report_lines,
    )

    # Save clean timestamped report without ANSI color codes
    reports_dir = BASE_DIR / "reports"
    reports_dir.mkdir(exist_ok=True)
    timestamp = started_at.strftime("%Y-%m-%d_%H-%M")
    report_file = reports_dir / f"{domain}_{timestamp}.txt"
    clean_report = ANSI_ESCAPE_RE.sub("", "".join(report_lines))
    report_file.write_text(clean_report, encoding="utf-8")

    print(f"\n{'=' * 76}")
    print(f"[✓] Full audit completed. Report saved to: {report_file}")
    print(f"{'=' * 76}\n")


if __name__ == "__main__":
    main()