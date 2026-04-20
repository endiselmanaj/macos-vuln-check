# macOS Vulnerability Check Script (Jan-Apr 2026)

Checks your Mac for indicators of compromise from 23 recent supply chain attacks and security vulnerabilities.

## Quick Start

```bash
curl -sL https://raw.githubusercontent.com/endiselmanaj/macos-vuln-check/main/check_vulnerabilities.sh | bash
```

Or download and run:
```bash
curl -sLO https://raw.githubusercontent.com/endiselmanaj/macos-vuln-check/main/check_vulnerabilities.sh
chmod +x check_vulnerabilities.sh
bash check_vulnerabilities.sh
```

## Options

```bash
bash check_vulnerabilities.sh                          # Full home directory scan (default)
bash check_vulnerabilities.sh --scan-dir=~/Projects    # Scan specific directory (faster)
bash check_vulnerabilities.sh --json                   # JSON output for automation
```

## What It Checks

| Category | Threats Detected |
|----------|-----------------|
| npm supply chain | Axios v1.14.1/0.30.4 compromise, plain-crypto-js RAT, CanisterWorm backdoor |
| PyPI supply chain | LiteLLM 1.82.7/1.82.8, Telnyx 4.87.1/4.87.2, malicious .pth files |
| GitHub Actions | tj-actions/changed-files, Trivy, Checkmarx KICS, prt-scan campaign |
| AI developer tools | Claude Code RCE, Cursor IDE, Windsurf, MCP protocol, GitHub Copilot |
| Go modules | Typosquat golang.org/x/crypto backdoor |
| macOS malware | Poseidon, Banshee, Atomic infostealers, suspicious LaunchAgents |
| macOS system | SIP, Gatekeeper, FileVault, XProtect, dyld zero-day (CVE-2026-20700) |
| Browser extensions | Chrome session hijacking, malicious extension patterns |
| Homebrew | Spoofed installs, HTTP-only casks, core tap tampering |
| Network/credentials | OpenSSH CVE-2026-35386, SSH keys, cloud creds, ICP C2 domains |

## Reading Results

- `[OK]` = Clean (green)
- `[WARN]` = Review recommended (yellow)
- `[CRITICAL]` = Immediate action required (red)

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Clean - no issues found |
| 1 | Warnings only - review recommended |
| 2 | Critical findings - immediate action required |

## If You Get a CRITICAL

1. Disconnect from network
2. Screenshot the output
3. Share in #security channel
4. Do NOT delete findings (they're evidence)

## CVEs Covered

- CVE-2025-59536 / CVE-2026-21852 (Claude Code RCE)
- CVE-2025-30066 (tj-actions/changed-files)
- CVE-2026-25536 (MCP Protocol)
- CVE-2026-22708 (Cursor IDE)
- CVE-2026-30615 (Windsurf IDE)
- CVE-2026-20700 (Apple dyld zero-day)
- CVE-2026-35386 (OpenSSH)
- CVE-2026-21858 (n8n RCE)
- CVE-2026-35616 (Fortinet EMS)

## Runtime

- ~30-60 seconds for a specific project directory
- ~10-12 minutes for full home directory scan (default)

## Requirements

- macOS (tested on Tahoe 26.x)
- bash 4+
- No additional dependencies
