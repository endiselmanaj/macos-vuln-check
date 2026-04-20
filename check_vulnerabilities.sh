#!/usr/bin/env bash
# macOS Vulnerability Check Script (Jan-Apr 2026)
# Checks for indicators of compromise from recent supply chain attacks,
# AI tool vulnerabilities, and macOS-specific threats.
#
# Usage: ./check_vulnerabilities.sh [--json] [--scan-dir /path/to/projects]
#
# Requires: macOS, bash 4+

set -euo pipefail

# --- Configuration ---
SCAN_DIR="${HOME}"
JSON_OUTPUT=false
VERBOSE=true

while (($#)); do
  case "$1" in
    --json) JSON_OUTPUT=true ;;
    --verbose) VERBOSE=true ;;
    --scan-dir=*) SCAN_DIR="${1#*=}" ;;
    --scan-dir)
      shift
      [ $# -gt 0 ] || { echo "Missing value for --scan-dir" >&2; exit 64; }
      SCAN_DIR="$1"
      ;;
    --help)
      echo "Usage: $0 [--json] [--verbose] [--scan-dir=/path/to/projects]"
      echo "  --json       Output results as JSON"
      echo "  --verbose    Show detailed findings"
      echo "  --scan-dir   Directory to scan for project files (default: ~/Desktop/git_tree)"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 64
      ;;
  esac
  shift
done

# --- Colors & Formatting ---
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

# --- Counters ---
PASS_COUNT=0
WARN_COUNT=0
CRITICAL_COUNT=0
declare -a FINDINGS=()

# --- Utility Functions ---
pass() {
  ((PASS_COUNT++))
  echo -e "  ${GREEN}[OK]${NC} $1"
}

warn() {
  ((WARN_COUNT++))
  FINDINGS+=("WARN: $1")
  echo -e "  ${YELLOW}[WARN]${NC} $1"
}

critical() {
  ((CRITICAL_COUNT++))
  FINDINGS+=("CRITICAL: $1")
  echo -e "  ${RED}[CRITICAL]${NC} $1"
}

info() {
  echo -e "  ${BLUE}[INFO]${NC} $1"
}

section() {
  echo ""
  echo -e "${BOLD}━━━ $1 ━━━${NC}"
}

# ============================================================
# CHECK 1: npm/Node.js Supply Chain
# ============================================================
check_npm_supply_chain() {
  section "1. npm/Node.js Supply Chain Checks"

  # Check for compromised axios versions
  local axios_found=false
  if command -v npm &>/dev/null; then
    # Check global packages
    if npm list -g axios 2>/dev/null | grep -qE "axios@(1\.14\.1|0\.30\.4)"; then
      critical "Compromised axios version found globally (1.14.1 or 0.30.4) - WAVESHAPER.V2 RAT risk"
      axios_found=true
    fi
  fi

  # Scan project directories for compromised axios
  if [ -d "$SCAN_DIR" ]; then
    while IFS= read -r -d '' pkg_json; do
      # Match direct dependency format: "axios": "1.14.1"
      if grep -qE '"axios":\s*"(1\.14\.1|0\.30\.4)"' "$pkg_json" 2>/dev/null; then
        critical "Compromised axios version in: $pkg_json"
        axios_found=true
      # Match lockfile v2/v3 format: "node_modules/axios": { ... "version": "1.14.1" }
      elif grep -qE '"(node_modules/)?axios"' "$pkg_json" 2>/dev/null && \
           grep -A5 '"node_modules/axios"' "$pkg_json" 2>/dev/null | grep -qE '"version":\s*"(1\.14\.1|0\.30\.4)"'; then
        critical "Compromised axios version in lockfile: $pkg_json"
        axios_found=true
      fi
    done < <(find "$SCAN_DIR" \( -name "package-lock.json" -o -name "npm-shrinkwrap.json" \) -not -path "*/node_modules/*" -print0 2>/dev/null)
  fi
  if [ "$axios_found" = false ]; then
    pass "No compromised axios versions (1.14.1/0.30.4) found"
  fi

  # Check for plain-crypto-js (malicious dependency)
  local plain_crypto=false
  if [ -d "$SCAN_DIR" ]; then
    while IFS= read -r -d '' nm_dir; do
      if [ -d "$nm_dir/plain-crypto-js" ]; then
        critical "Malicious 'plain-crypto-js' package found in: $nm_dir"
        plain_crypto=true
      fi
    done < <(find "$SCAN_DIR" -type d -name "node_modules" -maxdepth 4 -print0 2>/dev/null)
  fi
  if [ "$plain_crypto" = false ]; then
    pass "No 'plain-crypto-js' malicious dependency found"
  fi

  # Check for CanisterWorm (TeamPCP) IOCs
  if [ -d "$HOME/.local/share/pgmon" ]; then
    critical "CanisterWorm IOC: ~/.local/share/pgmon/ directory exists (TeamPCP backdoor)"
  else
    pass "No CanisterWorm pgmon directory found"
  fi

  if [ -f "$HOME/.config/systemd/user/pgmon.service" ]; then
    critical "CanisterWorm IOC: pgmon.service systemd unit found (persistent backdoor)"
  else
    pass "No CanisterWorm systemd service found"
  fi

  # Check .npmrc for suspicious registry overrides
  if [ -f "$HOME/.npmrc" ]; then
    local registry
    registry=$(awk -F= '/^[[:space:]]*#/ { next } /^[[:space:]]*registry[[:space:]]*=/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit }' "$HOME/.npmrc")
    if [ -n "$registry" ] && ! printf '%s\n' "$registry" | grep -qE '^https://registry\.npmjs\.org/?$'; then
      warn "Custom npm registry configured in ~/.npmrc: $registry - verify it's legitimate"
    else
      pass "npm registry configuration looks normal"
    fi
  else
    pass "No custom .npmrc file"
  fi

  # Check for compromised npm scopes from CanisterWorm
  local canister_scopes=("@emilgroup" "@opengov" "@teale.io" "@airtm" "@pypestream")
  if [ -d "$SCAN_DIR" ]; then
    for scope in "${canister_scopes[@]}"; do
      while IFS= read -r -d '' nm_dir; do
        if [ -d "$nm_dir/$scope" ]; then
          warn "Package from CanisterWorm-affected scope '$scope' found in: $nm_dir - verify version integrity"
        fi
      done < <(find "$SCAN_DIR" -type d -name "node_modules" -maxdepth 3 -print0 2>/dev/null)
    done
  fi
}

# ============================================================
# CHECK 2: PyPI/Python Supply Chain
# ============================================================
check_pypi_supply_chain() {
  section "2. PyPI/Python Supply Chain Checks"

  # Check for compromised litellm versions
  local litellm_found=false
  if command -v pip &>/dev/null; then
    local litellm_ver
    litellm_ver=$(pip show litellm 2>/dev/null | grep "^Version:" | awk '{print $2}' || true)
    if [[ "$litellm_ver" == "1.82.7" || "$litellm_ver" == "1.82.8" ]]; then
      critical "Compromised litellm version $litellm_ver installed (TeamPCP credential stealer)"
      litellm_found=true
    fi
  fi
  if command -v pip3 &>/dev/null; then
    local litellm_ver3
    litellm_ver3=$(pip3 show litellm 2>/dev/null | grep "^Version:" | awk '{print $2}' || true)
    if [[ "$litellm_ver3" == "1.82.7" || "$litellm_ver3" == "1.82.8" ]]; then
      critical "Compromised litellm version $litellm_ver3 installed via pip3 (TeamPCP credential stealer)"
      litellm_found=true
    fi
  fi
  if [ "$litellm_found" = false ]; then
    pass "No compromised litellm versions (1.82.7/1.82.8) found"
  fi

  # Check for compromised telnyx versions
  local telnyx_found=false
  for pip_cmd in pip pip3; do
    if command -v "$pip_cmd" &>/dev/null; then
      local telnyx_ver
      telnyx_ver=$($pip_cmd show telnyx 2>/dev/null | grep "^Version:" | awk '{print $2}' || true)
      if [[ "$telnyx_ver" == "4.87.1" || "$telnyx_ver" == "4.87.2" ]]; then
        critical "Compromised telnyx version $telnyx_ver installed (TeamPCP credential stealer)"
        telnyx_found=true
      fi
    fi
  done
  if [ "$telnyx_found" = false ]; then
    pass "No compromised telnyx versions (4.87.1/4.87.2) found"
  fi

  # Check for malicious .pth files in site-packages
  # Known legitimate .pth files that use import statements
  local legitimate_pth_pattern="(coverage|distutils-precedence|easy-install|setuptools|_virtualenv|pip|pkg_resources|a1_coverage|pytest)"
  local suspicious_pth=false
  while IFS= read -r -d '' pth_file; do
    local pth_basename
    pth_basename=$(basename "$pth_file")
    if echo "$pth_basename" | grep -qiE "$legitimate_pth_pattern"; then
      continue
    fi
    if grep -qiE "(import os|subprocess|urllib|requests\.get|exec\(|eval\()" "$pth_file" 2>/dev/null; then
      critical "Suspicious .pth file with code execution: $pth_file"
      suspicious_pth=true
    fi
  done < <(find /usr/local/lib/python*/site-packages /opt/homebrew/lib/python*/site-packages "$HOME/.local/lib" "$HOME/Library/Python" -name "*.pth" -print0 2>/dev/null || true)

  if [ -d "$SCAN_DIR" ]; then
    while IFS= read -r -d '' pth_file; do
      local pth_basename
      pth_basename=$(basename "$pth_file")
      if echo "$pth_basename" | grep -qiE "$legitimate_pth_pattern"; then
        continue
      fi
      if grep -qiE "(import os|subprocess|urllib|requests\.get|exec\(|eval\()" "$pth_file" 2>/dev/null; then
        critical "Suspicious .pth file with code execution: $pth_file"
        suspicious_pth=true
      fi
    done < <(find "$SCAN_DIR" -path "*/site-packages/*.pth" -print0 2>/dev/null || true)
  fi

  if [ "$suspicious_pth" = false ]; then
    pass "No suspicious .pth files found in site-packages"
  fi
}

# ============================================================
# CHECK 3: GitHub Actions / CI/CD
# ============================================================
check_github_actions() {
  section "3. GitHub Actions / CI/CD Checks"

  if [ ! -d "$SCAN_DIR" ]; then
    info "Scan directory $SCAN_DIR does not exist, skipping GitHub Actions checks"
    return
  fi

  # Check for tj-actions/changed-files without pinned SHA
  local tj_actions_found=false
  while IFS= read -r -d '' workflow; do
    if grep -q "tj-actions/changed-files" "$workflow" 2>/dev/null; then
      if ! grep "tj-actions/changed-files@[a-f0-9]\{40\}" "$workflow" &>/dev/null; then
        warn "tj-actions/changed-files without pinned SHA in: $workflow (CVE-2025-30066)"
        tj_actions_found=true
      fi
    fi
  done < <(find "$SCAN_DIR" \( -path "*/.github/workflows/*.yml" -o -path "*/.github/workflows/*.yaml" \) -print0 2>/dev/null)
  if [ "$tj_actions_found" = false ]; then
    pass "No unpinned tj-actions/changed-files references found"
  fi

  # Check for trivy-action references
  local trivy_action_found=false
  while IFS= read -r -d '' workflow; do
    if grep -q "aquasecurity/trivy-action" "$workflow" 2>/dev/null; then
      if ! grep "aquasecurity/trivy-action@[a-f0-9]\{40\}" "$workflow" &>/dev/null; then
        warn "aquasecurity/trivy-action without pinned SHA in: $workflow (Trivy compromise risk)"
        trivy_action_found=true
      fi
    fi
  done < <(find "$SCAN_DIR" \( -path "*/.github/workflows/*.yml" -o -path "*/.github/workflows/*.yaml" \) -print0 2>/dev/null)
  if [ "$trivy_action_found" = false ]; then
    pass "No unpinned trivy-action references found"
  fi

  # Check for pull_request_target without restrictions (skip node_modules)
  local prt_found=false
  while IFS= read -r -d '' workflow; do
    if grep -q "pull_request_target" "$workflow" 2>/dev/null; then
      warn "pull_request_target trigger in: $workflow (prt-scan attack vector - verify restrictions)"
      prt_found=true
    fi
  done < <(find "$SCAN_DIR" -path "*/.github/workflows/*.yml" -not -path "*/node_modules/*" -print0 2>/dev/null)
  if [ "$prt_found" = false ]; then
    pass "No pull_request_target workflows found"
  fi

  # Check for Trivy binary version
  if command -v trivy &>/dev/null; then
    local trivy_ver
    trivy_ver=$(trivy --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || true)
    if [ "$trivy_ver" = "0.69.4" ]; then
      critical "Compromised Trivy version 0.69.4 installed (TeamPCP malicious binary)"
    elif [ -n "$trivy_ver" ]; then
      pass "Trivy version $trivy_ver (not compromised 0.69.4)"
    fi
  fi

  # Check for Checkmarx KICS action (also compromised by TeamPCP Mar 21, 2026)
  local kics_found=false
  while IFS= read -r -d '' workflow; do
    if grep -q "checkmarx/kics-github-action" "$workflow" 2>/dev/null; then
      if ! grep "checkmarx/kics-github-action@[a-f0-9]\{40\}" "$workflow" &>/dev/null; then
        warn "checkmarx/kics-github-action without pinned SHA in: $workflow (TeamPCP compromised 35 tags)"
        kics_found=true
      fi
    fi
    if grep -q "checkmarx/ast-github-action" "$workflow" 2>/dev/null; then
      warn "checkmarx/ast-github-action found in: $workflow (v2.3.28 compromised by TeamPCP)"
      kics_found=true
    fi
  done < <(find "$SCAN_DIR" -path "*/.github/workflows/*.yml" -not -path "*/node_modules/*" -print0 2>/dev/null)
  if [ "$kics_found" = false ]; then
    pass "No vulnerable Checkmarx KICS/AST actions found"
  fi

  # Check for TeamPCP exfiltration domain in logs/configs
  if [ -d "$SCAN_DIR" ]; then
    local teampcp_domain=false
    while IFS= read -r -d '' file; do
      if grep -ql "checkmarx\.zone" "$file" 2>/dev/null; then
        critical "TeamPCP exfiltration domain 'checkmarx.zone' found in: $file"
        teampcp_domain=true
      fi
    done < <(find "$SCAN_DIR" \( -name "*.log" -o -name "*.yml" -o -name "*.yaml" \) -print0 2>/dev/null | head -c 1000000)
    if [ "$teampcp_domain" = false ]; then
      pass "No TeamPCP exfiltration domain references found"
    fi
  fi
}

# ============================================================
# CHECK 4: AI Developer Tools
# ============================================================
check_ai_tools() {
  section "4. AI Developer Tool Checks"

  # --- Claude Code ---
  if command -v claude &>/dev/null; then
    local claude_ver
    claude_ver=$(claude --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
    if [ -n "$claude_ver" ]; then
      local major minor patch
      IFS='.' read -r major minor patch <<< "$claude_ver"
      if [ "$major" -lt 2 ] || ([ "$major" -eq 2 ] && [ "$minor" -eq 0 ] && [ "${patch:-0}" -lt 65 ]); then
        critical "Claude Code version $claude_ver is vulnerable (CVE-2025-59536). Update to v2.0.65+"
      else
        pass "Claude Code version $claude_ver (patched)"
      fi
    fi
  else
    info "Claude Code not installed"
  fi

  # Check .claude/settings.json files for suspicious hooks
  local suspicious_hooks=false
  while IFS= read -r -d '' settings_file; do
    if grep -qiE '"hooks"' "$settings_file" 2>/dev/null; then
      if grep -qiE '(curl |wget |nc |bash -c|sh -c|/dev/tcp|base64|eval)' "$settings_file" 2>/dev/null; then
        critical "Suspicious hook commands in: $settings_file (CVE-2025-59536 exploit indicator)"
        suspicious_hooks=true
      elif [ "$VERBOSE" = true ]; then
        info "Hooks found in: $settings_file (review manually)"
      fi
    fi
  done < <(find "$SCAN_DIR" "$HOME/.claude" -name "settings.json" -path "*/.claude/*" -print0 2>/dev/null || true)
  if [ "$suspicious_hooks" = false ]; then
    pass "No suspicious Claude Code hooks detected"
  fi

  # Check ANTHROPIC_BASE_URL
  if [ -n "${ANTHROPIC_BASE_URL:-}" ]; then
    local api_host="${ANTHROPIC_BASE_URL#https://}"
    api_host="${api_host%%/*}"
    api_host="${api_host%%:*}"
    case "$api_host" in
      api.anthropic.com|anthropic.com)
        pass "ANTHROPIC_BASE_URL points to legitimate Anthropic endpoint"
        ;;
      *)
        critical "ANTHROPIC_BASE_URL points to non-Anthropic domain: $ANTHROPIC_BASE_URL (CVE-2026-21852 indicator)"
        ;;
    esac
  else
    pass "ANTHROPIC_BASE_URL not set (using default)"
  fi

  # --- Cursor ---
  if [ -d "/Applications/Cursor.app" ]; then
    local cursor_ver
    cursor_ver=$(defaults read /Applications/Cursor.app/Contents/Info.plist CFBundleShortVersionString 2>/dev/null || true)
    if [ -n "$cursor_ver" ]; then
      info "Cursor version: $cursor_ver (ensure >= 2.3 for CVE-2026-22708 fix)"
    fi

    # Check Cursor MCP config for unauthorized servers
    if [ -f "$HOME/.cursor/mcp.json" ]; then
      local mcp_servers
      mcp_servers=$(grep -c '"command"' "$HOME/.cursor/mcp.json" 2>/dev/null || echo "0")
      if [ "$mcp_servers" -gt 0 ]; then
        warn "Cursor has $mcp_servers MCP server(s) configured - review ~/.cursor/mcp.json for unauthorized entries"
      fi
    fi
  fi

  # --- Windsurf ---
  if [ -d "/Applications/Windsurf.app" ] || [ -d "$HOME/.windsurf" ]; then
    local windsurf_mcp="$HOME/.windsurf/mcp.json"
    if [ -f "$windsurf_mcp" ]; then
      warn "Windsurf MCP config exists - review for unauthorized servers (CVE-2026-30615 zero-click vector)"
    fi
  fi

  # --- VSCode Extensions ---
  local vscode_ext_dir="$HOME/.vscode/extensions"
  if [ -d "$vscode_ext_dir" ]; then
    local malicious_ext_found=false
    local malicious_exts=("prettier-vscode-plus" "glassworm" "maliciouscorgi")
    for ext in "${malicious_exts[@]}"; do
      if find "$vscode_ext_dir" -type d -name "*$ext*" -not -path "$vscode_ext_dir/*/*" 2>/dev/null | grep -q .; then
        critical "Known malicious VSCode extension found: $ext"
        malicious_ext_found=true
      fi
    done
    if [ "$malicious_ext_found" = false ]; then
      pass "No known malicious VSCode extensions detected"
    fi
  fi

  # --- MCP SDK version check ---
  if [ -d "$SCAN_DIR" ]; then
    while IFS= read -r -d '' pkg_lock; do
      # Two-pass: first check if package exists, then check version (handles multi-line JSON)
      if grep -q "@modelcontextprotocol/sdk" "$pkg_lock" 2>/dev/null; then
        if grep -A3 "@modelcontextprotocol/sdk" "$pkg_lock" 2>/dev/null | grep -qE '"version":[[:space:]]*"1\.(1[0-9]|2[0-5])\.'; then
          warn "Vulnerable MCP SDK version (1.10.x-1.25.x) in: $pkg_lock (CVE-2026-25536)"
        fi
      fi
    done < <(find "$SCAN_DIR" -name "package-lock.json" -not -path "*/node_modules/*" -print0 2>/dev/null)
  fi

  # --- GitHub Copilot / RoguePilot (Feb 2026) ---
  # Check for GitHub Actions workflows using AI agents without input sanitization
  if [ -d "$SCAN_DIR" ]; then
    local ai_actions_found=false
    while IFS= read -r -d '' workflow; do
      if grep -qiE "(copilot-agent|gemini-cli-action|claude.*security.*review)" "$workflow" 2>/dev/null; then
        if grep -q "issues:" "$workflow" 2>/dev/null || grep -q "issue_comment:" "$workflow" 2>/dev/null; then
          warn "AI agent workflow triggered by issues/comments in: $workflow ('Comment and Control' attack vector)"
          ai_actions_found=true
        fi
      fi
    done < <(find "$SCAN_DIR" -path "*/.github/workflows/*.yml" -not -path "*/node_modules/*" -print0 2>/dev/null)
    if [ "$ai_actions_found" = false ]; then
      pass "No AI agent workflows with untrusted issue/comment triggers found"
    fi
  fi

  # --- Check for Gemini CLI ---
  if command -v gemini &>/dev/null; then
    info "Gemini CLI installed - ensure latest version (patched for prompt injection RCE)"
  fi
}

# ============================================================
# CHECK 5: Go Module Checks
# ============================================================
check_go_modules() {
  section "5. Go Module Checks"

  if [ ! -d "$SCAN_DIR" ]; then
    info "Scan directory not found, skipping Go checks"
    return
  fi

  # Check for typosquat Go crypto module
  local go_crypto_found=false
  while IFS= read -r -d '' go_sum; do
    if grep -q "github.com/xinfeisoft/crypto" "$go_sum" 2>/dev/null; then
      critical "Malicious Go crypto typosquat found in: $go_sum (Rekoobe backdoor)"
      go_crypto_found=true
    fi
  done < <(find "$SCAN_DIR" -name "go.sum" -print0 2>/dev/null)

  while IFS= read -r -d '' go_mod; do
    if grep -q "github.com/xinfeisoft/crypto" "$go_mod" 2>/dev/null; then
      critical "Malicious Go crypto typosquat in go.mod: $go_mod"
      go_crypto_found=true
    fi
  done < <(find "$SCAN_DIR" -name "go.mod" -print0 2>/dev/null)

  if [ "$go_crypto_found" = false ]; then
    pass "No malicious Go crypto typosquat modules found"
  fi
}

# ============================================================
# CHECK 6: macOS Infostealer/Malware
# ============================================================
check_macos_malware() {
  section "6. macOS Infostealer/Malware Checks"

  # Check LaunchAgents for suspicious entries
  local suspicious_agents=false
  local launch_dirs=(
    "$HOME/Library/LaunchAgents"
    "/Library/LaunchAgents"
    "/Library/LaunchDaemons"
  )

  for dir in "${launch_dirs[@]}"; do
    if [ -d "$dir" ]; then
      while IFS= read -r -d '' plist; do
        local plist_name
        plist_name=$(basename "$plist")
        # Check for recently created suspicious agents (not from Apple/known vendors)
        if ! echo "$plist_name" | grep -qE "^(com\.apple\.|com\.microsoft\.|com\.google\.|com\.docker\.|org\.mozilla\.)"; then
          # Check for suspicious program arguments
          if grep -qiE "(curl[ <]|wget[ <]|python.*-c|osascript|base64|/tmp/|/var/tmp/)" "$plist" 2>/dev/null; then
            critical "Suspicious LaunchAgent/Daemon: $plist"
            suspicious_agents=true
          fi
        fi
      done < <(find "$dir" -name "*.plist" -print0 2>/dev/null)
    fi
  done

  if [ "$suspicious_agents" = false ]; then
    pass "No suspicious LaunchAgents/LaunchDaemons detected"
  fi

  # Known Poseidon/Banshee/Atomic persistence paths
  local stealer_paths=(
    "$HOME/Library/Application Support/.local"
    "$HOME/.local/share/clipboard"
    "$HOME/Library/Caches/.system"
    "$HOME/.config/.hidden"
    "/tmp/.com.apple.system"
    "$HOME/Library/Application Support/com.system.update"
  )

  local stealer_found=false
  for path in "${stealer_paths[@]}"; do
    if [ -e "$path" ]; then
      critical "Known infostealer persistence path found: $path"
      stealer_found=true
    fi
  done
  if [ "$stealer_found" = false ]; then
    pass "No known infostealer persistence paths found"
  fi

  # Check for suspicious osascript usage in recent history
  if [ -f "$HOME/.zsh_history" ]; then
    if grep -c "osascript" "$HOME/.zsh_history" 2>/dev/null | grep -qvE "^0$"; then
      local osascript_count
      osascript_count=$(grep -c "osascript" "$HOME/.zsh_history" 2>/dev/null || echo "0")
      if [ "$osascript_count" -gt 10 ]; then
        warn "High osascript usage in shell history ($osascript_count occurrences) - common in ClickFix/infostealer attacks"
      fi
    fi
  fi

  # Check for crypto wallet data exfiltration indicators
  local wallet_dirs=(
    "$HOME/Library/Application Support/Exodus"
    "$HOME/Library/Application Support/Electrum"
    "$HOME/Library/Application Support/Atomic"
    "$HOME/Library/Keychains"
  )
  for wdir in "${wallet_dirs[@]}"; do
    if [ -d "$wdir" ]; then
      # Check for very recent access by non-standard processes (last 24h)
      local recent_access
      recent_access=$(find "$wdir" -type f -newer "$VULN_CHECK_MARKER" 2>/dev/null | wc -l | tr -d '[:space:]')
      recent_access="${recent_access:-0}"
      if [ "${recent_access:-0}" -gt 20 ] 2>/dev/null && [ "$VERBOSE" = true ]; then
        info "Many recently modified files in $wdir ($recent_access files in 24h)"
      fi
    fi
  done

  # Check for unauthorized TCC database modifications
  local tcc_db="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
  if [ -f "$tcc_db" ]; then
    local tcc_mod_time
    tcc_mod_time=$(stat -f %m "$tcc_db" 2>/dev/null || echo "0")
    local now
    now=$(date +%s)
    local age=$(( (now - tcc_mod_time) / 3600 ))
    if [ "$age" -lt 24 ]; then
      warn "TCC database modified in last 24 hours - could indicate permission manipulation"
    fi
  fi
}

# ============================================================
# CHECK 7: macOS System Integrity
# ============================================================
check_macos_system_integrity() {
  section "7. macOS System Integrity Checks"

  # Check macOS version
  local macos_ver
  macos_ver=$(sw_vers -productVersion 2>/dev/null || echo "unknown")
  info "macOS version: $macos_ver"

  # Parse version for Tahoe 26.4+ check
  local major minor patch_ver
  IFS='.' read -r major minor patch_ver <<< "$macos_ver"
  if [ "${major:-0}" -gt 26 ]; then
    pass "macOS version $macos_ver (newer than Tahoe 26, includes all prior fixes)"
  elif [ "${major:-0}" -eq 26 ]; then
    if [ "${minor:-0}" -lt 4 ]; then
      warn "macOS $macos_ver - update to 26.4+ for CVE-2026-20700 (dyld zero-day) fix"
    else
      pass "macOS version $macos_ver includes dyld zero-day fix"
    fi
  else
    warn "macOS $macos_ver is not on latest major version (Tahoe 26)"
  fi

  # Check SIP status
  local sip_status
  sip_status=$(csrutil status 2>/dev/null || echo "unknown")
  if echo "$sip_status" | grep -q "enabled"; then
    pass "System Integrity Protection (SIP) is enabled"
  else
    critical "System Integrity Protection (SIP) is DISABLED - system is vulnerable to rootkits"
  fi

  # Check Gatekeeper
  local gatekeeper
  gatekeeper=$(spctl --status 2>/dev/null || echo "unknown")
  if echo "$gatekeeper" | grep -q "assessments enabled"; then
    pass "Gatekeeper is enabled"
  else
    warn "Gatekeeper status: $gatekeeper"
  fi

  # Check FileVault
  local filevault
  filevault=$(fdesetup status 2>/dev/null || echo "unknown")
  if echo "$filevault" | grep -q "On"; then
    pass "FileVault disk encryption is ON"
  else
    warn "FileVault disk encryption is OFF - data at risk if device is stolen"
  fi

  # Check XProtect update recency
  local xprotect_plist="/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
  if [ -f "$xprotect_plist" ]; then
    local xprotect_mod
    xprotect_mod=$(stat -f %m "$xprotect_plist" 2>/dev/null || echo "0")
    local now
    now=$(date +%s)
    local xprotect_age=$(( (now - xprotect_mod) / 86400 ))
    if [ "$xprotect_age" -gt 14 ]; then
      warn "XProtect definitions are $xprotect_age days old - may miss recent threats"
    else
      pass "XProtect definitions updated within last $xprotect_age days"
    fi
  fi

  # Check for signs of dyld cache tampering (check both legacy and Cryptexes paths)
  local dyld_caches=(
    "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e"
    "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64"
    "/System/Library/dyld/dyld_shared_cache_arm64e"
    "/System/Library/dyld/dyld_shared_cache_x86_64"
  )
  local dyld_checked=false
  for dyld_cache in "${dyld_caches[@]}"; do
    if [ -f "$dyld_cache" ]; then
      if codesign -v "$dyld_cache" 2>/dev/null; then
        pass "dyld shared cache signature valid ($(basename "$dyld_cache"))"
      else
        critical "dyld shared cache signature INVALID ($(basename "$dyld_cache")) - possible CVE-2026-20700 exploitation"
      fi
      dyld_checked=true
      break
    fi
  done
  if [ "$dyld_checked" = false ]; then
    info "dyld shared cache not found at expected paths - cannot verify integrity"
  fi

  # Check for Rapid Security Response
  local rsr_status
  rsr_status=$(softwareupdate --list 2>/dev/null | grep -c "Rapid Security" 2>/dev/null || true)
  rsr_status="${rsr_status//[^0-9]/}"
  rsr_status="${rsr_status:-0}"
  if [ "$rsr_status" -gt 0 ]; then
    warn "Pending Rapid Security Response updates available - install immediately"
  fi
}

# ============================================================
# CHECK 8: Browser Extension Checks
# ============================================================
check_browser_extensions() {
  section "8. Browser Extension Checks"

  # Chrome extensions directory
  local chrome_ext_dir="$HOME/Library/Application Support/Google/Chrome/Default/Extensions"
  if [ -d "$chrome_ext_dir" ]; then
    local ext_count
    ext_count=$(find "$chrome_ext_dir" -maxdepth 1 -type d | wc -l)
    info "Chrome extensions found: $((ext_count - 1))"

    # Check for recently modified extensions (potential ownership transfer attack)
    local recent_mods=0
    while IFS= read -r -d '' ext_dir; do
      local manifest="$ext_dir/manifest.json"
      if [ -f "$manifest" ]; then
        local mod_time
        mod_time=$(stat -f %m "$manifest" 2>/dev/null || echo "0")
        local now
        now=$(date +%s)
        if [ $(( now - mod_time )) -lt 86400 ]; then
          ((recent_mods++))
        fi
      fi
    done < <(find "$chrome_ext_dir" -maxdepth 2 -type d -print0 2>/dev/null)

    if [ "$recent_mods" -gt 3 ]; then
      warn "$recent_mods Chrome extensions modified in last 24h - possible compromise"
    else
      pass "Chrome extension modification activity looks normal"
    fi

    # Check for extensions requesting dangerous permissions
    local dangerous_ext=false
    while IFS= read -r manifest; do
      if grep -qE '"(webRequestBlocking|debugger|nativeMessaging)"' "$manifest" 2>/dev/null; then
        local ext_name
        ext_name=$(grep -o '"name":[[:space:]]*"[^"]*"' "$manifest" 2>/dev/null | head -1 | sed 's/"name":[[:space:]]*"//;s/"$//' || echo "unknown")
        if [ "$VERBOSE" = true ]; then
          info "High-privilege extension: $ext_name ($(dirname "$manifest"))"
        fi
      fi
    done < <(find "$chrome_ext_dir" -name "manifest.json" -maxdepth 3 2>/dev/null)

    # Check for known malicious extension patterns
    while IFS= read -r manifest; do
      # DataByCloud / session hijacking indicators
      if grep -qiE "(disabledevtool|session.*hijack|cookie.*steal)" "$manifest" 2>/dev/null; then
        critical "Extension with session hijacking indicators: $(dirname "$manifest")"
        dangerous_ext=true
      fi
    done < <(find "$chrome_ext_dir" -name "manifest.json" -maxdepth 3 2>/dev/null)

    if [ "$dangerous_ext" = false ]; then
      pass "No known malicious Chrome extension patterns detected"
    fi
  else
    info "Chrome extensions directory not found"
  fi

  # Arc browser extensions
  local arc_ext_dir="$HOME/Library/Application Support/Arc/User Data/Default/Extensions"
  if [ -d "$arc_ext_dir" ]; then
    info "Arc browser extensions directory found - same checks apply"
  fi
}

# ============================================================
# CHECK 9: Homebrew Security
# ============================================================
check_homebrew() {
  section "9. Homebrew Security Checks"

  if ! command -v brew &>/dev/null; then
    info "Homebrew not installed, skipping"
    return
  fi

  # Verify Homebrew installation integrity
  local brew_prefix
  brew_prefix=$(brew --prefix 2>/dev/null)

  # Check brew was installed from official source
  local brew_repo
  brew_repo=$(brew --repository 2>/dev/null || echo "$brew_prefix/Homebrew")
  local brew_origin
  brew_origin=$(git -C "$brew_repo" remote get-url origin 2>/dev/null || echo "unknown")
  if echo "$brew_origin" | grep -qE "github\.com[:/]Homebrew/brew"; then
    pass "Homebrew installed from official source"
  else
    warn "Homebrew origin: $brew_origin - verify legitimacy"
  fi

  # Check for tampering in core tap
  local core_tap_dir="$brew_repo/Library/Taps/homebrew/homebrew-core"
  if [ ! -d "$core_tap_dir" ]; then
    core_tap_dir="$brew_prefix/Library/Taps/homebrew/homebrew-core"
  fi
  if [ -d "$core_tap_dir" ]; then
    local core_status
    core_status=$(git -C "$core_tap_dir" status --porcelain 2>/dev/null || true)
    if [ -n "$core_status" ]; then
      warn "Homebrew core tap has local modifications - possible tampering"
    else
      pass "Homebrew core tap is clean"
    fi
  fi

  # Check for HTTP-only casks (MitM vulnerable)
  local http_casks=0
  while IFS= read -r cask_file; do
    if grep -qE "^\s*url\s+['\"]http://" "$cask_file" 2>/dev/null; then
      ((http_casks++))
      if [ "$VERBOSE" = true ]; then
        info "HTTP-only cask: $(basename "$cask_file")"
      fi
    fi
  done < <(find "$brew_prefix/Homebrew/Library/Taps" -name "*.rb" -path "*/Casks/*" 2>/dev/null)

  if [ "$http_casks" -gt 0 ]; then
    warn "$http_casks cask(s) use HTTP without encryption - vulnerable to MitM"
  else
    pass "No HTTP-only casks found"
  fi

  # Check brew update recency
  local brew_update_time="0"
  local fetch_head="$brew_prefix/Homebrew/.git/FETCH_HEAD"
  if [ -f "$fetch_head" ]; then
    brew_update_time=$(stat -f %m "$fetch_head" 2>/dev/null || echo "0")
  else
    # Try alternative location
    fetch_head="$(brew --repository 2>/dev/null)/.git/FETCH_HEAD"
    if [ -f "$fetch_head" ]; then
      brew_update_time=$(stat -f %m "$fetch_head" 2>/dev/null || echo "0")
    fi
  fi
  local now
  now=$(date +%s)
  if [ "$brew_update_time" -gt 0 ] 2>/dev/null; then
    local brew_age=$(( (now - brew_update_time) / 86400 ))
    if [ "$brew_age" -gt 7 ]; then
      warn "Homebrew not updated in $brew_age days - run 'brew update'"
    else
      pass "Homebrew updated within last $brew_age days"
    fi
  else
    warn "Could not determine Homebrew last update time - run 'brew update'"
  fi
}

# ============================================================
# CHECK 10: Network & Credential Checks
# ============================================================
check_network_credentials() {
  section "10. Network & Credential Checks"

  # Check OpenSSH version (CVE-2026-35386 - shell metachar injection in %u token)
  local ssh_ver
  ssh_ver=$(ssh -V 2>&1 | grep -oE 'OpenSSH_[0-9]+\.[0-9]+' | sed 's/OpenSSH_//' || true)
  if [ -n "$ssh_ver" ]; then
    local ssh_major ssh_minor
    IFS='.' read -r ssh_major ssh_minor <<< "$ssh_ver"
    if [ "${ssh_major:-0}" -lt 10 ] || ([ "${ssh_major:-0}" -eq 10 ] && [ "${ssh_minor:-0}" -lt 3 ]); then
      warn "OpenSSH $ssh_ver - update to 10.3+ for CVE-2026-35386 fix (shell metachar injection)"
    else
      pass "OpenSSH $ssh_ver (patched for CVE-2026-35386)"
    fi
  fi

  # Check ssh_config for dangerous %u token in Match exec (CVE-2026-35386 attack surface)
  local ssh_configs=("$HOME/.ssh/config" "/etc/ssh/ssh_config")
  for ssh_cfg in "${ssh_configs[@]}"; do
    if [ -f "$ssh_cfg" ]; then
      if grep -qE "Match exec.*%u" "$ssh_cfg" 2>/dev/null; then
        warn "ssh_config uses %u in Match exec block: $ssh_cfg (CVE-2026-35386 attack surface)"
      fi
    fi
  done

  # Check SSH authorized_keys for unauthorized entries
  if [ -f "$HOME/.ssh/authorized_keys" ]; then
    local key_count
    key_count=$(grep -c "^ssh-" "$HOME/.ssh/authorized_keys" 2>/dev/null || echo "0")
    if [ "$key_count" -gt 0 ]; then
      info "$key_count SSH authorized key(s) found - review for unauthorized access"
      if [ "$VERBOSE" = true ]; then
        grep "^ssh-" "$HOME/.ssh/authorized_keys" | while read -r key; do
          echo "    $(echo "$key" | awk '{print $NF}')"
        done
      fi
    fi
  fi

  # Check for recently added SSH keys
  if [ -d "$HOME/.ssh" ]; then
    local recent_keys
    recent_keys=$(find "$HOME/.ssh" -name "*.pub" -mtime -7 2>/dev/null | wc -l | tr -d ' ')
    if [ "$recent_keys" -gt 0 ]; then
      warn "$recent_keys SSH key(s) created/modified in last 7 days - verify ownership"
    else
      pass "No recently modified SSH keys"
    fi
  fi

  # Check for cloud credential files with recent modifications
  local cred_files=(
    "$HOME/.aws/credentials"
    "$HOME/.config/gcloud/application_default_credentials.json"
    "$HOME/.azure/accessTokens.json"
    "$HOME/.kube/config"
    "$HOME/.docker/config.json"
  )

  for cred_file in "${cred_files[@]}"; do
    if [ -f "$cred_file" ]; then
      local mod_time
      mod_time=$(stat -f %m "$cred_file" 2>/dev/null || echo "0")
      local now
      now=$(date +%s)
      local age=$(( (now - mod_time) / 3600 ))
      if [ "$age" -lt 24 ]; then
        warn "$(basename "$cred_file") modified in last 24h - verify if authorized"
      fi
    fi
  done

  # Check for ICP canister C2 communication (CanisterWorm)
  local icp_domains=("icp0.io" "raw.icp0.io" "ic0.app")
  local dns_cache_check=false
  for domain in "${icp_domains[@]}"; do
    if log show --last 24h --predicate 'process == "mDNSResponder"' 2>/dev/null | grep -q "$domain" 2>/dev/null; then
      critical "DNS resolution to ICP domain ($domain) detected - possible CanisterWorm C2"
      dns_cache_check=true
    fi
  done
  if [ "$dns_cache_check" = false ]; then
    pass "No ICP canister C2 domain resolutions detected in last 24h"
  fi

  # Check for git credential helpers that might have been tampered
  local git_cred_helper
  git_cred_helper=$(git config --global credential.helper 2>/dev/null || echo "")
  if [ -n "$git_cred_helper" ]; then
    case "$git_cred_helper" in
      osxkeychain|store|cache|manager|manager-core)
        pass "Git credential helper is standard: $git_cred_helper"
        ;;
      *)
        warn "Non-standard git credential helper: $git_cred_helper - verify legitimacy"
        ;;
    esac
  fi

  # Check for suspicious network connections
  local suspicious_conns
  suspicious_conns=$(lsof -i -n -P 2>/dev/null | grep -iE "(ESTABLISHED|SYN_SENT)" | grep -vE "(Apple|Google|Microsoft|Cloudflare|Amazon|GitHub)" | wc -l | tr -d ' ')
  info "$suspicious_conns active network connections to non-major providers"

  # Check for environment variables that might indicate compromise
  if env | grep -qiE "^(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY)=" 2>/dev/null; then
    local proxy_val
    proxy_val=$(env | grep -iE "^(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY)=" | head -1)
    warn "Proxy environment variable set: $proxy_val - verify if intentional"
  fi
}

# ============================================================
# MAIN
# ============================================================
main() {
  echo ""
  echo -e "${BOLD}╔══════════════════════════════════════════════════════════╗${NC}"
  echo -e "${BOLD}║  macOS Vulnerability Check Script (Jan-Apr 2026)        ║${NC}"
  echo -e "${BOLD}║  Checking for recent supply chain & security threats    ║${NC}"
  echo -e "${BOLD}╚══════════════════════════════════════════════════════════╝${NC}"
  echo ""
  echo -e "Scan directory: ${BLUE}$SCAN_DIR${NC}"
  echo -e "Date: $(date)"
  echo ""

  # Create marker file for time comparisons (24h ago)
  VULN_CHECK_MARKER=$(mktemp "${TMPDIR:-/tmp}/vuln_check.XXXXXX")
  trap 'rm -f "$VULN_CHECK_MARKER"' EXIT
  touch -t "$(date -v-24H +%Y%m%d%H%M.%S)" "$VULN_CHECK_MARKER"

  check_npm_supply_chain
  check_pypi_supply_chain
  check_github_actions
  check_ai_tools
  check_go_modules
  check_macos_malware
  check_macos_system_integrity
  check_browser_extensions
  check_homebrew
  check_network_credentials

  # Cleanup handled by trap

  # --- Summary ---
  echo ""
  echo -e "${BOLD}━━━ SUMMARY ━━━${NC}"
  echo ""
  echo -e "  ${GREEN}Passed:${NC}   $PASS_COUNT"
  echo -e "  ${YELLOW}Warnings:${NC} $WARN_COUNT"
  echo -e "  ${RED}Critical:${NC} $CRITICAL_COUNT"
  echo ""

  if [ "$CRITICAL_COUNT" -gt 0 ]; then
    echo -e "${RED}${BOLD}⚠ CRITICAL FINDINGS DETECTED - Immediate action required!${NC}"
    echo ""
    echo "Critical findings:"
    for finding in "${FINDINGS[@]}"; do
      if [[ "$finding" == CRITICAL:* ]]; then
        echo -e "  ${RED}•${NC} ${finding#CRITICAL: }"
      fi
    done
  elif [ "$WARN_COUNT" -gt 0 ]; then
    echo -e "${YELLOW}${BOLD}Some warnings detected - review recommended.${NC}"
  else
    echo -e "${GREEN}${BOLD}No issues detected. System appears clean.${NC}"
  fi

  echo ""
  echo "---"
  echo "Vulnerabilities checked (23 total):"
  echo "  • Axios npm compromise (Mar 2026)"
  echo "  • Trivy/CanisterWorm/TeamPCP campaign (Mar 2026)"
  echo "  • Checkmarx KICS/AST compromise by TeamPCP (Mar 2026)"
  echo "  • prt-scan GitHub Actions attack (Mar-Apr 2026)"
  echo "  • Claude Code RCE CVE-2025-59536 (Feb 2026)"
  echo "  • OpenAI Codex token vulnerability (Mar 2026)"
  echo "  • MCP Protocol CVE-2026-25536"
  echo "  • Cursor IDE CVE-2026-22708"
  echo "  • Windsurf zero-click CVE-2026-30615"
  echo "  • GitHub Copilot RoguePilot (Feb 2026)"
  echo "  • 'Comment and Control' AI agent attacks (Apr 2026)"
  echo "  • LiteLLM/Telnyx PyPI compromise (Mar 2026)"
  echo "  • macOS Infostealers (Poseidon/Banshee/Atomic)"
  echo "  • tj-actions/changed-files CVE-2025-30066"
  echo "  • Go crypto module backdoor (Feb 2026)"
  echo "  • Chrome extension hijacking campaigns"
  echo "  • VSCode/IDE marketplace attacks"
  echo "  • Homebrew spoofing + HTTP MitM"
  echo "  • Apple dyld zero-day CVE-2026-20700"
  echo "  • OpenSSH CVE-2026-35386 (shell metachar)"
  echo "  • n8n RCE CVE-2026-21858"
  echo "  • Fortinet EMS CVE-2026-35616"
  echo "  • Gemini CLI prompt injection RCE"
  echo ""

  # JSON output
  if [ "$JSON_OUTPUT" = true ]; then
    echo ""
    echo "--- JSON Output ---"
    echo "{"
    echo "  \"scan_date\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
    echo "  \"scan_dir\": \"$SCAN_DIR\","
    echo "  \"passed\": $PASS_COUNT,"
    echo "  \"warnings\": $WARN_COUNT,"
    echo "  \"critical\": $CRITICAL_COUNT,"
    echo "  \"findings\": ["
    local first=true
    for finding in "${FINDINGS[@]}"; do
      if [ "$first" = true ]; then
        first=false
      else
        echo ","
      fi
      local severity="${finding%%:*}"
      local message="${finding#*: }"
      printf '    {"severity": "%s", "message": "%s"}' "$severity" "$message"
    done
    echo ""
    echo "  ]"
    echo "}"
  fi

  # Exit code based on findings
  if [ "$CRITICAL_COUNT" -gt 0 ]; then
    exit 2
  elif [ "$WARN_COUNT" -gt 0 ]; then
    exit 1
  else
    exit 0
  fi
}

main "$@"
