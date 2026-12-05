#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

# Strip comments and #[cfg(test)] modules (never pipes into grep -q).
code_of() {
  awk '
    in_test == 1 {
      if ($0 ~ /^}$/) { in_test = 0 }
      next
    }
    held == 1 {
      if ($0 ~ /^mod /) { in_test = 1; held = 0; next }
      print heldline
      held = 0
    }
    /^#\[cfg\(test\)\]$/ { held = 1; heldline = $0; next }
    { print }
  ' "$1" | awk '
    /^[[:space:]]*\/\*/ && /\*\/[[:space:]]*$/ { next }
    /^[[:space:]]*\/\*/                        { inblk = 1; next }
    inblk { if ($0 ~ /\*\/[[:space:]]*$/) inblk = 0; next }
    /^[[:space:]]*\/\//                        { next }
    { print }
  '
}

fnbody() {
  local src="$1" sig="$2"
  awk -v sig="$sig" '
    index($0, sig) { inside = 1 }
    inside { print }
    inside && /^}$/ { exit }
  ' <<<"$src"
}

hasF() { grep -qF -- "$2" <<<"$1"; }

SI=panel/agent/src/routes/service_installer.rs
SITES=panel/backend/src/routes/sites.rs
MOD=panel/backend/src/routes/mod.rs
SETTINGS=panel/frontend/src/pages/Settings.tsx
DETAIL=panel/frontend/src/pages/SiteDetail.tsx

for f in "$SI" "$SITES" "$MOD" "$SETTINGS" "$DETAIL"; do
  [ -f "$f" ] || { bad "SETUP: missing $f"; exit 1; }
done

C_SI=$(code_of "$SI")
C_SITES=$(code_of "$SITES")
C_MOD=$(code_of "$MOD")
C_SETTINGS=$(code_of "$SETTINGS")
C_DETAIL=$(code_of "$DETAIL")

echo "── WAF availability probe & UI gating pins ──"

check_agent_waf_avail() {
  local src="$1"
  local status_fn avail_fn inst_fn
  status_fn=$(fnbody "$src" 'async fn install_status(')
  avail_fn=$(fnbody "$src" 'async fn waf_availability(')
  inst_fn=$(fnbody "$src" 'async fn install_waf(')
  hasF "$status_fn" 'waf_availability(waf_installed)' \
    && hasF "$status_fn" '"available": waf_available' \
    && hasF "$status_fn" '"unavailable_reason": waf_unavailable_reason' \
    && hasF "$avail_fn" 'pkg::available("libnginx-mod-http-modsecurity")' \
    && hasF "$inst_fn" 'pkg::available("libnginx-mod-http-modsecurity")' \
    && hasF "$inst_fn" 'StatusCode::NOT_IMPLEMENTED'
}

check_backend_waf_status() {
  local sites_src="$1" mod_src="$2"
  local fn_src
  fn_src=$(fnbody "$sites_src" 'pub async fn waf_status(')
  hasF "$mod_src" '.route("/api/sites/{id}/waf", get(sites::waf_status).put(sites::toggle_waf))' \
    && hasF "$fn_src" 'SITE_FOR_CALLER_ALL' \
    && hasF "$fn_src" 'agent_for_site_server(' \
    && hasF "$fn_src" '/services/install-status' \
    && hasF "$fn_src" '"unavailable_reason": unavailable_reason'
}

check_settings_unavailable_badge() {
  local src="$1"
  hasF "$src" 'svc.id === "waf" && status?.waf?.available === false' \
    && hasF "$src" 'Unavailable'
}

check_site_detail_waf_gate() {
  local src="$1"
  hasF "$src" '`/sites/${id}/waf`' \
    && hasF "$src" 'disabled={wafToggling || (!site.waf_enabled && (!wafHostStatus || !wafHostStatus.installed))}' \
    && hasF "$src" 'wafHostStatus.unavailable_reason'
}

if check_agent_waf_avail "$C_SI"; then
  ok "agent install_status and install_waf probe ModSecurity package availability and report unavailable_reason"
else
  bad "agent missing ModSecurity availability check or NOT_IMPLEMENTED guard"
fi

MUT=$(sed 's/StatusCode::NOT_IMPLEMENTED/StatusCode::OK/g' <<<"$C_SI")
if ! check_agent_waf_avail "$MUT"; then
  ok "negative control: dropping NOT_IMPLEMENTED guard triggers agent availability detector"
else
  bad "negative control failed: agent detector missed dropped NOT_IMPLEMENTED guard"
fi

if check_backend_waf_status "$C_SITES" "$C_MOD"; then
  ok "backend exposes owner-scoped GET /api/sites/{id}/waf resolving the site's host agent"
else
  bad "backend missing owner-scoped GET /api/sites/{id}/waf route or handler"
fi

MUT=$(sed 's/SITE_FOR_CALLER_ALL/UNSCOPED_QUERY/g' <<<"$C_SITES")
if ! check_backend_waf_status "$MUT" "$C_MOD"; then
  ok "negative control: dropping SITE_FOR_CALLER_ALL triggers backend WAF status detector"
else
  bad "negative control failed: backend detector missed dropped ownership scope"
fi

if check_settings_unavailable_badge "$C_SETTINGS"; then
  ok "Settings -> Services shows Unavailable badge instead of Install when waf.available is false"
else
  bad "Settings -> Services missing Unavailable state for waf.available === false"
fi

MUT=$(sed 's/status?\.waf?\.available === false/false/g' <<<"$C_SETTINGS")
if ! check_settings_unavailable_badge "$MUT"; then
  ok "negative control: dropping waf.available check triggers Settings detector"
else
  bad "negative control failed: Settings detector missed dropped waf.available check"
fi

if check_site_detail_waf_gate "$C_DETAIL"; then
  ok "SiteDetail fetches /sites/{id}/waf and disables Enable WAF when ModSecurity is not installed or unavailable"
else
  bad "SiteDetail missing /sites/{id}/waf fetch or disabled guard on Enable WAF"
fi

MUT=$(sed 's/!wafHostStatus\.installed/false/g' <<<"$C_DETAIL")
if ! check_site_detail_waf_gate "$MUT"; then
  ok "negative control: dropping !wafHostStatus.installed guard triggers SiteDetail detector"
else
  bad "negative control failed: SiteDetail detector missed dropped installed guard"
fi

printf '\nResults: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
