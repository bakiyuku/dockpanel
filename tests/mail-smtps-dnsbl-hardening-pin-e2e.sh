#!/usr/bin/env bash
# Regression pins for PR 3 — Postfix SMTPS (465), webmail sub_filter_types,
# RHEL mail documentation truth, DNSBL open-resolver refusal handling, and
# Nginx/PHP version-disclosure hardening (Bugs #12, #16, #18, #19, #21).
#
#   Bug #12  Postfix master.cf must configure active unchrooted submission (587)
#            and numeric 465 (SMTPS / wrappermode) via exact first-token checks
#            (never starts_with("submission"), which collides with "submissions"),
#            plus an agent startup heal validated by `postfix check`.
#   Bug #16  webmail_nginx_block must not list text/html in sub_filter_types
#            (Nginx already filters text/html by default and emits a warning).
#   Bug #18  README.md, docs/getting-started.md, and docs/testing.md must no
#            longer claim the mail server still refuses on RHEL/RPM.
#   Bug #19  Mail DNSBL check must drop retired SORBS zones, classify
#            127.255.255.0/24 as DnsblOutcome::Refused (open_resolver_blocked),
#            and surface refusal guidance in Mail.tsx.
#   Bug #21  Suppress Nginx version tokens and X-Powered-By across the global
#            00-dockpanel-hardening.conf drop-in, site/webmail/frontend nginx
#            templates, and PHP 99-dockpanel-security.ini (expose_php = Off)
#            reusing shared host_env::write_php_ini_dropin.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

AGENT_MAIL=panel/agent/src/routes/mail.rs
AGENT_MAIN=panel/agent/src/main.rs
AGENT_NGINX=panel/agent/src/services/nginx.rs
AGENT_PHP=panel/agent/src/routes/php.rs
AGENT_SI=panel/agent/src/routes/service_installer.rs
BACKEND_MAIL=panel/backend/src/routes/mail.rs
FRONTEND_MAIL=panel/frontend/src/pages/Mail.tsx
TPL_HTTP=panel/agent/src/templates/nginx/http.conf
TPL_HTTPS=panel/agent/src/templates/nginx/https.conf
TPL_PROXY=panel/agent/src/templates/nginx/proxy.conf
FE_NGINX=panel/frontend/nginx.conf
WEB_NGINX=website/client/nginx.conf
SETUP=scripts/setup.sh
UPDATE=scripts/update.sh
README=README.md
GETTING_STARTED=docs/getting-started.md
TESTING=docs/testing.md

for f in "$AGENT_MAIL" "$AGENT_MAIN" "$AGENT_NGINX" "$AGENT_PHP" "$AGENT_SI" \
         "$BACKEND_MAIL" "$FRONTEND_MAIL" "$TPL_HTTP" "$TPL_HTTPS" "$TPL_PROXY" \
         "$FE_NGINX" "$WEB_NGINX" "$SETUP" "$UPDATE" "$README" "$GETTING_STARTED" "$TESTING"; do
  [ -f "$f" ] || { echo "missing subject $f"; exit 1; }
done

# Production Rust code only (strips #[cfg(test)] mod ... and line/block comments).
code_of() {
  awk '
    held == 1 {
      if ($0 ~ /^mod /) { exit }
      print heldline
      held = 0
    }
    /^#\[cfg\(test\)\]$/ { held = 1; heldline = $0; next }
    { print }
  ' "$1" | grep -vE '^[[:space:]]*(///|//!|//|\*|/\*)'
}

tests_of() {
  awk '
    held == 1 {
      if ($0 ~ /^mod /) { in_tests = 1; print heldline }
      held = 0
    }
    /^#\[cfg\(test\)\]$/ { held = 1; heldline = $0; next }
    in_tests { print }
  ' "$1"
}

sh_code_of() {
  grep -vE '^[[:space:]]*#' "$1"
}

fn_body_of() {
  awk -v name="$2" '
    /^(pub(\(crate\))? )?(async )?fn / {
      if ($0 ~ "^(pub(\\(crate\\))? )?(async )?fn " name "\\(") { inside=1; print; next }
      inside=0
    }
    inside { print }
  ' <<<"$1"
}

has()   { grep -qF -- "$2" <<<"$1"; }
hasre() { grep -qE -- "$2" <<<"$1"; }

# Shared detectors exercised against both real subjects and planted defects.
detect_submission_prefix_collision() {
  has "$1" 't.starts_with("submission")'
}
detect_redundant_sub_filter_text_html() {
  hasre "$1" 'sub_filter_types[^;]*text/html'
}
detect_stale_rhel_mail_refusal() {
  hasre "$1" 'mail server(\*\*|) still refuses|still refuses to install on the RHEL family'
}
detect_dead_sorbs_zone() {
  hasre "$1" '(dnsbl|spam\.dnsbl)\.sorbs\.net'
}
detect_missing_hardening_directives() {
  ! (has "$1" 'server_tokens off;' && has "$1" 'fastcgi_hide_header X-Powered-By;' && has "$1" 'proxy_hide_header X-Powered-By;')
}

AGENT_MAIL_CODE=$(code_of "$AGENT_MAIL")
AGENT_MAIL_TESTS=$(tests_of "$AGENT_MAIL")
AGENT_MAIN_CODE=$(code_of "$AGENT_MAIN")
AGENT_NGINX_CODE=$(code_of "$AGENT_NGINX")
AGENT_NGINX_TESTS=$(tests_of "$AGENT_NGINX")
AGENT_PHP_CODE=$(code_of "$AGENT_PHP")
AGENT_SI_CODE=$(code_of "$AGENT_SI")
BACKEND_MAIL_CODE=$(code_of "$BACKEND_MAIL")
BACKEND_MAIL_TESTS=$(tests_of "$BACKEND_MAIL")
FRONTEND_MAIL_CODE=$(grep -vE '^[[:space:]]*//' "$FRONTEND_MAIL")
SETUP_CODE=$(sh_code_of "$SETUP")
UPDATE_CODE=$(sh_code_of "$UPDATE")

echo "── §0 instrument and negative controls ──"

if [ "$(wc -l <<<"$AGENT_MAIL_CODE")" -gt 1500 ] \
   && [ "$(wc -l <<<"$BACKEND_MAIL_CODE")" -gt 1500 ] \
   && [ "$(wc -l <<<"$AGENT_NGINX_CODE")" -gt 800 ]; then
  ok "code_of preserved production code across mail.rs (agent & backend) and services/nginx.rs"
else
  bad "code_of stripped too much production code — checks below would be vacuous"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

printf 'let has = lines.any(|l| { let t = l.trim_start(); !t.starts_with("#") && t.starts_with("submission") });\n' > "$TMP/bad_sub.rs"
if detect_submission_prefix_collision "$(code_of "$TMP/bad_sub.rs")"; then
  ok "CONTROL: detector catches planted starts_with(\"submission\") collision (#12)"
else
  bad "CONTROL: detector failed to catch planted starts_with(\"submission\") collision"
fi

printf 'sub_filter_types text/html application/json;\n' > "$TMP/bad_subfilter.rs"
if detect_redundant_sub_filter_text_html "$(code_of "$TMP/bad_subfilter.rs")"; then
  ok "CONTROL: detector catches planted sub_filter_types text/html duplicate warning (#16)"
else
  bad "CONTROL: detector failed to catch planted sub_filter_types text/html"
fi

printf 'the mail server still refuses there, and UFW refuses.\n' > "$TMP/bad_doc.md"
if detect_stale_rhel_mail_refusal "$(cat "$TMP/bad_doc.md")"; then
  ok "CONTROL: detector catches planted stale RHEL mail-refusal prose (#18)"
else
  bad "CONTROL: detector failed to catch planted stale RHEL mail-refusal prose"
fi

printf 'let blacklists = vec![("dnsbl.sorbs.net", "SORBS")];\n' > "$TMP/bad_rbl.rs"
if detect_dead_sorbs_zone "$(code_of "$TMP/bad_rbl.rs")"; then
  ok "CONTROL: detector catches planted retired SORBS zone (#19)"
else
  bad "CONTROL: detector failed to catch planted retired SORBS zone"
fi

printf 'server_tokens off;\n' > "$TMP/bad_harden.conf"
if detect_missing_hardening_directives "$(cat "$TMP/bad_harden.conf")"; then
  ok "CONTROL: detector catches incomplete nginx hardening drop-in (#21)"
else
  bad "CONTROL: detector failed to catch incomplete nginx hardening drop-in"
fi

echo
echo "── §1 Bug #12: Postfix SMTPS port 465 & startup heal ──"

MASTER_HELPER=$(fn_body_of "$AGENT_MAIL_CODE" ensure_submission_and_submissions_master_cf)
if [ -n "$MASTER_HELPER" ] \
   && ! detect_submission_prefix_collision "$MASTER_HELPER" \
   && has "$MASTER_HELPER" 'split_whitespace().next() == Some("submission")' \
   && has "$MASTER_HELPER" 'Some("submissions" | "smtps" | "465")'; then
  ok "ensure_submission_and_submissions_master_cf uses exact first-token matching for 587 and 465"
else
  bad "ensure_submission_and_submissions_master_cf missing or regressed to prefix matching"
fi

if has "$MASTER_HELPER" '465 inet n - n - - smtpd' \
   && has "$MASTER_HELPER" 'smtpd_tls_wrappermode=yes' \
   && has "$MASTER_HELPER" 'smtpd_reject_unlisted_recipient=no'; then
  ok "465 SMTPS block is unchrooted (n), enables wrappermode, and uses numeric port 465"
else
  bad "465 SMTPS master.cf block is missing required directives"
fi

MAIL_INSTALL_FN=$(fn_body_of "$AGENT_MAIL_CODE" mail_install)
HEAL_SUB_FN=$(fn_body_of "$AGENT_MAIL_CODE" heal_postfix_submissions)
if has "$MAIL_INSTALL_FN" 'ensure_submission_and_submissions_master_cf' \
   && has "$HEAL_SUB_FN" 'ensure_submission_and_submissions_master_cf' \
   && has "$HEAL_SUB_FN" 'DockPanel mail configuration' \
   && has "$HEAL_SUB_FN" 'ensure_postfix_runtime_dir().await' \
   && has "$HEAL_SUB_FN" 'safe_command_unsandboxed("postfix", &[])' \
   && has "$HEAL_SUB_FN" '.arg("check")' \
   && ! has "$HEAL_SUB_FN" 'safe_command("postfix")' \
   && has "$AGENT_MAIN_CODE" 'routes::mail::heal_postfix_submissions()'; then
  ok "mail_install and startup heal_postfix_submissions configure 465 with unsandboxed postfix check rollback"
else
  bad "mail_install or startup heal_postfix_submissions wiring is incomplete or sandboxed"
fi

if has "$AGENT_MAIL_TESTS" 'master_cf_active_submissions_does_not_mask_missing_submission' \
   && has "$AGENT_MAIL_TESTS" 'master_cf_enables_both_submission_and_465_from_commented_stock'; then
  ok "agent routes/mail.rs carries unit tests for submission/465 master.cf logic"
else
  bad "agent routes/mail.rs is missing unit tests for submission/465 master.cf logic"
fi

echo
echo "── §2 Bug #16: Webmail Nginx sub_filter_types warning ──"

WEBMAIL_FN=$(fn_body_of "$AGENT_MAIL_CODE" webmail_nginx_block)
if ! detect_redundant_sub_filter_text_html "$WEBMAIL_FN" \
   && has "$WEBMAIL_FN" 'sub_filter_types application/json application/javascript text/javascript;'; then
  ok "webmail_nginx_block omits redundant text/html from sub_filter_types"
else
  bad "webmail_nginx_block still emits redundant text/html in sub_filter_types"
fi

echo
echo "── §3 Bug #18: Docs reflect RHEL mail support ──"

DOC_DRIFT=0
for doc in "$README" "$GETTING_STARTED" "$TESTING"; do
  if detect_stale_rhel_mail_refusal "$(cat "$doc")"; then
    bad "$doc still claims the mail server refuses on RHEL/RPM"
    DOC_DRIFT=1
  fi
done
[ "$DOC_DRIFT" -eq 0 ] && ok "README.md, docs/getting-started.md, and docs/testing.md no longer claim RHEL mail refusal"

echo
echo "── §4 Bug #19: Mail DNSBL retired SORBS removal & refusal reporting ──"

if ! detect_dead_sorbs_zone "$BACKEND_MAIL_CODE"; then
  ok "retired SORBS DNSBL zones removed from panel/backend/src/routes/mail.rs"
else
  bad "retired SORBS DNSBL zones still present in panel/backend/src/routes/mail.rs"
fi

if has "$BACKEND_MAIL_CODE" 'enum DnsblOutcome' \
   && has "$BACKEND_MAIL_CODE" 'DnsblOutcome::Refused' \
   && has "$BACKEND_MAIL_CODE" '"refused": refused' \
   && has "$BACKEND_MAIL_CODE" '"open_resolver_blocked"' \
   && has "$BACKEND_MAIL_TESTS" 'dnsbl_outcome_classifies_refusal_listing_and_clean'; then
  ok "backend DNSBL check classifies 127.255.255.0/24 as Refused (open_resolver_blocked) with unit tests"
else
  bad "backend DNSBL refusal classification or unit tests missing"
fi

if has "$FRONTEND_MAIL_CODE" 'refused?: boolean' \
   && has "$FRONTEND_MAIL_CODE" 'query refused (public DNS blocked — use a local resolver)' \
   && has "$FRONTEND_MAIL_CODE" 'no answer'; then
  ok "Mail.tsx distinguishes refused open-resolver DNSBL responses from unreachable no-answer"
else
  bad "Mail.tsx missing refused DNSBL guidance or lost no-answer fallback"
fi

echo
echo "── §5 Bug #21: Version disclosure hardening (Nginx & PHP) ──"

if has "$WEBMAIL_FN" 'proxy_hide_header X-Powered-By;'; then
  ok "webmail_nginx_block hides upstream X-Powered-By"
else
  bad "webmail_nginx_block missing proxy_hide_header X-Powered-By"
fi

HARDEN_FN=$(fn_body_of "$AGENT_NGINX_CODE" ensure_hardening_conf)
if [ -n "$HARDEN_FN" ] \
   && ! detect_missing_hardening_directives "$AGENT_NGINX_CODE" \
   && has "$AGENT_NGINX_CODE" '/etc/nginx/conf.d/00-dockpanel-hardening.conf' \
   && has "$HARDEN_FN" 'restore_or_remove' \
   && has "$AGENT_MAIN_CODE" 'services::nginx::ensure_hardening_conf().await' \
   && has "$AGENT_NGINX_TESTS" 'hardening_dropin_and_templates_hide_version_headers'; then
  ok "agent ensure_hardening_conf writes 00-dockpanel-hardening.conf with nginx -t rollback at startup"
else
  bad "agent ensure_hardening_conf missing, incomplete, or not called from main.rs"
fi

TPL_HTTP_TXT=$(cat "$TPL_HTTP")
TPL_HTTPS_TXT=$(cat "$TPL_HTTPS")
TPL_PROXY_TXT=$(cat "$TPL_PROXY")
FE_NGINX_TXT=$(cat "$FE_NGINX")
WEB_NGINX_TXT=$(cat "$WEB_NGINX")
HTTPS_TOKENS_COUNT=$(grep -cF 'server_tokens off;' <<<"$TPL_HTTPS_TXT" || true)

if has "$TPL_HTTP_TXT" 'server_tokens off;' \
   && has "$TPL_HTTP_TXT" 'fastcgi_hide_header X-Powered-By;' \
   && [ "$HTTPS_TOKENS_COUNT" -ge 2 ] \
   && has "$TPL_HTTPS_TXT" 'proxy_hide_header X-Powered-By;' \
   && has "$TPL_HTTPS_TXT" 'fastcgi_hide_header X-Powered-By;' \
   && has "$TPL_PROXY_TXT" 'server_tokens off;' \
   && has "$TPL_PROXY_TXT" 'proxy_hide_header X-Powered-By;' \
   && has "$FE_NGINX_TXT" 'server_tokens off;' \
   && has "$WEB_NGINX_TXT" 'server_tokens off;'; then
  ok "all Nginx site and frontend templates set server_tokens off and hide X-Powered-By"
else
  bad "one or more Nginx templates are missing server_tokens off or X-Powered-By hiding"
fi

RPM_PHP_FN=$(fn_body_of "$AGENT_PHP_CODE" install_version_rpm)
REMI_PHP_FN=$(fn_body_of "$AGENT_PHP_CODE" install_version_remi)
DEB_PHP_FN=$(fn_body_of "$AGENT_PHP_CODE" install_version)
SI_PHP_FN=$(fn_body_of "$AGENT_SI_CODE" install_php)

if has "$RPM_PHP_FN" 'write_php_ini_dropin' \
   && has "$RPM_PHP_FN" '99-dockpanel-security.ini' \
   && has "$REMI_PHP_FN" 'write_php_ini_dropin' \
   && has "$REMI_PHP_FN" '99-dockpanel-security.ini' \
   && has "$DEB_PHP_FN" 'write_php_ini_dropin' \
   && has "$DEB_PHP_FN" '99-dockpanel-security.ini' \
   && has "$SI_PHP_FN" 'write_php_ini_dropin' \
   && has "$SI_PHP_FN" '99-dockpanel-security.ini'; then
  ok "all four PHP install paths reuse host_env::write_php_ini_dropin for 99-dockpanel-security.ini"
else
  bad "one or more PHP install paths do not call host_env::write_php_ini_dropin for 99-dockpanel-security.ini"
fi

if has "$SETUP_CODE" '00-dockpanel-hardening.conf' \
   && ! detect_missing_hardening_directives "$SETUP_CODE" \
   && has "$SETUP_CODE" '99-dockpanel-security.ini' \
   && has "$SETUP_CODE" 'expose_php = Off' \
   && has "$UPDATE_CODE" '00-dockpanel-hardening.conf' \
   && ! detect_missing_hardening_directives "$UPDATE_CODE" \
   && has "$UPDATE_CODE" '99-dockpanel-security.ini' \
   && has "$UPDATE_CODE" 'expose_php = Off'; then
  ok "setup.sh and update.sh mirror 00-dockpanel-hardening.conf and 99-dockpanel-security.ini (expose_php = Off)"
else
  bad "setup.sh or update.sh missing nginx hardening drop-in or PHP expose_php = Off drop-in"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
