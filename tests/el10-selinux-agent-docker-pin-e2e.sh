#!/usr/bin/env bash
# Regression pins for EL10 SELinux agent socket, ACME webroot, Docker bind-mount
# labelling, Roundcube DB ownership, and PowerDNS RPM ReadWritePaths (Bugs #2,
# #3, #4, #5-Unit).
#
#   Bug #2      Nginx (httpd_t) could not connect to /var/run/dockpanel/agent.sock
#               on Enforcing SELinux without persistent httpd_var_run_t fcontext,
#               a minimal dockpanel-agent policy module, and ExecStartPost
#               restorecon on the agent unit.
#   Bug #3      /var/www/acme lacked persistent httpd_sys_content_t labelling and
#               0755 mode across setup.sh, update.sh, and install-agent.sh.
#   Bug #4      Docker bind mounts under /var/lib/dockpanel/apps failed with
#               EACCES under SELinux without persistent container_file_t fcontext
#               plus lowercase :z (shared, NEVER uppercase :Z) bind suffix, and
#               Roundcube's SQLite DB dir needed 33:33 ownership + container_file_t
#               labelling.
#   Bug #5-Unit RPM PowerDNS keeps configs in /etc/pdns rather than /etc/powerdns;
#               the agent unit must list -/etc/pdns (with the '-' prefix) so the
#               sandbox permits writes on RHEL/EL10 while remaining optional on
#               Debian/Ubuntu.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

UNIT=panel/agent/dockpanel-agent.service
SETUP=scripts/setup.sh
UPDATE=scripts/update.sh
INSTALL_AGENT=scripts/install-agent.sh
HOST_ENV=panel/agent/src/services/host_env.rs
DOCKER_APPS=panel/agent/src/services/docker_apps.rs
GIT_BUILD=panel/agent/src/services/git_build.rs
MAIL=panel/agent/src/routes/mail.rs

for f in "$UNIT" "$SETUP" "$UPDATE" "$INSTALL_AGENT" "$HOST_ENV" "$DOCKER_APPS" "$GIT_BUILD" "$MAIL"; do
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

# Shell / systemd unit code only (strips full-line # comments).
sh_code_of() {
  grep -vE '^[[:space:]]*#' "$1"
}

# Extract a top-level Rust fn body from stripped code.
fn_body_of() {
  awk -v name="$2" '
    /^[[:space:]]*(pub )?(pub\(crate\) )?(async )?fn / {
      if ($0 ~ "(pub |pub\\(crate\\) )?(async )?fn " name "\\(") { inside=1; next }
      inside=0
    }
    inside { print }
  ' <<<"$1"
}

has()   { grep -qF -- "$2" <<<"$1"; }
hasre() { grep -qE -- "$2" <<<"$1"; }

# Detectors reused for both real subjects and planted negative controls.
detect_enforcing_only_selinux() {
  has "$1" 'getenforce' && has "$1" '"Enforcing"' && ! has "$1" '"Permissive"'
}
detect_uppercase_z_bind() {
  hasre "$1" '":Z"|\{[^}]*\}:Z'
}
detect_missing_pdns_optional_rwp() {
  ! hasre "$1" '^ReadWritePaths=.* -/etc/pdns( |$)' || hasre "$1" '^ReadWritePaths=.* /etc/pdns( |$)'
}
detect_missing_sock_restorecon() {
  ! hasre "$1" '^ExecStartPost=.*restorecon /var/run/dockpanel/agent\.sock'
}
detect_unhardened_webmail_db() {
  ! has "$1" '"33:33"' || ! has "$1" 'selinux_label_path(&webmail_db, "container_file_t")' || ! has "$1" 'selinux_shared_bind_suffix()'
}

UNIT_CODE=$(sh_code_of "$UNIT")
SETUP_CODE=$(sh_code_of "$SETUP")
UPDATE_CODE=$(sh_code_of "$UPDATE")
INSTALL_AGENT_CODE=$(sh_code_of "$INSTALL_AGENT")
HOST_ENV_CODE=$(code_of "$HOST_ENV")
HOST_ENV_TESTS=$(tests_of "$HOST_ENV")
DOCKER_APPS_CODE=$(code_of "$DOCKER_APPS")
GIT_BUILD_CODE=$(code_of "$GIT_BUILD")
MAIL_CODE=$(code_of "$MAIL")

echo "── §0 instrument and negative controls ──"

if [ "$(wc -l <<<"$HOST_ENV_CODE")" -gt 100 ] \
   && [ "$(wc -l <<<"$DOCKER_APPS_CODE")" -gt 1000 ] \
   && [ "$(wc -l <<<"$GIT_BUILD_CODE")" -gt 500 ] \
   && [ "$(wc -l <<<"$MAIL_CODE")" -gt 500 ]; then
  ok "code_of preserved production code across all four Rust subjects"
else
  bad "code_of stripped too much production code — checks below would be vacuous"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

printf 'if [ "$(getenforce)" = "Enforcing" ]; then setsebool -P httpd_can_network_connect on; fi\n' > "$TMP/enforcing_only.sh"
if detect_enforcing_only_selinux "$(sh_code_of "$TMP/enforcing_only.sh")"; then
  ok "CONTROL: detector catches Enforcing-only SELinux guard missing Permissive"
else
  bad "CONTROL: detector failed to catch Enforcing-only SELinux guard"
fi

printf 'fn bind() -> &str { ":Z" }\n' > "$TMP/bad_Z.rs"
if detect_uppercase_z_bind "$(code_of "$TMP/bad_Z.rs")"; then
  ok "CONTROL: detector catches planted uppercase :Z private SELinux bind suffix"
else
  bad "CONTROL: detector failed to catch planted uppercase :Z bind suffix"
fi

printf 'ReadWritePaths=/etc/nginx -/etc/powerdns /etc/pdns\n' > "$TMP/bad_rwp.service"
if detect_missing_pdns_optional_rwp "$(sh_code_of "$TMP/bad_rwp.service")"; then
  ok "CONTROL: detector catches unprefixed /etc/pdns in ReadWritePaths"
else
  bad "CONTROL: detector failed to catch unprefixed /etc/pdns"
fi

printf 'ExecStartPost=/bin/sh -c "chmod 660 /var/run/dockpanel/agent.sock; true"\n' > "$TMP/bad_post.service"
if detect_missing_sock_restorecon "$(sh_code_of "$TMP/bad_post.service")"; then
  ok "CONTROL: detector catches ExecStartPost missing restorecon on agent.sock"
else
  bad "CONTROL: detector failed to catch ExecStartPost missing restorecon"
fi

printf 'async fn webmail_install() { let _ = format!("{webmail_db}:/var/roundcube/db"); }\n' > "$TMP/bad_mail.rs"
if detect_unhardened_webmail_db "$(code_of "$TMP/bad_mail.rs")"; then
  ok "CONTROL: detector catches Roundcube webmail_install missing 33:33 chown or SELinux labelling"
else
  bad "CONTROL: detector failed to catch unhardened webmail_install"
fi

echo
echo "── §1 Bug #2 + #5-Unit: dockpanel-agent.service unit hardening ──"

if ! detect_missing_sock_restorecon "$UNIT_CODE" \
   && has "$UNIT_CODE" 'command -v restorecon >/dev/null 2>&1 && restorecon /var/run/dockpanel/agent.sock'; then
  ok "dockpanel-agent.service ExecStartPost restores SELinux context on agent.sock"
else
  bad "dockpanel-agent.service ExecStartPost is missing restorecon for agent.sock"
fi

if ! detect_missing_pdns_optional_rwp "$UNIT_CODE" \
   && has "$UNIT_CODE" '-/etc/powerdns' \
   && has "$UNIT_CODE" '-/etc/pdns'; then
  ok "dockpanel-agent.service ReadWritePaths includes optional -/etc/pdns alongside -/etc/powerdns"
else
  bad "dockpanel-agent.service ReadWritePaths is missing -/etc/pdns or listed it unprefixed"
fi

echo
echo "── §2 Bugs #2, #3, #4: SELinux setup in setup.sh, update.sh, and install-agent.sh ──"

for pair in "setup.sh|$SETUP_CODE" "update.sh|$UPDATE_CODE" "install-agent.sh|$INSTALL_AGENT_CODE"; do
  name="${pair%%|*}"
  src="${pair#*|}"

  if has "$src" 'configure_selinux()' && [ "$(grep -c 'configure_selinux' <<<"$src")" -ge 2 ]; then
    ok "$name defines and invokes configure_selinux()"
  else
    bad "$name is missing configure_selinux() definition or invocation"
  fi

  if ! detect_enforcing_only_selinux "$src" \
     && has "$src" '"Enforcing"' \
     && has "$src" '"Permissive"'; then
    ok "$name applies SELinux policy in both Enforcing and Permissive modes"
  else
    bad "$name only handles Enforcing mode or dropped Permissive SELinux handling"
  fi

  if has "$src" 'httpd_can_network_connect' \
     && has "$src" 'policycoreutils-python-utils' \
     && has "$src" 'checkpolicy'; then
    ok "$name preserves httpd_can_network_connect and best-effort installs SELinux policy tools"
  else
    bad "$name dropped httpd_can_network_connect or SELinux policy tool installation"
  fi

  if has "$src" "semanage fcontext -a -t httpd_var_run_t '/run/dockpanel(/.*)?'" \
     && has "$src" "semanage fcontext -m -t httpd_var_run_t '/run/dockpanel(/.*)?'" \
     && has "$src" 'restorecon -RF /run/dockpanel' \
     && has "$src" "semanage fcontext -a -t httpd_sys_content_t '/var/www/acme(/.*)?'" \
     && has "$src" "semanage fcontext -m -t httpd_sys_content_t '/var/www/acme(/.*)?'" \
     && has "$src" 'chmod 0755 /var/www/acme' \
     && has "$src" 'restorecon -RF /var/www/acme' \
     && has "$src" "semanage fcontext -a -t container_file_t '/var/lib/dockpanel/apps(/.*)?'" \
     && has "$src" "semanage fcontext -m -t container_file_t '/var/lib/dockpanel/apps(/.*)?'" \
     && has "$src" 'restorecon -RF /var/lib/dockpanel/apps'; then
    ok "$name sets persistent fcontexts (-a/-m) and restorecon -RF for /run/dockpanel, /var/www/acme, and /var/lib/dockpanel/apps"
  else
    bad "$name is missing one or more persistent fcontext rules or restorecon -RF calls"
  fi

  if has "$src" 'module dockpanel-agent 1.0;' \
     && has "$src" 'allow httpd_t unconfined_service_t:unix_stream_socket connectto;' \
     && has "$src" 'allow httpd_t httpd_var_run_t:sock_file write;' \
     && has "$src" 'allow httpd_t httpd_var_run_t:dir search;' \
     && has "$src" 'checkmodule -M -m' \
     && has "$src" 'semodule_package' \
     && has "$src" 'semodule -i' \
     && has "$src" 'mktemp -d'; then
    ok "$name compiles and installs minimal dockpanel-agent SELinux module in a temp dir"
  else
    bad "$name is missing dockpanel-agent SELinux module compilation or cleanup"
  fi
done

echo
echo "── §3 Bug #4: shared :z bind-mount helper & Roundcube DB hardening ──"

if has "$HOST_ENV_CODE" 'pub fn selinux_shared_bind_suffix()' \
   && has "$HOST_ENV_CODE" 'is_selinux_enabled()' \
   && has "$HOST_ENV_CODE" '":z"' \
   && ! detect_uppercase_z_bind "$HOST_ENV_CODE"; then
  ok "host_env::selinux_shared_bind_suffix returns lowercase :z when SELinux is enabled (never :Z)"
else
  bad "host_env::selinux_shared_bind_suffix missing, broken, or uses uppercase :Z"
fi

if ! detect_uppercase_z_bind "$DOCKER_APPS_CODE" \
   && ! detect_uppercase_z_bind "$GIT_BUILD_CODE" \
   && ! detect_uppercase_z_bind "$MAIL_CODE"; then
  ok "zero uppercase :Z bind-mount suffixes across docker_apps.rs, git_build.rs, and mail.rs"
else
  bad "uppercase :Z private SELinux bind suffix appeared in production Rust code"
fi

DEPLOY_BODY=$(fn_body_of "$DOCKER_APPS_CODE" "deploy_app")
MIGRATE_BODY=$(fn_body_of "$DOCKER_APPS_CODE" "migrate_unmounted_volumes")
if has "$DEPLOY_BODY" 'host_env::selinux_shared_bind_suffix()' \
   && has "$MIGRATE_BODY" 'host_env::selinux_shared_bind_suffix()'; then
  ok "docker_apps.rs applies host_env::selinux_shared_bind_suffix() in both deploy_app and migrate_unmounted_volumes"
else
  bad "docker_apps.rs is missing selinux_shared_bind_suffix() in deploy_app or migrate_unmounted_volumes"
fi

if has "$GIT_BUILD_CODE" 'host_env::selinux_shared_bind_suffix()' \
   && has "$GIT_BUILD_CODE" '{resolved_str}:{vol}{bind_suffix}'; then
  ok "git_build.rs applies host_env::selinux_shared_bind_suffix() to host bind mounts"
else
  bad "git_build.rs is missing host_env::selinux_shared_bind_suffix() on host bind mounts"
fi

WEBMAIL_BODY=$(fn_body_of "$MAIL_CODE" "webmail_install")
if ! detect_unhardened_webmail_db "$WEBMAIL_BODY" \
   && has "$WEBMAIL_BODY" 'safe_command("chown")' \
   && has "$WEBMAIL_BODY" '{webmail_db}:/var/roundcube/db{webmail_bind_suffix}'; then
  ok "mail.rs webmail_install chowns webmail_db to 33:33, labels container_file_t, and appends :z suffix"
else
  bad "mail.rs webmail_install is missing 33:33 chown, container_file_t label, or bind suffix"
fi

echo
echo "── §4 Unit tests ──"

if has "$HOST_ENV_TESTS" 'fn selinux_enabled_probe_tracks_enforce_file_existence' \
   && has "$HOST_ENV_TESTS" 'fn selinux_shared_bind_suffix_uses_lowercase_z_only_when_enabled'; then
  ok "host_env.rs unit tests cover Permissive SELinux detection and lowercase :z bind suffix"
else
  bad "host_env.rs is missing unit tests for SELinux detection or bind suffix"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
