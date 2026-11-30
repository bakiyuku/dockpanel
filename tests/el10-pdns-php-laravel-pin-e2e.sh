#!/usr/bin/env bash
# Regression pins for EL10 PowerDNS config/SELinux/schema paths and EL10
# PHP/Laravel/WordPress ownership, system PHP-FPM listen.acl_users, and
# SELinux httpd_sys_rw_content_t labelling (Bugs #5 and #10).
#
#   Bug #5   PowerDNS on RPM/EL10 uses `/etc/pdns/pdns.conf` (not
#            `/etc/powerdns/pdns.conf`), requires SELinux restorecon on the
#            installed config and `pdns_var_lib_t` (with `named_cache_t`
#            fallback) on `/var/lib/powerdns`, ships its PostgreSQL schema
#            under `/usr/share/doc/pdns/` or `pdns-backend-postgresql/`, and
#            must clean up both config paths on uninstall. Crucially,
#            `pdns_conf_dir()` must dispatch strictly on `pkg::manager()`,
#            NEVER `Path::new("/etc/pdns").exists()`, because `setup.sh` and
#            `heal_agent_unit()` pre-create every `ReadWritePaths` directory
#            (including `-/etc/pdns`) on Debian/Ubuntu hosts too.
#   Bug #10  PHP/Laravel/WordPress sites on RPM/EL10 run PHP-FPM as `apache`
#            and Nginx as `nginx` (no `www-data` user), stock RPM
#            `/etc/php-fpm.d/www.conf` defaults to `listen.acl_users = apache`
#            (causing 502 Permission denied from Nginx), and SELinux blocks
#            writes to `storage`, `bootstrap/cache`, `database`, and
#            `wp-content` without `httpd_sys_rw_content_t`.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

HOST_ENV=panel/agent/src/services/host_env.rs
SI=panel/agent/src/routes/service_installer.rs
PHP=panel/agent/src/routes/php.rs
CMS=panel/agent/src/services/cms.rs
NGINX_ROUTE=panel/agent/src/routes/nginx.rs
DEPLOY=panel/agent/src/services/deploy.rs
WP=panel/agent/src/services/wordpress.rs
SETUP=scripts/setup.sh

for f in "$HOST_ENV" "$SI" "$PHP" "$CMS" "$NGINX_ROUTE" "$DEPLOY" "$WP" "$SETUP"; do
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

# Detectors shared between real subjects and planted negative controls.
detect_pdns_exists_antitrap() {
  hasre "$1" 'Path::new\("/etc/pdns"\)\.exists\(\)'
}
detect_hardcoded_www_data_owner() {
  hasre "$1" '"(www-data:www-data|root:www-data)"|"-u",[[:space:]]*"www-data"'
}
detect_hardcoded_powerdns_only_install() {
  has "$1" 'mkdir -p /etc/powerdns' && ! has "$1" 'pdns_conf_dir()'
}
detect_missing_system_fpm_acl() {
  ! has "$1" 'ensure_fpm_nginx_acl("/etc/php-fpm.d/www.conf")'
}
detect_missing_php_rw_label() {
  ! has "$1" 'label_php_writable_dirs'
}

HOST_ENV_CODE=$(code_of "$HOST_ENV")
HOST_ENV_TESTS=$(tests_of "$HOST_ENV")
SI_CODE=$(code_of "$SI")
SI_TESTS=$(tests_of "$SI")
PHP_CODE=$(code_of "$PHP")
CMS_CODE=$(code_of "$CMS")
NGINX_CODE=$(code_of "$NGINX_ROUTE")
DEPLOY_CODE=$(code_of "$DEPLOY")
WP_CODE=$(code_of "$WP")
SETUP_CODE=$(sh_code_of "$SETUP")

echo "── §0 instrument and negative controls ──"

if [ "$(wc -l <<<"$HOST_ENV_CODE")" -gt 150 ] \
   && [ "$(wc -l <<<"$SI_CODE")" -gt 800 ] \
   && [ "$(wc -l <<<"$NGINX_CODE")" -gt 1000 ]; then
  ok "code_of preserved production code across host_env.rs, service_installer.rs, and routes/nginx.rs"
else
  bad "code_of stripped too much production code — checks below would be vacuous"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

printf 'async fn pdns_conf_dir() -> &str { if Path::new("/etc/pdns").exists() { "/etc/pdns" } else { "/etc/powerdns" } }\n' > "$TMP/bad_pdns.rs"
if detect_pdns_exists_antitrap "$(code_of "$TMP/bad_pdns.rs")"; then
  ok "CONTROL: detector catches planted Path::new(\"/etc/pdns\").exists() anti-trap"
else
  bad "CONTROL: detector failed to catch planted Path::new(\"/etc/pdns\").exists()"
fi

printf 'safe_command("chown").args(["-R", "www-data:www-data", path]);\n' > "$TMP/bad_chown.rs"
if detect_hardcoded_www_data_owner "$(code_of "$TMP/bad_chown.rs")"; then
  ok "CONTROL: detector catches planted hardcoded www-data:www-data ownership"
else
  bad "CONTROL: detector failed to catch planted hardcoded www-data:www-data ownership"
fi

printf 'let cmd = "mkdir -p /etc/powerdns && install -o root -g pdns -m 640 s /etc/powerdns/pdns.conf";\n' > "$TMP/bad_conf.rs"
if detect_hardcoded_powerdns_only_install "$(code_of "$TMP/bad_conf.rs")"; then
  ok "CONTROL: detector catches planted Debian-only /etc/powerdns install command"
else
  bad "CONTROL: detector failed to catch planted Debian-only /etc/powerdns install"
fi

printf 'async fn install_version_rpm() { systemctl_restart(&unit); }\n' > "$TMP/bad_acl.rs"
if detect_missing_system_fpm_acl "$(code_of "$TMP/bad_acl.rs")"; then
  ok "CONTROL: detector catches system RPM PHP installer missing ensure_fpm_nginx_acl"
else
  bad "CONTROL: detector failed to catch missing ensure_fpm_nginx_acl"
fi

printf 'async fn chown_site(path: &str) { let _ = path; }\n' > "$TMP/bad_rw.rs"
if detect_missing_php_rw_label "$(code_of "$TMP/bad_rw.rs")"; then
  ok "CONTROL: detector catches site ownership helper missing label_php_writable_dirs"
else
  bad "CONTROL: detector failed to catch missing label_php_writable_dirs"
fi

echo
echo "── §1 Bug #5: PowerDNS RPM config dir, SELinux contexts, and schema probing ──"

PDNS_DIR_FN=$(fn_body_of "$SI_CODE" pdns_conf_dir)
PDNS_DIR_FOR_FN=$(fn_body_of "$SI_CODE" pdns_conf_dir_for)
if has "$PDNS_DIR_FN" 'crate::services::pkg::manager().await == crate::services::pkg::PkgMgr::Rpm' \
   && has "$PDNS_DIR_FOR_FN" '"/etc/pdns"' \
   && has "$PDNS_DIR_FOR_FN" '"/etc/powerdns"' \
   && ! detect_pdns_exists_antitrap "$SI_CODE"; then
  ok "pdns_conf_dir dispatches strictly on pkg::manager() == PkgMgr::Rpm and never probes Path::new(\"/etc/pdns\").exists()"
else
  bad "pdns_conf_dir is missing PkgMgr::Rpm dispatch or uses the /etc/pdns.exists() anti-trap"
fi

STAGE_FN=$(fn_body_of "$SI_CODE" stage_and_install_pdns_conf)
if ! detect_hardcoded_powerdns_only_install "$STAGE_FN" \
   && has "$STAGE_FN" 'pdns_conf_dir().await' \
   && has "$STAGE_FN" 'format!("{conf_dir}/pdns.conf")' \
   && has "$STAGE_FN" 'host_env::selinux_restorecon(&[&conf_path]).await'; then
  ok "stage_and_install_pdns_conf writes {conf_dir}/pdns.conf and runs host_env::selinux_restorecon"
else
  bad "stage_and_install_pdns_conf lost dynamic conf_dir or selinux_restorecon"
fi

UNINST_PDNS_FN=$(fn_body_of "$SI_CODE" uninstall_powerdns)
if has "$UNINST_PDNS_FN" '"/etc/powerdns/pdns.conf"' && has "$UNINST_PDNS_FN" '"/etc/pdns/pdns.conf"'; then
  ok "uninstall_powerdns removes both /etc/powerdns/pdns.conf and /etc/pdns/pdns.conf"
else
  bad "uninstall_powerdns does not clean up both Debian and RPM pdns.conf paths"
fi

INST_PDNS_FN=$(fn_body_of "$SI_CODE" install_powerdns)
if has "$INST_PDNS_FN" 'host_env::selinux_label_path_with_fallback' \
   && has "$INST_PDNS_FN" '"/var/lib/powerdns"' \
   && has "$INST_PDNS_FN" '"pdns_var_lib_t"' \
   && has "$INST_PDNS_FN" '"named_cache_t"' \
   && ! has "$SI_CODE" '"semanage"' \
   && ! has "$SI_CODE" '"chcon"'; then
  ok "install_powerdns labels /var/lib/powerdns via host_env fallback (pdns_var_lib_t -> named_cache_t) with zero duplicated SELinux helpers"
else
  bad "install_powerdns lost /var/lib/powerdns SELinux labelling or duplicated semanage/chcon in service_installer.rs"
fi

if has "$INST_PDNS_FN" '"/usr/share/doc/pdns-backend-pgsql/schema.pgsql.sql"' \
   && has "$INST_PDNS_FN" '"/usr/share/doc/pdns/schema.pgsql.sql"' \
   && has "$INST_PDNS_FN" '"/usr/share/doc/pdns-backend-postgresql/schema.pgsql.sql"'; then
  ok "install_powerdns PostgreSQL backend probes all three distro schema.pgsql.sql candidate paths"
else
  bad "install_powerdns PostgreSQL backend does not probe all three schema.pgsql.sql paths"
fi

if has "$SI_TESTS" 'pdns_conf_dir_for'; then
  ok "service_installer.rs includes unit test for pdns_conf_dir_for"
else
  bad "service_installer.rs is missing unit test for pdns_conf_dir_for"
fi

echo
echo "── §2 Bug #10a: shared host_env SELinux fallback and PHP writable-dir labelling ──"

if has "$HOST_ENV_CODE" 'pub async fn selinux_label_path_with_fallback' \
   && has "$(fn_body_of "$HOST_ENV_CODE" selinux_label_path)" 'selinux_label_path_with_fallback'; then
  ok "host_env::selinux_label_path delegates to shared selinux_label_path_with_fallback (zero duplicated semanage/restorecon/chcon)"
else
  bad "host_env::selinux_label_path_with_fallback missing or not shared with selinux_label_path"
fi

LABEL_PHP_FN=$(fn_body_of "$HOST_ENV_CODE" label_php_writable_dirs)
if has "$HOST_ENV_CODE" '"storage"' \
   && has "$HOST_ENV_CODE" '"bootstrap/cache"' \
   && has "$HOST_ENV_CODE" '"database"' \
   && has "$HOST_ENV_CODE" '"wp-content"' \
   && has "$LABEL_PHP_FN" 'httpd_sys_rw_content_t' \
   && has "$HOST_ENV_TESTS" 'existing_php_writable_dirs'; then
  ok "host_env::label_php_writable_dirs labels storage, bootstrap/cache, database, and wp-content as httpd_sys_rw_content_t (with unit test)"
else
  bad "host_env::label_php_writable_dirs is missing standard subdirs, httpd_sys_rw_content_t, or unit test"
fi

echo
echo "── §3 Bug #10b: cross-distro web/PHP-FPM ownership and SELinux labelling across callers ──"

CMS_CHOWN_FN=$(fn_body_of "$CMS_CODE" chown_site)
if has "$CMS_CHOWN_FN" 'host_env::php_fpm_owner()' \
   && ! detect_missing_php_rw_label "$CMS_CHOWN_FN" \
   && ! detect_hardcoded_www_data_owner "$CMS_CODE"; then
  ok "cms.rs::chown_site uses host_env::php_fpm_owner() + label_php_writable_dirs with zero hardcoded www-data ownership"
else
  bad "cms.rs still hardcodes www-data ownership or lost label_php_writable_dirs"
fi

PUT_SITE_FN=$(fn_body_of "$NGINX_CODE" put_site)
SET_ENV_FN=$(fn_body_of "$NGINX_CODE" set_env)
PURGE_CACHE_FN=$(fn_body_of "$NGINX_CODE" purge_cache)
if has "$PUT_SITE_FN" 'host_env::nginx_owner()' \
   && has "$PURGE_CACHE_FN" 'host_env::nginx_owner()' \
   && has "$SET_ENV_FN" 'host_env::php_fpm_owner()' \
   && has "$PUT_SITE_FN" 'host_env::php_fpm_owner()' \
   && ! detect_missing_php_rw_label "$PUT_SITE_FN" \
   && ! detect_hardcoded_www_data_owner "$NGINX_CODE"; then
  ok "routes/nginx.rs uses host_env::nginx_owner() for FastCGI cache, host_env::php_fpm_owner() + label_php_writable_dirs for PHP sites/.env, with zero hardcoded www-data"
else
  bad "routes/nginx.rs still hardcodes www-data or is missing host_env ownership/SELinux labelling"
fi

DEPLOY_HAND_FN=$(fn_body_of "$DEPLOY_CODE" hand_tree_to_web_user)
if has "$DEPLOY_HAND_FN" 'host_env::php_fpm_owner()' \
   && ! detect_missing_php_rw_label "$DEPLOY_HAND_FN" \
   && ! detect_hardcoded_www_data_owner "$DEPLOY_CODE"; then
  ok "deploy.rs::hand_tree_to_web_user uses host_env::php_fpm_owner() + label_php_writable_dirs with zero hardcoded www-data"
else
  bad "deploy.rs still hardcodes www-data or lost label_php_writable_dirs"
fi

WP_CHOWN_FN=$(fn_body_of "$WP_CODE" chown_wp_tree)
if has "$WP_CHOWN_FN" 'host_env::php_fpm_owner()' \
   && ! detect_missing_php_rw_label "$WP_CHOWN_FN" \
   && ! detect_hardcoded_www_data_owner "$WP_CODE"; then
  ok "wordpress.rs routes ownership through host_env::php_fpm_owner() + label_php_writable_dirs with zero hardcoded www-data"
else
  bad "wordpress.rs still hardcodes www-data or lost label_php_writable_dirs"
fi

echo
echo "── §4 Bug #10c: shared RPM PHP-FPM listen.acl_users patch (php.rs, service_installer.rs, setup.sh) ──"

ACL_HELPER_FN=$(fn_body_of "$PHP_CODE" ensure_fpm_nginx_acl)
ACL_SED_COUNT=$(grep -cF 'listen\\.acl_users' <<<"$PHP_CODE" || true)
if has "$ACL_HELPER_FN" 'safe_command_unsandboxed' \
   && has "$ACL_HELPER_FN" 'listen\\.acl_users' \
   && has "$ACL_HELPER_FN" 'nginx' \
   && [ "$ACL_SED_COUNT" -eq 1 ]; then
  ok "php.rs defines ONE shared unsandboxed ensure_fpm_nginx_acl helper (zero duplicated sed blocks)"
else
  bad "php.rs ensure_fpm_nginx_acl missing, sandboxed, or duplicated (sed count=$ACL_SED_COUNT)"
fi

REMI_FN=$(fn_body_of "$PHP_CODE" install_version_remi)
RPM_FN=$(fn_body_of "$PHP_CODE" install_version_rpm)
SI_PHP_FN=$(fn_body_of "$SI_CODE" install_php)
if has "$REMI_FN" 'ensure_fpm_nginx_acl(&format!("/etc/opt/remi/{prefix}/php-fpm.d/www.conf"))' \
   && ! detect_missing_system_fpm_acl "$RPM_FN" \
   && ! detect_missing_system_fpm_acl "$SI_PHP_FN"; then
  ok "install_version_remi, install_version_rpm, and service_installer::install_php all call ensure_fpm_nginx_acl"
else
  bad "one or more RPM PHP installers failed to call ensure_fpm_nginx_acl"
fi

SETUP_PHP_FN=$(awk '/^install_php\(\)/,/^}/' <<<"$SETUP_CODE")
if has "$SETUP_PHP_FN" '/etc/php-fpm.d/www.conf' && has "$SETUP_PHP_FN" 'listen\.acl_users' && has "$SETUP_PHP_FN" 'nginx'; then
  ok "scripts/setup.sh::install_php patches /etc/php-fpm.d/www.conf listen.acl_users for nginx on RPM hosts"
else
  bad "scripts/setup.sh::install_php is missing the /etc/php-fpm.d/www.conf listen.acl_users patch"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
