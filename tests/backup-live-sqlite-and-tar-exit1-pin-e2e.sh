#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

# Strip comments and #[cfg(test)] modules (never pipes into grep -q).
code_of() {
  awk '
    held == 1 {
      if ($0 ~ /^mod /) { exit }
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

BACKUPS=panel/agent/src/services/backups.rs
[ -f "$BACKUPS" ] || { bad "SETUP: missing $BACKUPS"; exit 1; }
C_BK=$(code_of "$BACKUPS")

echo "── Live SQLite online snapshot & benign tar exit-1 pins ──"

check_sqlite_snapshot() {
  local src="$1"
  local find_fn stage_fn
  find_fn=$(fnbody "$src" 'fn find_sqlite_files(')
  stage_fn=$(fnbody "$src" 'async fn stage_sqlite_snapshots(')
  hasF "$src" 'SQLite format 3\0' \
    && hasF "$find_fn" 'is_sqlite_file(' \
    && hasF "$find_fn" 'node_modules' \
    && hasF "$find_fn" 'vendor' \
    && hasF "$stage_fn" 'safe_command("sqlite3")' \
    && hasF "$stage_fn" '.timeout 5000' \
    && hasF "$stage_fn" '.backup ' \
    && hasF "$stage_fn" 'kill_on_drop(true)'
}

check_tar_two_pass_sqlite() {
  local src="$1"
  local create_fn
  create_fn=$(fnbody "$src" 'pub async fn create_backup(')
  hasF "$create_fn" 'stage_sqlite_snapshots(' \
    && hasF "$create_fn" '--exclude=./{rel_s}' \
    && hasF "$create_fn" '--exclude=./{rel_s}-wal' \
    && hasF "$create_fn" '--exclude=./{rel_s}-shm' \
    && hasF "$create_fn" '--exclude=./{rel_s}-journal' \
    && hasF "$create_fn" '"rf".into()' \
    && hasF "$create_fn" 'safe_command("gzip")' \
    && hasF "$create_fn" '0o600'
}

check_benign_tar_exit_one() {
  local src="$1"
  local helper_fn create_fn
  helper_fn=$(fnbody "$src" 'fn is_benign_tar_exit_one(')
  create_fn=$(fnbody "$src" 'pub async fn create_backup(')
  hasF "$helper_fn" 'status.code() != Some(1)' \
    && hasF "$helper_fn" 'lines.is_empty()' \
    && hasF "$helper_fn" 'lines.iter().all(' \
    && hasF "$helper_fn" 'file changed as we read it' \
    && hasF "$helper_fn" 'file removed before we read it' \
    && hasF "$create_fn" 'is_benign_tar_exit_one('
}

check_staging_cleanup() {
  local src="$1"
  local create_fn
  create_fn=$(fnbody "$src" 'pub async fn create_backup(')
  hasF "$create_fn" 'remove_dir_all(&sqlite_stage)' \
    && hasF "$create_fn" 'remove_file(&tmp_tar)' \
    && hasF "$create_fn" 'remove_file(&tmp_tar_gz)'
}

if check_sqlite_snapshot "$C_BK"; then
  ok "backups.rs snapshots verified SQLite DBs via sqlite3 .backup with timeout and kill_on_drop"
else
  bad "backups.rs missing online SQLite snapshot staging"
fi

MUT=$(sed 's/\.backup /bad_cmd /g' <<<"$C_BK")
if ! check_sqlite_snapshot "$MUT"; then
  ok "negative control: removing sqlite3 .backup triggers snapshot detector"
else
  bad "negative control failed: snapshot detector missed removed .backup"
fi

if check_tar_two_pass_sqlite "$C_BK"; then
  ok "create_backup excludes live SQLite/journal files in pass 1, appends consistent snapshots in pass 2, gzips with 0600"
else
  bad "create_backup missing two-pass SQLite archive replacement"
fi

MUT=$(sed 's/--exclude=\.\/{rel_s}-wal/--keep-wal/g' <<<"$C_BK")
if ! check_tar_two_pass_sqlite "$MUT"; then
  ok "negative control: dropping -wal exclusion triggers two-pass detector"
else
  bad "negative control failed: two-pass detector missed dropped -wal exclusion"
fi

if check_benign_tar_exit_one "$C_BK"; then
  ok "is_benign_tar_exit_one accepts GNU tar exit 1 only when all stderr lines are transient live-file warnings"
else
  bad "is_benign_tar_exit_one missing strict exit-1/stderr validation"
fi

MUT=$(sed 's/status\.code() != Some(1)/status.code() != Some(2)/g' <<<"$C_BK")
if ! check_benign_tar_exit_one "$MUT"; then
  ok "negative control: accepting exit 2 triggers exit-1 detector"
else
  bad "negative control failed: exit-1 detector missed exit-2 regression"
fi

if check_staging_cleanup "$C_BK"; then
  ok "create_backup cleans up SQLite staging directory and temporary tar/gz artifacts"
else
  bad "create_backup missing staging/temp artifact cleanup"
fi

MUT=$(sed 's/remove_dir_all(&sqlite_stage)/noop_stage()/g' <<<"$C_BK")
if ! check_staging_cleanup "$MUT"; then
  ok "negative control: dropping sqlite_stage cleanup triggers cleanup detector"
else
  bad "negative control failed: cleanup detector missed dropped sqlite_stage cleanup"
fi

printf '\nResults: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
