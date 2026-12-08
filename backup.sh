#!/bin/bash
# Backup SQLite yang aman dipakai walau app sedang jalan (WAL).
# Disalin ke ~/Documents supaya ikut ter-sync ke Google Drive oleh rclone-sync (17:00).
set -euo pipefail

DB="/home/orion3/landing-page/maps-barcode/data/database.db"
DEST="/home/orion3/Documents/maps-barcode-backup"
KEEP_DAYS=14

mkdir -p "$DEST"
OUT="$DEST/database-$(date +%F).db"

sqlite3 "$DB" -cmd ".timeout 5000" ".backup '$OUT'"
find "$DEST" -maxdepth 1 -name 'database-*.db' -mtime +"$KEEP_DAYS" -delete

echo "$(date '+%F %T') backup ok: $OUT ($(stat -c %s "$OUT") bytes)"
