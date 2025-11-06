#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL required}"
BACKUP_DIR="${PG_BACKUP_DIR:-/app/backups}"
RETENTION_DAYS="${PG_BACKUP_RETENTION_DAYS:-30}"
ENV_NAME="${ENV_NAME:-production}"

mkdir -p "$BACKUP_DIR"

DSN="$(printf "%s" "$DATABASE_URL" | sed -E 's/^postgresql\+psycopg2:/postgresql:/')"
STAMP="$(date -u +%Y%m%d_%H%M%SZ)"
FILE="perseus_${ENV_NAME}_${STAMP}.sql.gz"
PATHFILE="${BACKUP_DIR}/${FILE}"

echo "[BACKUP] Starting dump -> ${PATHFILE}"
pg_dump --no-owner --no-privileges "$DSN" | gzip -9 > "$PATHFILE"
echo "[BACKUP] OK: ${FILE} ($(du -h "$PATHFILE" | cut -f1))"

if [[ -n "${AWS_S3_BUCKET:-}" ]]; then
  echo "[BACKUP] Uploading to s3://${AWS_S3_BUCKET}/perseus/${ENV_NAME}/${FILE}"
  aws s3 cp "$PATHFILE" "s3://${AWS_S3_BUCKET}/perseus/${ENV_NAME}/${FILE}"
  echo "[BACKUP] S3 upload complete"
fi

echo "[BACKUP] Running rotation (retention: ${RETENTION_DAYS} days)"
find "$BACKUP_DIR" -type f -name "perseus_${ENV_NAME}_*.sql.gz" -mtime "+${RETENTION_DAYS}" -print -delete || true
echo "[BACKUP] Rotation complete"
