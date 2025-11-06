#!/usr/bin/env bash
set -euo pipefail

echo "🚀 PERSEUS Starting..."

python scripts/preflight.py

exec gunicorn wsgi:application -c gunicorn.conf.py
