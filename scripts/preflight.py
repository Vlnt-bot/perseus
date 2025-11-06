#!/usr/bin/env python3
import os
import sys

REQUIRED = ["DATABASE_URL", "FERNET_KEY", "SESSION_SECRET"]
RECOMMENDED = ["RP_ID", "ISSUER_NAME"]

def check_env():
    missing = [k for k in REQUIRED if not os.getenv(k)]
    if missing:
        print(f"[PRE-FLIGHT] ❌ Variabili REQUIRED mancanti: {', '.join(missing)}", file=sys.stderr)
        sys.exit(1)
    
    missing_rec = [k for k in RECOMMENDED if not os.getenv(k)]
    if missing_rec:
        print(f"[PRE-FLIGHT] ⚠️  Variabili RECOMMENDED mancanti: {', '.join(missing_rec)}")
    
    print("[PRE-FLIGHT] ✅ Environment variables OK")
    return 0

if __name__ == "__main__":
    sys.exit(check_env())
