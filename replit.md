# PERSEUS - Password Security Analysis & MFA System

## Overview
PERSEUS is a comprehensive password security analysis and multi-factor authentication (MFA) system built with Python and FastAPI. It provides advanced password analysis, breach detection, policy compliance checking, risk scoring, and TOTP-based MFA functionality.

## Current State
- ✅ Fully functional FastAPI backend
- ✅ **Web UI with LYRAS color scheme** (served at `/ui`)
- ✅ Password strength analysis with zxcvbn
- ✅ **HIBP breach detection with k-anonymity and caching** (15min TTL, Add-Padding)
- ✅ Advanced pattern detection
- ✅ **Policy compliance simulator (NIST SP 800-63-4, PCI DSS 4.0.1)** with explainable checks
- ✅ Dynamic risk scoring engine with full contextual anomaly detection
- ✅ TOTP-based MFA with encrypted secrets
- ✅ **Passkey Readiness & Fallback Risk Analysis** (NEW)
- ✅ **Anti-Stuffing Intelligence with RBA Decision Engine** (NEW)
- ✅ PostgreSQL database (production-ready)
- ✅ Complete REST API with Swagger documentation
- ✅ CORS enabled for cross-origin requests
- ✅ Persistent user state tracking (IP, device, MFA status)
- ✅ Comprehensive event logging and audit trail

## Recent Changes (2025-11-06)
- Initial project setup with all core modules
- Implemented all security analysis features
- Configured environment secrets for secure operation
- Set up FastAPI server on port 5000
- Fixed contextual risk scoring to properly detect IP and device changes
- Migrated from SQLite to PostgreSQL for production readiness
- Added user state persistence for accurate anomaly detection
- Completed comprehensive testing of all endpoints
- **Added web UI with LYRAS color scheme** (purple-cyan gradient, neon borders)
- Configured CORS middleware for cross-origin API access
- Mounted static files on `/ui` endpoint
- UI features: password analysis with real-time results display
- **Added Passkey Readiness & Fallback Risk Analysis** (2025-11-06)
  - New AuthConfig model for tracking authentication methods
  - GET /passkeys/readiness and POST /passkeys/config endpoints
  - Calculates fallback_risk (0-100) and phishing_resistance_score (0-100)
  - Provides recommendations for improving authentication security
  - **UI Card with visual meters**: displays phishing-resistance score and fallback risk with color-coded progress bars
  - **Fallback methods badges**: shows active authentication methods (passkeys, TOTP, SMS, recovery codes)
  - **Auto-refresh integration**: automatically updates readiness after password analysis
- **Policy Simulator Upgrade to NIST 800-63-4 / PCI DSS 4.0.1** (2025-11-06)
  - Replaced simulate_policies with simulate_policies_v2
  - NIST SP 800-63-4: 6 checks (length, breach, no comp rules, MFA, phishing-resistant, strength)
  - PCI DSS 4.0.1: 3 checks (length 12+, compromised block, MFA)
  - All checks include evidence and remediation for explainability
  - Integrated passkeys and MFA state into policy evaluation
  - UI displays compliant frameworks (e.g., "NIST SP 800 63 4, PCI DSS 4 0 1")
- **HIBP Hardening with Caching** (2025-11-06)
  - In-memory cache for SHA-1 prefixes with 15-minute TTL
  - Reduces API round-trips and improves privacy/latency
  - Maintains k-anonymity (only first 5 chars of hash sent)
  - Add-Padding header enabled for response anonymization
- **Risk Scoring Enhancements** (2025-11-06)
  - Passkeys reduce risk score by -5 points
  - SMS fallback increases risk score by +10 points
  - Transparency messages added to risk reasons
- **Anti-Stuffing Intelligence** (2025-11-06)
  - New security.py module with record_and_decide logic
  - 60-second sliding window for attempt tracking
  - Throttle threshold: 15 attempts from 3+ distinct users
  - Block threshold: 30 attempts from 6+ distinct users
  - MFA step-up for 80%+ failure rate
  - POST /rba/decision endpoint for real-time risk decisions
  - AuthAttempt table for persistent attempt tracking
  - X-Forwarded-For / X-Real-IP support for proxy environments
  - Configurable via environment variables (STUFF_*)
  - Returns action (allow|mfa|throttle|block), level, reasons, and countdown timers
- **RBA Decision UI Widget** (2025-11-06)
  - New card in web UI for real-time RBA decisions
  - Color-coded status banner: green (allow), blue (mfa), orange (throttle), red (block)
  - Live countdown timer for throttle/block durations
  - Reasons displayed as badges
  - "Simulate failed attempt" toggle for testing
  - Auto-refresh after password analysis (success=true)
  - Manual "Check Decision" button
- All features verified working correctly by architect review

## Project Architecture

### Core Modules
- **main.py**: FastAPI application with REST endpoints, CORS, and static file serving
- **db.py**: SQLAlchemy database configuration
- **models.py**: Database models (User, MFASecret, EventLog, AuthConfig, AuthAttempt)
- **schemas.py**: Pydantic schemas for API validation
- **hibp.py**: Have I Been Pwned breach checker with k-anonymity and 15-min cache
- **patterns.py**: Advanced password pattern analysis
- **policy.py**: Policy compliance simulator (NIST 800-63-4, PCI DSS 4.0.1) with explainability
- **risk.py**: Dynamic risk scoring engine
- **totp.py**: TOTP MFA with Fernet encryption
- **security.py**: Anti-stuffing intelligence with RBA decision engine
- **static/index.html**: Web UI with LYRAS design (purple-cyan gradient)

### Database Schema
- **users**: User accounts with MFA status tracking
- **mfa_secrets**: Encrypted TOTP secrets (Fernet encryption)
- **event_logs**: Security audit trail (no sensitive data logged)
- **auth_config**: Passkey and authentication method configuration per user
- **auth_attempts**: Authentication attempt tracking for anti-stuffing intelligence

## API Endpoints

### Web Interface
- `GET /ui` - Interactive web UI with LYRAS color scheme
  - Features: password analysis, real-time results, device tracking
  - **Passkey Readiness Card**: visual display of phishing-resistance score, fallback risk, fallback methods badges, and security recommendations
    - Automatic readiness check after password analysis
    - Manual "Check Readiness" button for independent assessment
  - **RBA Decision Card**: real-time risk-based authentication decisions
    - Color-coded status: ALLOW (green), MFA (blue), THROTTLE (orange), BLOCK (red)
    - Live countdown timer for throttle/block durations
    - Reasons displayed as badges (window_attempts, distinct_users, failure_rate)
    - "Simulate failed attempt" toggle for testing scenarios
    - Auto-refresh after password analysis with success=true
    - Manual "Check Decision" button for independent testing

### Health Check
- `GET /` - API status and documentation links
- `GET /health` - Server health status

### Password Analysis
- `POST /password/assess` - Comprehensive password analysis
  - Returns: zxcvbn score, entropy, breach status, pattern flags, policy compliance, risk score, recommendations

### MFA Management
- `POST /mfa/setup` - Initialize MFA for user
  - Returns: QR code (base64) and provisioning URI
- `POST /mfa/verify` - Verify TOTP code
  - Returns: validation status

### Risk Scoring
- `POST /risk/score` - Standalone risk assessment
  - Returns: risk score (0-100) with reasons

### Passkey Readiness (NEW)
- `GET /passkeys/readiness?username=...` - Check passkey readiness and fallback risk
  - Returns: passkeys status, fallback methods, fallback_risk (0-100), phishing_resistance_score (0-100), recommendations
- `POST /passkeys/config` - Configure authentication methods for a user
  - Accepts: username, passkeys_registered, totp_enabled, sms_enabled, recovery_codes_enabled
  - Returns: updated readiness status with risk scores

### Anti-Stuffing RBA (NEW)
- `POST /rba/decision` - Real-time risk-based authentication decision
  - Accepts: username, success (bool), context (ip, device_id)
  - Returns: action (allow|mfa|throttle|block), level (low|medium|high|critical), reasons, throttle_seconds, block_seconds
  - Features: 60s sliding window, multi-user detection, configurable thresholds

## Security Features

### K-Anonymity for Breach Checking with Caching
- Only sends first 5 characters of SHA1 hash to HIBP API - never transmits actual passwords
- **15-minute in-memory cache** for SHA-1 prefixes reduces API round-trips
- **Add-Padding header** enabled for response anonymization
- Improves privacy, latency, and resilience against rate limiting

### Pattern Detection
- Repeated characters (3+ consecutive)
- Sequential patterns (abcd, 1234)
- Keyboard walks (qwerty patterns)
- Low character variety detection
- Alpha-only and numeric-only detection

### Policy Compliance
Simulates compliance with major security frameworks:
- **NIST SP 800-63-4**: Modern password guidelines (6 checks with evidence/remediation)
  - Minimum length ≥8, breach checks, no composition rules, MFA/passkeys, phishing-resistant methods, strength validation
- **PCI DSS 4.0.1**: Payment card industry standards (3 checks with evidence/remediation)
  - Recommended length ≥12, block compromised credentials, strong authentication (MFA/passkeys)

### Risk Scoring
Dynamic 0-100 score based on:
- Password strength (zxcvbn)
- Breach status
- MFA enablement
- IP address changes
- Device changes
- Time-of-day anomalies
- **Passkeys** (reduce risk by -5 points)
- **SMS fallback** (increase risk by +10 points)

### MFA Security
- TOTP secrets encrypted with Fernet
- Secrets never logged or exposed
- QR code generation for easy setup
- 30-second time window with ±30s tolerance

### Passkey Readiness & Fallback Risk Analysis
- **Fallback Risk Score (0-100)**: Measures exposure to phishable authentication fallback methods
  - Lower is better: passkeys-only = 10-30, SMS enabled = 80-100
- **Phishing Resistance Score (0-100)**: Measures overall phishing resistance
  - Higher is better: passkeys = 90-100, TOTP-only = 60, SMS = 10-20
- Tracks authentication methods: passkeys (FIDO2/WebAuthn), TOTP, SMS, recovery codes
- Provides actionable recommendations for improving authentication security

### Anti-Stuffing Intelligence
- **Sliding Window Tracking**: 60-second window for detecting attack patterns
- **Multi-User Detection**: Identifies credential stuffing via distinct username attempts from single IP
- **Tiered Response System**:
  - **Allow** (level: low): Normal authentication flow
  - **MFA** (level: medium): Step-up authentication when failure rate ≥80%
  - **Throttle** (level: high): Temporary delay when ≥15 attempts from ≥3 users
  - **Block** (level: critical): Hard block when ≥30 attempts from ≥6 users
- **Proxy-Aware**: Reads real client IP from X-Forwarded-For / X-Real-IP headers
- **Persistent Tracking**: AuthAttempt table maintains historical data for forensics
- **Event Logging**: All decisions logged to EventLog for audit trail
- **Configurable Thresholds**: Tunable via environment variables (STUFF_WINDOW_SEC, STUFF_THROTTLE_ATTEMPTS, etc.)

## Environment Configuration
Required secrets (already configured):
- `FERNET_KEY`: Encryption key for TOTP secrets
- `DATABASE_URL`: Database connection string
- `HIBP_USER_AGENT`: User agent for HIBP API
- `ISSUER_NAME`: MFA issuer name for authenticator apps

Optional anti-stuffing tuning (defaults shown):
- `STUFF_WINDOW_SEC=60`: Sliding window duration in seconds
- `STUFF_THROTTLE_SEC=30`: Throttle duration in seconds
- `STUFF_BLOCK_SEC=120`: Block duration in seconds
- `STUFF_THROTTLE_ATTEMPTS=15`: Attempts threshold for throttle
- `STUFF_THROTTLE_DISTINCT_USERS=3`: Distinct users threshold for throttle
- `STUFF_BLOCK_ATTEMPTS=30`: Attempts threshold for block
- `STUFF_BLOCK_DISTINCT_USERS=6`: Distinct users threshold for block

## Testing

### Web Interface
Access the web UI at: `https://<your-repl-url>/ui`
- Features LYRAS color scheme (purple-cyan gradient)
- Real-time password analysis
- Displays: score, entropy, breach status, risk score, policy compliance
- Automatic device ID tracking via localStorage

### API Documentation
Access the interactive API documentation:
- Swagger UI: `https://<your-repl-url>/docs`
- ReDoc: `https://<your-repl-url>/redoc`

### Example Requests

#### Test Password Assessment
```bash
curl -X POST http://localhost:5000/password/assess \
  -H 'Content-Type: application/json' \
  -d '{
    "username": "alice",
    "password": "MySecureP@ssw0rd!2024",
    "context": {
      "ip": "203.0.113.5",
      "device_id": "laptop-01"
    }
  }'
```

#### Setup MFA
```bash
curl -X POST http://localhost:5000/mfa/setup \
  -H 'Content-Type: application/json' \
  -d '{"username": "alice"}'
```

#### Test Anti-Stuffing RBA
```bash
# Single decision (allow expected)
curl -X POST http://localhost:5000/rba/decision \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","success":false,"context":{"device_id":"ui"}}'

# Simulate credential stuffing (throttle/block expected)
for u in {a..t}; do
  curl -X POST http://localhost:5000/rba/decision \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"user_$u\",\"success\":false}";
done
```

## Dependencies
- FastAPI: Modern web framework
- SQLAlchemy 2.0+: ORM and database management
- Pydantic 2+: Data validation
- zxcvbn: Password strength estimation
- httpx: HTTP client for HIBP API
- pyotp: TOTP implementation
- qrcode: QR code generation
- cryptography: Fernet encryption
- uvicorn: ASGI server

## Future Enhancements
- User authentication and session management
- Rate limiting and API throttling
- Admin dashboard for security metrics
- Password history tracking
- Backup codes for MFA recovery
- Additional MFA methods (SMS, hardware keys)
- Geo-IP context for risk scoring
- YAML-based policy configuration
- Immutable audit log integration
