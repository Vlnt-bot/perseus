# PERSEUS - Password Security Analysis & MFA System

## Overview
PERSEUS is a comprehensive password security analysis and multi-factor authentication (MFA) system built with Python and FastAPI. It provides advanced password analysis, breach detection, policy compliance checking, risk scoring, and TOTP-based MFA functionality.

## Current State
- ✅ Fully functional FastAPI backend
- ✅ **Web UI with LYRAS color scheme** (served at `/ui`)
- ✅ Password strength analysis with zxcvbn
- ✅ HIBP breach detection using k-anonymity
- ✅ Advanced pattern detection
- ✅ Policy compliance simulator (NIST SP 800-63B, ISO 27001, PCI DSS)
- ✅ Dynamic risk scoring engine with full contextual anomaly detection
- ✅ TOTP-based MFA with encrypted secrets
- ✅ PostgreSQL database (production-ready)
- ✅ Complete REST API with Swagger documentation
- ✅ CORS enabled for cross-origin requests
- ✅ Persistent user state tracking (IP, device, MFA status)
- ✅ Comprehensive event logging and audit trail

## Recent Changes (2025-11-05)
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
- All features verified working correctly by architect review

## Project Architecture

### Core Modules
- **main.py**: FastAPI application with REST endpoints, CORS, and static file serving
- **db.py**: SQLAlchemy database configuration
- **models.py**: Database models (User, MFASecret, EventLog)
- **schemas.py**: Pydantic schemas for API validation
- **hibp.py**: Have I Been Pwned breach checker with k-anonymity
- **patterns.py**: Advanced password pattern analysis
- **policy.py**: Policy compliance simulator
- **risk.py**: Dynamic risk scoring engine
- **totp.py**: TOTP MFA with Fernet encryption
- **static/index.html**: Web UI with LYRAS design (purple-cyan gradient)

### Database Schema
- **users**: User accounts with MFA status tracking
- **mfa_secrets**: Encrypted TOTP secrets (Fernet encryption)
- **event_logs**: Security audit trail (no sensitive data logged)

## API Endpoints

### Web Interface
- `GET /ui` - Interactive web UI with LYRAS color scheme
  - Features: password analysis, real-time results, device tracking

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

## Security Features

### K-Anonymity for Breach Checking
Only sends first 5 characters of SHA1 hash to HIBP API - never transmits actual passwords.

### Pattern Detection
- Repeated characters (3+ consecutive)
- Sequential patterns (abcd, 1234)
- Keyboard walks (qwerty patterns)
- Low character variety detection
- Alpha-only and numeric-only detection

### Policy Compliance
Simulates compliance with major security frameworks:
- **NIST SP 800-63B**: Modern password guidelines
- **ISO 27001**: Information security management
- **PCI DSS**: Payment card industry standards

### Risk Scoring
Dynamic 0-100 score based on:
- Password strength (zxcvbn)
- Breach status
- MFA enablement
- IP address changes
- Device changes
- Time-of-day anomalies

### MFA Security
- TOTP secrets encrypted with Fernet
- Secrets never logged or exposed
- QR code generation for easy setup
- 30-second time window with ±30s tolerance

## Environment Configuration
Required secrets (already configured):
- `FERNET_KEY`: Encryption key for TOTP secrets
- `DATABASE_URL`: Database connection string
- `HIBP_USER_AGENT`: User agent for HIBP API
- `ISSUER_NAME`: MFA issuer name for authenticator apps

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
