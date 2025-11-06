# PERSEUS - Password Security Analysis & MFA System

## Overview
PERSEUS is a comprehensive password security analysis and multi-factor authentication (MFA) system built with Python and FastAPI. It provides advanced password analysis, breach detection, policy compliance checking, dynamic risk scoring, and TOTP-based MFA functionality. Its purpose is to enhance digital security by offering robust tools for evaluating and enforcing strong authentication practices, including Passkey Readiness analysis, Anti-Stuffing Intelligence with RBA Decision Engine, and Identity Fingerprint & Anomaly Baselines.

## User Preferences
I prefer the agent to be concise and to the point. Focus on delivering the most impactful information without unnecessary verbosity. When suggesting code changes, provide clear explanations of the "why" behind the change, not just the "what." I appreciate an iterative development approach where major changes are discussed and approved before implementation. Do not make changes to the `static` folder.

## System Architecture

### UI/UX Decisions
The system features a Web UI served at `/ui` with a **LYRAS color scheme** (purple-cyan gradient, neon borders). The UI includes:
- Real-time password analysis display.
- **Passkey Readiness Card** with visual meters for phishing-resistance score and fallback risk, showing active authentication methods.
- **RBA Decision Card** providing real-time risk-based authentication decisions with color-coded status, live countdowns, and reasons.
- **Identity Anomaly Card** displaying behavioral anomaly scores (0-100) with explainable reasons, auto-refreshing after password analysis.
- **Attacker View Card** showing how automated attackers parse passwords with crack-time estimates (online/offline), detected patterns (dictionary, keyboard, sequence, repeat), and actionable recommendations.

### Technical Implementations
- **FastAPI Backend**: Provides a fully functional REST API with Swagger documentation and CORS enabled.
- **Password Strength Analysis**: Utilizes `zxcvbn`.
- **HIBP Breach Detection**: Implements k-anonymity with a 15-minute in-memory cache and `Add-Padding` header for privacy and performance.
- **Policy Compliance Simulator**: Supports **NIST SP 800-63-4** and **PCI DSS 4.0.1** with explainable checks, integrating passkeys and MFA state.
- **Dynamic Risk Scoring**: Contextual anomaly detection based on password strength, breach status, MFA, IP/device changes, and time-of-day anomalies, with specific risk adjustments for passkeys and SMS fallback.
- **TOTP-based MFA**: Encrypted secrets using Fernet encryption.
- **Passkey Readiness & Fallback Risk Analysis**: Tracks authentication methods (passkeys, TOTP, SMS, recovery codes) to calculate `fallback_risk` and `phishing_resistance_score`, providing recommendations.
- **Anti-Stuffing Intelligence with RBA Decision Engine**: Uses a 60-second sliding window to detect credential stuffing via distinct username attempts, implementing a tiered response system (allow, MFA, throttle, block) and configurable thresholds. Supports `X-Forwarded-For` / `X-Real-IP`.
- **Identity Fingerprint & Anomaly Baselines**: Calculates aggregated user behavioral baselines (entropy, device, circadian patterns) and detects anomalies with explainable scoring (e.g., entropy drops, new devices, atypical login hours). No sensitive data is stored.
- **WebAuthn/Passkeys (FIDO2)**: Full phishing-resistant authentication using FIDO2 protocol with credential registration/authentication flows, public key cryptography (private keys on device), sign count validation for cloned credential detection, per-user challenge state management, Base64URL encoding compliance, and exclusion/allow credential lists for UX optimization.
- **Constellation Protocol**: Automated heartbeat system for LYRAS Core integration with periodic health checks (configurable interval, default 60s), usage beacon tracking (EventLog counts by type over 60-min window), license status management, exponential backoff on errors, and graceful degraded mode when CONSTELLATION_BASE_URL is not configured. Status visible via `/admin/status` endpoint and UI pill indicator (green/amber/red).

### System Design Choices
- **Database**: PostgreSQL for production readiness, managing user accounts, MFA secrets, event logs, authentication configurations, attempts, and identity profiles.
- **Core Modules**:
    - `main.py`: FastAPI application.
    - `db.py`: SQLAlchemy configuration.
    - `models.py`: Database models for `User`, `MFASecret`, `EventLog`, `AuthConfig`, `AuthAttempt`, `IdentityProfile`, `WebAuthnCredential`, `ModuleStatus`.
    - `schemas.py`: Pydantic schemas.
    - `hibp.py`: HIBP breach checker.
    - `patterns.py`: Advanced password pattern analysis.
    - `policy.py`: Policy compliance simulator.
    - `risk.py`: Dynamic risk scoring engine.
    - `totp.py`: TOTP MFA.
    - `security.py`: Anti-stuffing intelligence.
    - `fingerprint.py`: Identity baseline and anomaly detection.
    - `webauthn.py`: WebAuthn/Passkeys FIDO2 implementation.
    - `constellation.py`: Heartbeat loop and LYRAS Core integration.
    - `static/index.html`: Web UI.
- **Event Logging**: Comprehensive event logging and audit trail without logging sensitive data.

## API Endpoints

### Identity Fingerprint & Anomaly Detection
- `GET /identity/fingerprint?username=...` - Retrieve aggregated behavioral baseline for a user
  - Returns: events count, entropy_avg/std, zxcvbn_avg, top_device with share, hour_mean (circadian), window_hours, extra (flag counts)
  - Automatically updates baseline from last 50 PASSWORD_ASSESS events
- `POST /identity/anomaly` - Compute anomaly score based on current signals vs baseline
  - Accepts: username, signals (entropy_bits, zxcvbn_score, device_id, hour, pwned)
  - Returns: anomaly_score (0-100), reasons array (explainable), baseline snapshot
  - Anomaly factors: entropy z-score drops, new device vs dominant baseline, atypical login hours, weak passwords, breaches
  - Use case: SOC analysts can see "Entropy drop vs baseline (z=1.72)" + "New device vs dominant baseline"

### Attacker View
- `POST /attacker/view` - Educational endpoint showing how automated attackers would analyze a password
  - Accepts: password (required), username (optional)
  - Returns: guess_scenarios (online slow/fast, offline), patterns, dictionary_hits, keyboard_walks, sequences, repeats, suggestions
  - **Privacy-first**: Stateless endpoint with no database logging or password persistence
  - Crack-time scenarios: Online throttled (100/hour), online fast (10/sec), offline fast hashing (1e10/sec)
  - Pattern detection: Dictionary words, keyboard walks, sequences, repeats from zxcvbn analysis
  - Actionable suggestions: Based on detected weaknesses and zxcvbn feedback
  - Use case: Security awareness and educational tool for demonstrating password attack vectors

### WebAuthn/Passkeys
- `POST /webauthn/register/start` - Begin passkey registration ceremony
  - Accepts: username
  - Returns: FIDO2 registration options (challenge, RP info, user info, exclusion credentials)
  - Prevents duplicate credentials via exclusion list
- `POST /webauthn/register/finish` - Complete passkey registration
  - Accepts: username, attestationObject, clientDataJSON
  - Validates challenge, stores credential (ID, public key, sign count)
  - Returns: registration success confirmation
- `POST /webauthn/auth/start` - Begin passkey authentication ceremony
  - Accepts: username
  - Returns: FIDO2 authentication options (challenge, allow credentials list)
  - Per-user challenge state prevents concurrent authentication collisions
- `POST /webauthn/auth/finish` - Complete passkey authentication
  - Accepts: username, credentialId, clientDataJSON, authenticatorData, signature
  - Validates signature, checks sign count for cloning detection
  - Updates stored sign count, returns authentication result
  - Use case: Phishing-resistant authentication without passwords

### Constellation Protocol & System Status
- `GET /admin/status` - Module health and license status endpoint (publicly accessible)
  - Returns: module name, version, last_heartbeat_at timestamp, ok flag (heartbeat freshness), license_status, error message
  - Freshness check: ok=true if heartbeat received within 2×CONSTELLATION_INTERVAL seconds
  - Modes: "unknown" (never connected), "disabled" (CONSTELLATION_BASE_URL not set), "active" (license valid), "expired", etc.
  - Use case: Monitoring, observability, and UI status pill display
  - Background: Heartbeat loop runs every CONSTELLATION_INTERVAL (default 60s) sending usage data to LYRAS Core

## External Dependencies
- **FastAPI**: Web framework for building APIs.
- **SQLAlchemy**: ORM for database interactions.
- **Pydantic**: Data validation and settings management.
- **zxcvbn**: Password strength estimation library.
- **httpx**: HTTP client for external API calls (e.g., HIBP).
- **pyotp**: Python One-Time Password library for TOTP.
- **qrcode**: Library for generating QR codes.
- **cryptography**: Provides cryptographic recipes and primitives (used for Fernet encryption).
- **fido2**: FIDO2/WebAuthn server library for passkey authentication.
- **Uvicorn**: ASGI server to run FastAPI applications.
- **PostgreSQL**: Relational database management system.
- **Have I Been Pwned (HIBP) API**: Used for breach detection.