# PERSEUS - Password Security Analysis & MFA System

## Overview
PERSEUS is a comprehensive password security analysis and multi-factor authentication (MFA) system built with Python and FastAPI. It aims to enhance digital security through advanced password analysis, breach detection, policy compliance, dynamic risk scoring, and TOTP-based MFA. Key capabilities include Passkey Readiness analysis, Anti-Stuffing Intelligence with RBA Decision Engine, and Identity Fingerprint & Anomaly Baselines.

## User Preferences
I prefer the agent to be concise and to the point. Focus on delivering the most impactful information without unnecessary verbosity. When suggesting code changes, provide clear explanations of the "why" behind the change, not just the "what." I appreciate an iterative development approach where major changes are discussed and approved before implementation. Do not make changes to the `static` folder.

## System Architecture

### UI/UX Decisions
The system features a Web UI at `/ui` with a **LYRAS color scheme** (purple-cyan gradient, neon borders). It includes a **Passkey Readiness Card**, **RBA Decision Card**, **Identity Anomaly Card**, and an **Attacker View Card** for educational purposes, all designed for real-time data display and user interaction.

### Technical Implementations
- **FastAPI Backend**: Provides a REST API with Swagger documentation and CORS.
- **Password Analysis**: `zxcvbn` for strength and HIBP for breach detection (k-anonymity, caching).
- **Policy Compliance**: Supports **NIST SP 800-63-4** and **PCI DSS 4.0.1**, integrating passkeys and MFA.
- **Dynamic Risk Scoring**: Contextual anomaly detection based on various factors, including passkeys and SMS fallback.
- **TOTP-based MFA**: Encrypted secrets using Fernet.
- **Passkey Readiness & Fallback Risk Analysis**: Tracks authentication methods to calculate scores and provide recommendations.
- **Anti-Stuffing Intelligence**: 60-second sliding window for credential stuffing detection with tiered responses.
- **Identity Fingerprint & Anomaly Baselines**: Calculates user behavioral baselines and detects anomalies without storing sensitive data.
- **WebAuthn/Passkeys (FIDO2)**: Full phishing-resistant authentication, including registration, authentication flows, sign count validation, and challenge management.
- **Constellation Protocol**: Automated heartbeat system for LYRAS Core integration, tracking health and usage.
- **Enterprise Security Hardening**: Includes HTTP Security Headers, JWT-based internal API protection, CSRF protection via signed tokens, IP-based rate limiting, WebAuthn Challenge TTL, and comprehensive audit trails.

### System Design Choices
- **Database**: PostgreSQL for production, managing users, MFA, event logs, authentication configurations, and identity profiles.
- **Migrations**: Alembic for schema version control.
- **Core Modules**: Modular structure with dedicated files for database, models, schemas, HIBP, policy, risk, TOTP, security, fingerprinting, passkeys, constellation, and security components.
- **Event Logging**: Comprehensive, non-sensitive audit trail.
- **API Endpoints**: Dedicated endpoints for Identity Fingerprint & Anomaly Detection, Attacker View (educational, stateless), WebAuthn/Passkeys (registration and authentication ceremonies), and Security & Administrative functions like CSRF token generation, internal API ping, and audit trail retrieval.
- **Constellation Protocol & System Status**: `/admin/status` for module health and license status, with background heartbeats to LYRAS Core.
- **Database Operations & Maintenance**: Automated daily backups with `pg_dump` and S3 support, and data retention scripts for `event_log` and `webauthn_challenge`.

## External Dependencies
- **Alembic**: Database migration tool.
- **FastAPI**: Web framework.
- **SQLAlchemy**: ORM.
- **Pydantic**: Data validation and settings.
- **zxcvbn**: Password strength estimation.
- **httpx**: HTTP client.
- **pyotp**: TOTP library.
- **qrcode**: QR code generation.
- **cryptography**: Cryptographic primitives.
- **webauthn**: Duo WebAuthn library for FIDO2.
- **PyJWT**: JSON Web Token implementation.
- **Uvicorn**: ASGI server.
- **PostgreSQL**: Relational database.
- **Have I Been Pwned (HIBP) API**: Breach detection.