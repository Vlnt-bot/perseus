# PERSEUS - Password Security Analysis & MFA System

A comprehensive password security analysis and multi-factor authentication system built with Python and FastAPI.

## Features

🔐 **Password Analysis**
- Strength scoring using zxcvbn
- Entropy calculation
- Advanced pattern detection (sequences, repetitions, keyboard walks)

🛡️ **Breach Detection**
- Have I Been Pwned (HIBP) integration
- k-anonymity implementation (never sends actual passwords)
- Real-time breach count reporting

📋 **Policy Compliance**
- NIST SP 800-63B simulation
- ISO 27001 compliance checking
- PCI DSS requirements validation

⚖️ **Risk Scoring**
- Dynamic 0-100 risk assessment
- Context-based signals (IP, device, time)
- MFA status integration
- Transparent scoring reasons

🔑 **Multi-Factor Authentication**
- TOTP-based MFA
- QR code generation
- Encrypted secret storage (Fernet)
- Authenticator app support (Google Authenticator, Authy, etc.)

📊 **Audit Logging**
- Comprehensive event tracking
- No sensitive data in logs
- User action history

## Quick Start

### 1. Access the API Documentation
Navigate to `/docs` in your browser to see the interactive Swagger UI.

### 2. Test Password Assessment
```bash
curl -X POST /password/assess \
  -H 'Content-Type: application/json' \
  -d '{
    "username": "testuser",
    "password": "YourPassword123",
    "context": {
      "ip": "203.0.113.5",
      "device_id": "laptop-01"
    }
  }'
```

### 3. Setup MFA for a User
```bash
curl -X POST /mfa/setup \
  -H 'Content-Type: application/json' \
  -d '{"username": "testuser"}'
```

Scan the QR code (base64 encoded in response) with an authenticator app.

### 4. Verify MFA Code
```bash
curl -X POST /mfa/verify \
  -H 'Content-Type: application/json' \
  -d '{
    "username": "testuser",
    "code": "123456"
  }'
```

## API Endpoints

### Health Check
- `GET /health` - Server status

### Password Analysis
- `POST /password/assess` - Analyze password strength, check for breaches, validate against policies

### MFA
- `POST /mfa/setup` - Initialize MFA for user (returns QR code)
- `POST /mfa/verify` - Verify TOTP code

### Risk Assessment
- `POST /risk/score` - Calculate risk score based on context and signals

## Security Highlights

- **No passwords in logs**: Only metadata is logged
- **Encrypted secrets**: TOTP secrets encrypted with Fernet
- **k-anonymity**: HIBP queries never expose actual passwords
- **Transparent scoring**: Clear reasons for all risk assessments
- **Policy-driven**: Based on industry standards (NIST, ISO, PCI)

## Technologies

- **FastAPI**: Modern Python web framework
- **SQLAlchemy**: Database ORM
- **zxcvbn**: Password strength estimation
- **pyotp**: TOTP implementation
- **cryptography**: Encryption utilities
- **httpx**: HTTP client for HIBP API

## Database

Uses SQLite by default, PostgreSQL compatible. Automatic schema creation on startup.

## Environment Variables

All configuration managed through Replit Secrets:
- `FERNET_KEY`: Encryption key for TOTP secrets
- `DATABASE_URL`: Database connection string
- `HIBP_USER_AGENT`: User agent for HIBP API
- `ISSUER_NAME`: MFA issuer name

## License

Built for demonstration and educational purposes.
