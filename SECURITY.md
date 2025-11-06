# PERSEUS Security Hardening Guide

## Overview
PERSEUS v1.1 includes enterprise-grade security hardening for production deployments.

## Security Components

### 1. HTTP Security Headers
All responses include:
- **Content-Security-Policy**: Restricts resource loading to trusted sources
- **Strict-Transport-Security**: Enforces HTTPS (when FORCE_HTTPS=true)
- **X-Frame-Options**: Prevents clickjacking (DENY)
- **X-Content-Type-Options**: Prevents MIME-sniffing (nosniff)
- **Referrer-Policy**: Controls referrer information
- **Permissions-Policy**: Restricts browser features

### 2. Internal API Protection
Endpoints under `/internal/*` require JWT authentication:
- **Issuer/Audience Validation**: Configurable via JWT_INTERNAL_ISS/JWT_INTERNAL_AUD
- **Use Case**: Service-to-service communication, LYRAS Core integration
- **Configuration**: Set JWT_INTERNAL_SECRET in environment

### 3. CSRF Protection
Available for client applications via `/gate/csrf` endpoint:
- **Token Structure**: `timestamp|nonce|signature` (HMAC-SHA256)
- **TTL**: 60 seconds
- **Double-Submit Pattern**: Token in both HttpOnly cookie and request header
- **Usage**: Call `require_csrf(request)` as dependency on protected endpoints

**Example Usage**:
```python
from sec.csrf import require_csrf
from fastapi import Depends

@app.post("/protected-endpoint", dependencies=[Depends(require_csrf)])
def protected_operation():
    return {"status": "success"}
```

### 4. Rate Limiting
IP-based rate limiting on critical endpoints:
- **WebAuthn operations**: 20 requests/minute
- **Password assessment**: 120 requests/minute
- **Window**: 60-second sliding window
- **Scope**: Per-IP tracking with X-Forwarded-For support

### 5. WebAuthn Challenge TTL
All WebAuthn challenges expire after 10 minutes to prevent replay attacks.

### 6. Audit Trail
Comprehensive event logging via `/admin/audit`:
- Filter by last N events or date range
- Non-sensitive data only (no passwords, secrets, or PII)
- Use case: Compliance reporting, security investigations

## Access Gate
The preview access gate (`PREVIEW_ACCESS_CODE`) has built-in protection:
- **Rate Limiting**: 5 attempts per 60 seconds per IP
- **Signed Sessions**: HMAC-signed session cookies with TTL
- **Bypass List**: Health checks, API endpoints, and admin routes

**Note**: The access gate is for preview/demo protection only, not production authentication.

## Environment Variables
```bash
# Security Headers
FORCE_HTTPS=true
HSTS_MAX_AGE=31536000

# Internal API Protection
JWT_INTERNAL_SECRET=your-secret-key
JWT_INTERNAL_AUD=perseus-internal
JWT_INTERNAL_ISS=lyras-core

# Rate Limits
RATE_LIMIT_WEBAUTHN_PER_MIN=20
RATE_LIMIT_ASSESS_PER_MIN=120

# Session Security
SESSION_SECRET=256-bit-random-key
```

## Production Checklist
- [ ] Set strong SESSION_SECRET (256-bit random)
- [ ] Configure JWT_INTERNAL_SECRET for service-to-service auth
- [ ] Enable FORCE_HTTPS=true
- [ ] Review and adjust rate limits for your traffic patterns
- [ ] Configure CSP extra sources if needed (CSP_CONNECT_SRC_EXTRA, CSP_IMG_SRC_EXTRA)
- [ ] Test CSRF protection on custom endpoints if using session-based auth
- [ ] Review audit logs regularly via `/admin/audit`

## API Architecture Note
PERSEUS is designed as an API service for security analysis. Most endpoints are stateless and don't require CSRF protection. The CSRF system is provided for client applications that build authenticated UIs on top of PERSEUS and need to protect state-changing operations.
