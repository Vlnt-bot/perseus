# PERSEUS Deployment Guide

## 🚀 Quick Start

PERSEUS è containerizzato e pronto per deploy su Render, Railway, AWS, GCP, Azure.

### Prerequisites

- Docker installato (per build locale)
- PostgreSQL database (managed service consigliato)
- Secret keys generate (vedere sotto)

---

## 📦 Build & Run Locale

### 1. Genera Secret Keys

```bash
# FERNET_KEY
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# SESSION_SECRET (256-bit random)
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

### 2. Configura Environment

Copia `.env.example` in `.env` e aggiorna i valori:

```bash
cp .env.example .env
# Edit .env con i tuoi valori
```

### 3. Build Docker Image

```bash
docker build -t perseus:latest .
```

### 4. Run Container

```bash
docker run -p 8000:8000 --env-file .env perseus:latest
```

Verifica: `curl http://localhost:8000/healthz`

---

## ☁️ Deploy su Render

### Via Dashboard

1. Crea nuovo Web Service (Docker)
2. Connect repository
3. Imposta variabili da `.env.example`
4. Deploy automatico da `render.yaml`

### Via CLI

```bash
render blueprint launch
```

### Database Setup

1. Crea PostgreSQL database su Render
2. Copia `DATABASE_URL` nelle env vars del web service
3. Restart service

---

## 🚂 Deploy su Railway

### Via Dashboard

1. New Project → Deploy from GitHub
2. Add PostgreSQL plugin
3. Imposta env vars da `.env.example`
4. Railway detecta Dockerfile automaticamente

### Database

Railway auto-genera `DATABASE_URL` con il plugin PostgreSQL.

---

## ☁️ Deploy su AWS (ECS/Fargate)

### 1. Push Docker Image su ECR

```bash
aws ecr create-repository --repository-name perseus
aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin <account>.dkr.ecr.us-east-1.amazonaws.com
docker tag perseus:latest <account>.dkr.ecr.us-east-1.amazonaws.com/perseus:latest
docker push <account>.dkr.ecr.us-east-1.amazonaws.com/perseus:latest
```

### 2. Database Setup (RDS PostgreSQL)

Crea RDS PostgreSQL instance e nota `DATABASE_URL`.

### 3. Task Definition

```json
{
  "family": "perseus",
  "containerDefinitions": [{
    "name": "perseus",
    "image": "<account>.dkr.ecr.us-east-1.amazonaws.com/perseus:latest",
    "portMappings": [{"containerPort": 8000}],
    "environment": [
      {"name": "PORT", "value": "8000"},
      {"name": "DATABASE_URL", "value": "..."},
      ...
    ],
    "healthCheck": {
      "command": ["CMD-SHELL", "curl -f http://localhost:8000/healthz || exit 1"]
    }
  }]
}
```

### 4. Service + ALB

Crea ECS Service con Application Load Balancer targeting port 8000.

---

## 🔐 Required Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `DATABASE_URL` | ✅ | PostgreSQL connection string |
| `FERNET_KEY` | ✅ | Fernet encryption key (base64) |
| `SESSION_SECRET` | ✅ | Session signing key (256-bit) |
| `RP_ID` | ⚠️ | WebAuthn relying party ID (domain) |
| `RP_ORIGIN` | ⚠️ | WebAuthn origin (https://...) |
| `ISSUER_NAME` | ⚠️ | TOTP issuer name |

**Optional:**
- `PREVIEW_ACCESS_CODE`: Access gate password
- `CONSTELLATION_BASE_URL`: LYRAS Core endpoint
- `CONSTELLATION_API_KEY`: License API key
- `LOG_LEVEL`: Logging level (INFO/DEBUG)

---

## 🏥 Health Checks

- **Liveness**: `GET /healthz` (200 OK)
- **Admin Status**: `GET /admin/status` (license + heartbeat)
- **Meta**: `GET /meta` (API info)

---

## 📊 Monitoring

### Logs

Gunicorn stampa su stdout/stderr:
- Access logs: request/response
- Error logs: stack traces
- Application logs: business logic

### Metrics

Esponi metriche via `/admin/status`:
- `ok`: Heartbeat freshness
- `license_status`: License validity
- `last_heartbeat_at`: Last sync timestamp

---

## 🔄 Database Migrations

PERSEUS usa SQLAlchemy con `create_all()` automatico all'avvio. **Non richiede migrazioni manuali.**

Per backup/restore, segui le guide del provider database.

---

## 🛡️ Security Checklist

- [ ] Secret keys generate e non commitatte
- [ ] PostgreSQL con SSL enabled
- [ ] CORS configurato correttamente per origin
- [ ] `PREVIEW_ACCESS_CODE` impostato per preview protette
- [ ] Rate limiting attivo su load balancer
- [ ] HTTPS/TLS enforced (terminazione su ALB/CDN)

---

## 📈 Scaling

**Horizontal:**
- Gunicorn workers: `GUNICORN_WORKERS=<cpu*2+1>`
- Multiple container instances (ECS/Railway autoscaling)

**Vertical:**
- Memory: 512MB min, 1GB consigliato
- CPU: 0.5 vCPU min, 1 vCPU consigliato

**Database:**
- Connection pooling: SQLAlchemy built-in
- Read replicas per analytics queries

---

## 🐛 Troubleshooting

### Container non parte

```bash
docker logs <container_id>
# Verifica preflight errors
```

### Database connection failed

- Verifica `DATABASE_URL` formato: `postgresql://user:pass@host:5432/db`
- Check firewall/security groups (AWS RDS)
- Test connessione: `psql $DATABASE_URL`

### Healthcheck fallisce

- Verifica porta 8000 esposta
- Check logs gunicorn per errori startup
- Test manuale: `curl localhost:8000/healthz`

---

## 📝 Support

- Docs: `/docs` (Swagger UI)
- Status: `/admin/status`
- Health: `/healthz`
