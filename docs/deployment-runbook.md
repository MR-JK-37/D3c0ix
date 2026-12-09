# D3c0ix Deployment & Operations Runbook

## 1. Local Development & Physical Phone (USB)
1. Start the local stack:
   ```bash
   docker compose up --build
   ```
2. Connect your physical Android 16 phone via USB with USB Debugging enabled and run:
   ```bash
   adb reverse tcp:8000 tcp:8000
   ```
3. In **D3c0ix Guard**, select the `USB_ADB_REVERSE` profile (`http://127.0.0.1:8000`) and verify connectivity on the **DIAGNOSTICS** tab.

## 2. Production Deployment (`docker-compose.prod.yml`)
1. Copy `.env.example` to `.env` and set strong random values for `POSTGRES_PASSWORD`, `D3C0IX_JWT_SECRET` (32+ chars), `D3C0IX_ADMIN_PASSWORD`, and `D3C0IX_DOMAIN`.
2. Start production stack with Caddy TLS:
   ```bash
   docker compose -f docker-compose.prod.yml up -d --build
   ```
3. Verify `https://<D3C0IX_DOMAIN>/api/health` returns `{"status":"ok"}`.

## 3. Backup & Restore
- **PostgreSQL backup**:
  ```bash
  docker compose -f docker-compose.prod.yml exec -T postgres pg_dump -U "$POSTGRES_USER" decoix > backup_$(date +%F).sql
  ```
- **PostgreSQL restore**:
  ```bash
  cat backup_YYYY-MM-DD.sql | docker compose -f docker-compose.prod.yml exec -T postgres psql -U "$POSTGRES_USER" decoix
  ```
- **Quarantine volume**: back up `/var/lib/docker/volumes/*_quarantine_data` using encrypted snapshots.

## 4. Emergency Kill Switch
```bash
./infra/kill_switch.sh
```
Stops all decoy containers immediately while preserving Postgres/Redis evidence.

