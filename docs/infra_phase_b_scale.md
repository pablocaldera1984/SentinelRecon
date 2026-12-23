# Fase B — Infraestructura de Escala en GCP (Cloud NAT DPA, Private Google Access y Cloud Run Jobs)

Documento operativo verificable para escalar **SentinelRecon** en el proyecto **`global365-35e00`** (región **`us-central1`**) **conservando intacta la IP fija pública de salida `136.113.160.136`** (`sentinel-egress-ip`) autorizada en los WAF/firewalls de los clientes.

> **Importante:** Todos los comandos aquí descritos son **idempotentes y no destructivos**; deben ser ejecutados manualmente por un operador con rol `Compute Network Admin` / `Cloud Run Admin` tras validar el contexto de `gcloud`.

---

## 1. Inventario de Red Actual (Referencia)

| Recurso GCP | Nombre / Valor |
|---|---|
| Proyecto | `global365-35e00` |
| Región | `us-central1` |
| VPC | `default` |
| Subnet Direct VPC Egress | `sentinel-egress-subnet` (`10.8.0.0/26`) |
| Cloud Router | `sentinel-router` |
| Cloud NAT | `sentinel-nat` |
| IP Externa Estática Regional | `sentinel-egress-ip` → **`136.113.160.136`** |
| Servicio Cloud Run (Control Plane) | `sentinelrecon` |

---

## 2. Habilitar Private Google Access y Cloud NAT con Dynamic Port Allocation (DPA)

### ¿Por qué es crítico para escalar?
1. **Private Google Access:** Permite que el tráfico desde Cloud Run hacia APIs de Google (Firestore, Firebase Auth, Secret Manager, Cloud Logging, Artifact Registry) viaje por la red privada de Google sin consumir puertos del pool de Cloud NAT ni pasar por internet público.
2. **Dynamic Port Allocation (DPA):** Por defecto, Cloud NAT asigna `64` puertos estáticos por instancia/VM; al ejecutar múltiples conexiones TLS/HTTP/TCP concurrentes sobre varios tenants, `64` puertos se agotan rápidamente causando *NAT port exhaustion* (falsos timeouts). Con DPA (`256` a `4096` puertos dinámicos por instancia), Cloud NAT asigna puertos bajo demanda sobre la misma IP fija **`136.113.160.136`**.
   - **Requisito técnico de GCP:** Cloud NAT DPA exige desactivar *Endpoint-Independent Mapping* (`--no-enable-endpoint-independent-mapping`).

### Paso 2.1 — Verificar contexto y estado previo (solo lectura)
```bash
gcloud config set project global365-35e00

gcloud compute addresses describe sentinel-egress-ip \
  --project=global365-35e00 \
  --region=us-central1 \
  --format="table(name,address,status,users)"

gcloud compute networks subnets describe sentinel-egress-subnet \
  --project=global365-35e00 \
  --region=us-central1 \
  --format="table(name,ipCidrRange,privateIpGoogleAccess)"

gcloud compute routers nats describe sentinel-nat \
  --project=global365-35e00 \
  --router=sentinel-router \
  --region=us-central1
```

### Paso 2.2 — Asegurar Private Google Access en `sentinel-egress-subnet`
```bash
gcloud compute networks subnets update sentinel-egress-subnet \
  --project=global365-35e00 \
  --region=us-central1 \
  --enable-private-ip-google-access
```

### Paso 2.3 — Actualizar `sentinel-nat` a Dynamic Port Allocation (256–4096 puertos) preservando `136.113.160.136`
```bash
gcloud compute routers nats update sentinel-nat \
  --project=global365-35e00 \
  --router=sentinel-router \
  --region=us-central1 \
  --nat-custom-subnet-ip-ranges=sentinel-egress-subnet \
  --nat-external-ip-pool=sentinel-egress-ip \
  --enable-dynamic-port-allocation \
  --min-ports-per-vm=256 \
  --max-ports-per-vm=4096 \
  --no-enable-endpoint-independent-mapping \
  --enable-logging \
  --log-filter=ERRORS_ONLY
```

### Paso 2.4 — Verificación post-cambio (sin interrupción de IP fija)
```bash
# 1. Confirmar Private Google Access == True
gcloud compute networks subnets describe sentinel-egress-subnet \
  --project=global365-35e00 \
  --region=us-central1 \
  --format="value(privateIpGoogleAccess)"

# 2. Confirmar DPA activo (256..4096) y pool de IP sin cambios
gcloud compute routers nats describe sentinel-nat \
  --project=global365-35e00 \
  --router=sentinel-router \
  --region=us-central1 \
  --format="yaml(enableDynamicPortAllocation,minPortsPerVm,maxPortsPerVm,enableEndpointIndependentMapping,natIps)"

# 3. Confirmar en vivo desde Cloud Run que el egress sigue siendo 136.113.160.136
SERVICE_URL="$(gcloud run services describe sentinelrecon \
  --project=global365-35e00 \
  --region=us-central1 \
  --format='value(status.url)')"

curl -fsS -H "X-Internal-API-Key: ${INTERNAL_API_KEY}" \
  "${SERVICE_URL}/api/v1/internal/egress-ip"
# Salida esperada: {"egress_ip":"136.113.160.136"}
```

---

## 3. Arquitectura de Desacoplamiento: Control Plane (Cloud Run Service) vs. Workers (Cloud Run Jobs)

A medida que crecen el número de tenants y subdominios verificados, ejecutar barridos largos dentro de una petición HTTP síncrona de Cloud Run Service presenta límites de timeout HTTP, acoplamiento de memoria con el portal 2FA y riesgo de reintentos duplicados.

### Diseño Objetivo

```mermaid
flowchart LR
    Portal["Portal 2FA Clientes"] --> Service["Cloud Run Service: sentinelrecon\n(FastAPI Control Plane)"]
    SchedulerDaily["Cloud Scheduler\n(Barrido Diario)"] -->|OIDC SA| ScanJob["Cloud Run Job:\nsentinelrecon-scanner-job\n(Task Sharding por tenant)"]
    SchedulerReverify["Cloud Scheduler\n(Cada 4 min)"] -->|OIDC SA| ReverifyJob["Cloud Run Job:\nsentinelrecon-reverify-job\n(Histéresis 2-de-2)"]
    Service --> Firestore[("Firestore\ntenants/{tenant_id}/...")]
    ScanJob -->|Private Google Access| Firestore
    ReverifyJob -->|Private Google Access| Firestore
    ScanJob -->|Direct VPC Egress| NAT["Cloud NAT DPA (256-4096)\nIP Fija: 136.113.160.136"]
    ReverifyJob -->|Direct VPC Egress| NAT
    NAT --> Targets["Perímetros Verificados\n(Solo Lectura / <= 5 RPS)"]
    ReverifyJob -->|Alerta Cero Exposición| Notifier["Webhook WhatsApp + Email"]
```

### Principios Arquitectónicos

1. **Misma imagen Docker, distintos entrypoints:**
   - **Control Plane (`sentinelrecon` Cloud Run Service):** Sirve `/portal`, autenticación Firebase+2FA TOTP, alta/verificación DNS TXT de dominios, dashboard (`/api/v1/dashboard/*`) y endpoints internos de control (`/api/v1/internal/*`). Concurrencia alta, memoria liviana (`512Mi–1Gi`), latencia baja.
   - **Worker de Barrido (`sentinelrecon-scanner-job`):** Ejecuta un CLI Python dedicado (ej. `python -m scripts.run_scan_job`) usando `CLOUD_RUN_TASK_INDEX` y `CLOUD_RUN_TASK_COUNT` para particionar determinísticamente los `tenant_id` activos (`hash(tenant_id) % task_count == task_index`), garantizando **0 solapamiento entre tareas paralelas**.
   - **Worker de Re-verificación (`sentinelrecon-reverify-job`):** Corre cada 3–5 minutos (ej. `*/4 * * * *`), consulta únicamente hallazgos en `PENDING_CONFIRMATION` cuya antigüedad supere `REVERIFY_WINDOW_SECONDS=180` y ejecuta `reverify_pending_findings(...)`, promoviendo a `CONFIRMED` + disparando alertas **"Cero Exposición"** solo cuando se confirma 2-de-2.
2. **Misma IP Fija `136.113.160.136`:** Tanto el Service como ambos Jobs se conectan a `--network=default --subnet=sentinel-egress-subnet --vpc-egress=all-traffic`, heredando automáticamente Cloud NAT DPA y la IP fija `136.113.160.136`.
3. **Aislamiento y Límites por Tarea:**
   - `--task-timeout=1800s` (30 min) para barridos grandes sin afectar peticiones del portal.
   - `--max-retries=1` con idempotencia garantizada por `finding_key = SHA256(tenant_id|canonical_asset|check_id|proof_key)`.
   - Tasa respetada por host (`<= 5 RPS`, timeout `8s`, streaming `<= 256 KB`, circuit breaker `429/503`) según `.agents/rules/sentinel-invariants.md`.
4. **Cero exposición de secretos en Cloud Scheduler:** Usar autenticación OIDC de una Service Account dedicada (`sentinel-scheduler-sa@global365-35e00.iam.gserviceaccount.com`) con rol mínimo `roles/run.invoker` para invocar Cloud Run Jobs directamente a través de la API de Cloud Run (`https://us-central1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/global365-35e00/jobs/<JOB_NAME>:run`).

### Plantilla de Referencia — Creación de Jobs y Scheduler (Fase Futura)

```bash
# 1. Crear Job de re-verificación de histéresis 2-de-2 (misma imagen e IP fija)
gcloud run jobs create sentinelrecon-reverify-job \
  --project=global365-35e00 \
  --region=us-central1 \
  --image="us-central1-docker.pkg.dev/global365-35e00/cloud-run-source-deploy/sentinelrecon:latest" \
  --command="python" \
  --args="-c,import asyncio; from core.firebase_client import get_firestore_client; from services.orchestrator import reverify_pending_findings; print(asyncio.run(reverify_pending_findings(get_firestore_client())))" \
  --network=default \
  --subnet=sentinel-egress-subnet \
  --vpc-egress=all-traffic \
  --tasks=1 \
  --max-retries=1 \
  --task-timeout=300s \
  --set-env-vars="ENVIRONMENT=production,ALLOW_DEV_MFA_BYPASS=false,REVERIFY_WINDOW_SECONDS=180,PORTAL_URL=https://portal.global365.cl"

# 2. Alternativa inmediata sin migrar todavía a Jobs: programar POST /api/v1/internal/reverify-pending cada 4 minutos
gcloud scheduler jobs create http sentinelrecon-reverify-pending \
  --project=global365-35e00 \
  --location=us-central1 \
  --schedule="*/4 * * * *" \
  --uri="https://sentinelrecon-369266483091.us-central1.run.app/api/v1/internal/reverify-pending" \
  --http-method=POST \
  --headers="X-Internal-API-Key=${INTERNAL_API_KEY}" \
  --attempt-deadline=180s
```

### Checklist de Monitoreo en Producción (Cloud Monitoring)
- Alerta si `router.googleapis.com/nat/port_usage` supera el **80%** de puertos asignados por VM.
- Alerta si `router.googleapis.com/nat/dropped_sent_packets_count > 0` (indica saturación NAT).
- Alerta si `run.googleapis.com/job/completed_execution_count` falla de forma consecutiva en `sentinelrecon-reverify-job`.
