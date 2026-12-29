#!/usr/bin/env bash
# deploy/deploy_cloud_run.sh
# Despliega SentinelRecon en Google Cloud Run con Direct VPC Egress hacia la IP fija configurada.
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"
REGION="${REGION:-us-central1}"
SERVICE_NAME="${SERVICE_NAME:-sentinelrecon}"
VPC_NETWORK="${VPC_NETWORK:-default}"
SUBNET_NAME="${SUBNET_NAME:-sentinel-egress-subnet}"

ALLOWED_ORIGINS="${ALLOWED_ORIGINS:-https://portal.global365.cl}"
PORTAL_URL="${PORTAL_URL:-https://portal.global365.cl}"
FIREBASE_PROJECT_ID="${FIREBASE_PROJECT_ID:-$PROJECT_ID}"
FIREBASE_WEB_API_KEY="${FIREBASE_WEB_API_KEY:-}"
FIREBASE_AUTH_DOMAIN="${FIREBASE_AUTH_DOMAIN:-${FIREBASE_PROJECT_ID}.firebaseapp.com}"

if [[ -z "$PROJECT_ID" ]]; then
  echo "[ERROR] Define PROJECT_ID antes de desplegar." >&2
  exit 1
fi

if [[ -z "$FIREBASE_WEB_API_KEY" ]]; then
  echo "[WARN] FIREBASE_WEB_API_KEY está vacía; el portal web no podrá inicializar Firebase Auth hasta configurarla." >&2
fi

ENV_VARS="^|^ENVIRONMENT=production"
ENV_VARS="${ENV_VARS}|ALLOW_DEV_MFA_BYPASS=false"
ENV_VARS="${ENV_VARS}|ALLOWED_ORIGINS=${ALLOWED_ORIGINS}"
ENV_VARS="${ENV_VARS}|PORTAL_URL=${PORTAL_URL}"
ENV_VARS="${ENV_VARS}|FIREBASE_PROJECT_ID=${FIREBASE_PROJECT_ID}"
ENV_VARS="${ENV_VARS}|FIREBASE_WEB_API_KEY=${FIREBASE_WEB_API_KEY}"
ENV_VARS="${ENV_VARS}|FIREBASE_AUTH_DOMAIN=${FIREBASE_AUTH_DOMAIN}"

if [[ -n "${INTERNAL_API_KEY:-}" ]]; then
  ENV_VARS="${ENV_VARS}|INTERNAL_API_KEY=${INTERNAL_API_KEY}"
fi

if [[ -n "${SENTINEL_WHATSAPP_ENDPOINT:-}" ]]; then
  ENV_VARS="${ENV_VARS}|SENTINEL_WHATSAPP_ENDPOINT=${SENTINEL_WHATSAPP_ENDPOINT}"
fi

if [[ -n "${RESEND_API_KEY:-}" ]]; then
  ENV_VARS="${ENV_VARS}|RESEND_API_KEY=${RESEND_API_KEY}"
fi

if [[ -n "${ALERT_FROM_EMAIL:-}" ]]; then
  ENV_VARS="${ENV_VARS}|ALERT_FROM_EMAIL=${ALERT_FROM_EMAIL}"
fi

if [[ -n "${PORTAL_BASE_URL:-}" ]]; then
  ENV_VARS="${ENV_VARS}|PORTAL_BASE_URL=${PORTAL_BASE_URL}"
fi

echo "========================================================================"
echo " Desplegando $SERVICE_NAME en Cloud Run ($PROJECT_ID / $REGION)"
echo " VPC Direct Egress: network=$VPC_NETWORK subnet=$SUBNET_NAME (all-traffic)"
echo "========================================================================"

gcloud run deploy "$SERVICE_NAME" \
  --project "$PROJECT_ID" \
  --source . \
  --region "$REGION" \
  --platform managed \
  --allow-unauthenticated \
  --network="$VPC_NETWORK" \
  --subnet="$SUBNET_NAME" \
  --vpc-egress=all-traffic \
  --set-env-vars "$ENV_VARS"

SERVICE_URL="$(gcloud run services describe "$SERVICE_NAME" \
  --project "$PROJECT_ID" \
  --region "$REGION" \
  --format='value(status.url)')"

echo ""
echo "[*] Verificando endpoints desplegados en: $SERVICE_URL"
echo "  -> GET /"
curl -fsS "${SERVICE_URL}/"
echo ""
echo "  -> GET /portal (cabeceras HTTP)"
curl -fsSI "${SERVICE_URL}/portal"
echo ""
echo "[OK] Despliegue y verificación completados: ${SERVICE_URL}/portal"
