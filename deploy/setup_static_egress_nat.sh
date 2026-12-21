#!/usr/bin/env bash
# deploy/setup_static_egress_nat.sh
# Configura IP fija de salida para Cloud Run usando Direct VPC Egress + Cloud Router + Cloud NAT
# (sin Serverless VPC Access Connector).
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"
REGION="${REGION:-us-central1}"
SERVICE_NAME="${SERVICE_NAME:-sentinelrecon}"
VPC_NETWORK="${VPC_NETWORK:-default}"
SUBNET_NAME="${SUBNET_NAME:-sentinel-egress-subnet}"
SUBNET_RANGE="${SUBNET_RANGE:-10.8.0.0/26}"
STATIC_IP_NAME="${STATIC_IP_NAME:-sentinel-egress-ip}"
ROUTER_NAME="${ROUTER_NAME:-sentinel-router}"
NAT_NAME="${NAT_NAME:-sentinel-nat}"

if [[ -z "$PROJECT_ID" ]]; then
  echo "[ERROR] Define PROJECT_ID (ej. PROJECT_ID=mi-proyecto-gcp ./deploy/setup_static_egress_nat.sh)" >&2
  exit 1
fi

echo "========================================================================"
echo " SentinelRecon — Configuración de IP Fija de Salida (Direct VPC + NAT)"
echo " Proyecto : $PROJECT_ID"
echo " Región   : $REGION"
echo " Servicio : $SERVICE_NAME"
echo " Subnet   : $SUBNET_NAME ($SUBNET_RANGE) en VPC '$VPC_NETWORK'"
echo "========================================================================"

echo "[1/4] Verificando APIs requeridas (Compute Engine & Cloud Run)..."
gcloud services enable compute.googleapis.com run.googleapis.com --project "$PROJECT_ID"

echo "[2/4] Verificando o creando subnet privada '$SUBNET_NAME'..."
if gcloud compute networks subnets describe "$SUBNET_NAME" \
  --region="$REGION" \
  --project="$PROJECT_ID" >/dev/null 2>&1; then
  echo "  -> La subnet '$SUBNET_NAME' ya existe en $REGION."
else
  gcloud compute networks subnets create "$SUBNET_NAME" \
    --project="$PROJECT_ID" \
    --network="$VPC_NETWORK" \
    --region="$REGION" \
    --range="$SUBNET_RANGE" \
    --enable-private-ip-google-access
  echo "  -> Subnet '$SUBNET_NAME' creada."
fi

echo "[3/4] Reservando IP externa estática regional '$STATIC_IP_NAME'..."
if gcloud compute addresses describe "$STATIC_IP_NAME" \
  --region="$REGION" \
  --project="$PROJECT_ID" >/dev/null 2>&1; then
  echo "  -> La IP estática '$STATIC_IP_NAME' ya existe en $REGION."
else
  gcloud compute addresses create "$STATIC_IP_NAME" \
    --project="$PROJECT_ID" \
    --region="$REGION"
  echo "  -> IP estática '$STATIC_IP_NAME' reservada."
fi

echo "[4/4] Configurando Cloud Router '$ROUTER_NAME' y Cloud NAT '$NAT_NAME'..."
if gcloud compute routers describe "$ROUTER_NAME" \
  --region="$REGION" \
  --project="$PROJECT_ID" >/dev/null 2>&1; then
  echo "  -> Cloud Router '$ROUTER_NAME' ya existe."
else
  gcloud compute routers create "$ROUTER_NAME" \
    --project="$PROJECT_ID" \
    --network="$VPC_NETWORK" \
    --region="$REGION"
  echo "  -> Cloud Router '$ROUTER_NAME' creado."
fi

if gcloud compute routers nats describe "$NAT_NAME" \
  --router="$ROUTER_NAME" \
  --region="$REGION" \
  --project="$PROJECT_ID" >/dev/null 2>&1; then
  gcloud compute routers nats update "$NAT_NAME" \
    --project="$PROJECT_ID" \
    --router="$ROUTER_NAME" \
    --region="$REGION" \
    --nat-custom-subnet-ip-ranges="$SUBNET_NAME" \
    --nat-external-ip-pool="$STATIC_IP_NAME"
  echo "  -> Cloud NAT '$NAT_NAME' actualizado para subnet '$SUBNET_NAME'."
else
  gcloud compute routers nats create "$NAT_NAME" \
    --project="$PROJECT_ID" \
    --router="$ROUTER_NAME" \
    --region="$REGION" \
    --nat-custom-subnet-ip-ranges="$SUBNET_NAME" \
    --nat-external-ip-pool="$STATIC_IP_NAME"
  echo "  -> Cloud NAT '$NAT_NAME' creado y asignado exclusivamente a '$SUBNET_NAME'."
fi

STATIC_IP="$(gcloud compute addresses describe "$STATIC_IP_NAME" \
  --region="$REGION" \
  --project="$PROJECT_ID" \
  --format='value(address)')"

echo ""
echo "========================================================================"
echo " [OK] IP FIJA PÚBLICA DE SALIDA LISTA PARA WHITELIST / WAF DEL CLIENTE"
echo "  -> IP Egress ($REGION): $STATIC_IP"
echo "========================================================================"
