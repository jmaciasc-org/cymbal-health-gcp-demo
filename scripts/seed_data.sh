#!/usr/bin/env bash
# ==============================================================================
# scripts/seed_data.sh -- Post-Deploy Database, PDF Supports & RAG Seeder
#
# Executes all post-Terraform data seeding steps idempotently:
#   1. Runs scripts/apply_db_migrations.sh (db/migrations/V001..V003).
#   2. Generates all 7 hospital-grade vector PDF orders using the live Python
#      builder (`backend.pdf_medical_order.build_hospital_medical_pdf`) and
#      uploads them to gs://<prefix>-soportes-<project_number>.
#   3. Uploads the 6 clinical protocol documents (docs/clinical-protocols/*.md)
#      to gs://<prefix>-protocols-<project_number> and triggers Vertex AI Search
#      (`discoveryengine.googleapis.com`) documents:import when v3 / side_by_side
#      is deployed.
# ==============================================================================

set -euo pipefail
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROJECT_ID="${GCP_PROJECT_ID:-}"
REGION="${GCP_REGION:-us-central1}"
PREFIX="${RESOURCE_PREFIX:-cymbal-health}"
INSTANCE=""
DATABASE="cymbal_health_db"
DISCOVERY_LOCATION="global"
DEPLOY_MODE="auto"
CLEANUP_MIGRATIONS_BUCKET="false"
SKIP_MIGRATIONS="false"
SKIP_PDFS="false"
SKIP_RAG="false"

usage() {
  cat << 'EOF'
Usage: scripts/seed_data.sh --project <PROJECT_ID> [OPTIONS]

Seed Cloud SQL migrations, 7 sample clinical PDF orders, and (for v3 /
side_by_side) the 6 clinical protocol documents into Vertex AI Search.

Options:
  --project <PROJECT_ID>        Target GCP project ID (or set GCP_PROJECT_ID)
  --region <REGION>             Target GCP region (default: us-central1)
  --prefix <PREFIX>             Resource naming prefix (default: cymbal-health)
  --instance <NAME>             Cloud SQL instance name (default: <prefix>-pg-main)
  --db <NAME>                   PostgreSQL database name (default: cymbal_health_db)
  --discovery-location <LOC>    Discovery Engine location (default: global)
  --deploy-mode <MODE>          auto | v3 | v1 | side_by_side (default: auto)
  --cleanup-migrations-bucket   Remove temporary migrations bucket after SQL import
  --skip-migrations             Skip Cloud SQL schema/seed migrations
  --skip-pdfs                   Skip generating and uploading the 7 sample PDFs
  --skip-rag                    Skip clinical protocol upload and Vertex AI Search import
  --help, -h                    Show this help message

Examples:
  scripts/seed_data.sh --project my-gcp-project
  scripts/seed_data.sh --project my-gcp-project --deploy-mode v3 --cleanup-migrations-bucket
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project)
      PROJECT_ID="${2:?--project requires a value}"
      shift 2
      ;;
    --region)
      REGION="${2:?--region requires a value}"
      shift 2
      ;;
    --prefix)
      PREFIX="${2:?--prefix requires a value}"
      shift 2
      ;;
    --instance)
      INSTANCE="${2:?--instance requires a value}"
      shift 2
      ;;
    --db)
      DATABASE="${2:?--db requires a value}"
      shift 2
      ;;
    --discovery-location)
      DISCOVERY_LOCATION="${2:?--discovery-location requires a value}"
      shift 2
      ;;
    --deploy-mode)
      DEPLOY_MODE="${2:?--deploy-mode requires a value}"
      shift 2
      ;;
    --cleanup-migrations-bucket)
      CLEANUP_MIGRATIONS_BUCKET="true"
      shift
      ;;
    --skip-migrations)
      SKIP_MIGRATIONS="true"
      shift
      ;;
    --skip-pdfs)
      SKIP_PDFS="true"
      shift
      ;;
    --skip-rag)
      SKIP_RAG="true"
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "${PROJECT_ID}" ]]; then
  echo "[ERROR] --project <PROJECT_ID> (or GCP_PROJECT_ID) is required." >&2
  usage >&2
  exit 1
fi

if [[ ! "${PREFIX}" =~ ^[a-z][a-z0-9-]{1,16}[a-z0-9]$ ]]; then
  echo "[ERROR] Invalid --prefix '${PREFIX}'. Must match ^[a-z][a-z0-9-]{1,16}[a-z0-9]$." >&2
  exit 1
fi

case "${DEPLOY_MODE}" in
  auto|v3|v1|side_by_side) ;;
  *)
    echo "[ERROR] Invalid --deploy-mode '${DEPLOY_MODE}'. Allowed: auto | v3 | v1 | side_by_side." >&2
    exit 1
    ;;
esac

for cmd in gcloud python3 curl; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "[ERROR] Required CLI '${cmd}' not found in PATH." >&2
    exit 1
  fi
done

if [[ -z "${INSTANCE}" ]]; then
  INSTANCE="${PREFIX}-pg-main"
fi

PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)' | tr -d '\r')"
if [[ -z "${PROJECT_NUMBER}" ]]; then
  echo "[ERROR] Could not resolve project number for '${PROJECT_ID}'." >&2
  exit 1
fi

SOPORTES_BUCKET="${PREFIX}-soportes-${PROJECT_NUMBER}"
PROTOCOLS_BUCKET="${PREFIX}-protocols-${PROJECT_NUMBER}"
DATASTORE_ID="${PREFIX}-clinical-protocols-ds"
PROTOCOLS_SRC_DIR="${REPO_ROOT}/docs/clinical-protocols"

TMP_WORK_DIR="$(mktemp -d /tmp/cymbal-seed.XXXXXX)"
cleanup() {
  rm -rf "${TMP_WORK_DIR}"
}
trap cleanup EXIT

echo "================================================================================"
echo "Cymbal Health Post-Deploy Seeder"
echo "  Project          : ${PROJECT_ID} (${PROJECT_NUMBER})"
echo "  Region           : ${REGION}"
echo "  Prefix           : ${PREFIX}"
echo "  Cloud SQL        : ${INSTANCE} / ${DATABASE}"
echo "  Supports Bucket  : gs://${SOPORTES_BUCKET}"
echo "  Protocols Bucket : gs://${PROTOCOLS_BUCKET}"
echo "  Data Store       : ${DATASTORE_ID} (${DISCOVERY_LOCATION})"
echo "================================================================================"

# ------------------------------------------------------------------------------
# Step 1: Cloud SQL Schema & Seed Migrations
# ------------------------------------------------------------------------------
if [[ "${SKIP_MIGRATIONS}" == "true" ]]; then
  echo "[1/3] Skipping Cloud SQL migrations (--skip-migrations)."
else
  echo "[1/3] Applying Cloud SQL migrations via scripts/apply_db_migrations.sh..."
  MIG_ARGS=(
    --project "${PROJECT_ID}"
    --region "${REGION}"
    --prefix "${PREFIX}"
    --instance "${INSTANCE}"
    --db "${DATABASE}"
  )
  if [[ "${CLEANUP_MIGRATIONS_BUCKET}" == "true" ]]; then
    MIG_ARGS+=(--cleanup-bucket)
  fi
  "${SCRIPT_DIR}/apply_db_migrations.sh" "${MIG_ARGS[@]}"
fi

# ------------------------------------------------------------------------------
# Step 2: Generate & Upload 7 Sample Clinical PDF Orders
# ------------------------------------------------------------------------------
if [[ "${SKIP_PDFS}" == "true" ]]; then
  echo "[2/3] Skipping PDF generation and upload (--skip-pdfs)."
else
  echo "[2/3] Generating 7 sample clinical PDFs with backend.pdf_medical_order.build_hospital_medical_pdf..."
  PDF_OUT_DIR="${TMP_WORK_DIR}/pdfs"
  mkdir -p "${PDF_OUT_DIR}"

  PYTHONPATH="${REPO_ROOT}" PDF_OUT_DIR="${PDF_OUT_DIR}" python3 - << 'PYEOF'
import os
from pathlib import Path
from backend.pdf_medical_order import build_hospital_medical_pdf
from backend.seed_data import SEED_CLINICAL_ORDERS

out_root = Path(os.environ["PDF_OUT_DIR"])
if len(SEED_CLINICAL_ORDERS) == 0:
    raise SystemExit("SEED_CLINICAL_ORDERS is empty")

for order in SEED_CLINICAL_ORDERS:
    rel_path = str(order["support_pdf_object"]).lstrip("/")
    pdf_bytes = build_hospital_medical_pdf(order)
    if not pdf_bytes.startswith(b"%PDF-1.4"):
        raise SystemExit(f"Invalid PDF header generated for {rel_path}")
    dest = out_root / rel_path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(pdf_bytes)
    print(f"  Generated {rel_path} ({len(pdf_bytes)} bytes)")
PYEOF

  echo "  Uploading sample clinical PDFs to gs://${SOPORTES_BUCKET}/..."
  gcloud storage cp --recursive "${PDF_OUT_DIR}/"* "gs://${SOPORTES_BUCKET}/" \
    --project="${PROJECT_ID}" --quiet
  echo "[PASS] Uploaded 7 clinical PDF supports to gs://${SOPORTES_BUCKET}."
fi

# ------------------------------------------------------------------------------
# Step 3: Upload 6 Clinical Protocols & Trigger Vertex AI Search Import
# ------------------------------------------------------------------------------
RUN_RAG="false"
if [[ "${SKIP_RAG}" == "true" ]]; then
  echo "[3/3] Skipping clinical protocol upload and RAG import (--skip-rag)."
elif [[ "${DEPLOY_MODE}" == "v1" ]]; then
  echo "[3/3] Skipping RAG import (deploy-mode=v1 does not deploy Vertex AI Search)."
elif [[ "${DEPLOY_MODE}" == "v3" || "${DEPLOY_MODE}" == "side_by_side" ]]; then
  RUN_RAG="true"
else
  if gcloud storage buckets describe "gs://${PROTOCOLS_BUCKET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    RUN_RAG="true"
  else
    echo "[3/3] Bucket gs://${PROTOCOLS_BUCKET} not found (likely v1-only deployment); skipping RAG import."
  fi
fi

if [[ "${RUN_RAG}" == "true" ]]; then
  echo "[3/3] Uploading clinical protocols from docs/clinical-protocols/ and triggering Vertex AI Search import..."
  if [[ ! -d "${PROTOCOLS_SRC_DIR}" ]]; then
    echo "[ERROR] Clinical protocols directory not found: ${PROTOCOLS_SRC_DIR}" >&2
    exit 1
  fi

  shopt -s nullglob
  MD_FILES=("${PROTOCOLS_SRC_DIR}"/*.md)
  shopt -u nullglob
  if [[ "${#MD_FILES[@]}" -eq 0 ]]; then
    echo "[ERROR] No .md protocol files found in ${PROTOCOLS_SRC_DIR}." >&2
    exit 1
  fi

  PROTOCOLS_TXT_DIR="${TMP_WORK_DIR}/protocols-txt"
  mkdir -p "${PROTOCOLS_TXT_DIR}"
  for md in "${MD_FILES[@]}"; do
    base="$(basename "${md}" .md)"
    cp "${md}" "${PROTOCOLS_TXT_DIR}/${base}.txt"
  done

  echo "  Uploading ${#MD_FILES[@]} clinical protocol files (.md and .txt) to gs://${PROTOCOLS_BUCKET}/..."
  gcloud storage cp "${PROTOCOLS_SRC_DIR}"/*.md "gs://${PROTOCOLS_BUCKET}/clinical-protocols/" \
    --project="${PROJECT_ID}" --quiet
  gcloud storage cp "${PROTOCOLS_TXT_DIR}"/*.txt "gs://${PROTOCOLS_BUCKET}/clinical-protocols-txt/" \
    --project="${PROJECT_ID}" --quiet

  # Ensure Discovery Engine service agent can read the protocols bucket
  DE_SA="service-${PROJECT_NUMBER}@gcp-sa-discoveryengine.iam.gserviceaccount.com"
  gcloud storage buckets add-iam-policy-binding "gs://${PROTOCOLS_BUCKET}" \
    --member="serviceAccount:${DE_SA}" \
    --role="roles/storage.objectViewer" \
    --quiet >/dev/null 2>&1 || true

  ACCESS_TOKEN="$(gcloud auth print-access-token 2>/dev/null || gcloud auth application-default print-access-token 2>/dev/null || true)"
  if [[ -z "${ACCESS_TOKEN}" ]]; then
    echo "[ERROR] Could not obtain GCP access token for Discovery Engine import." >&2
    exit 1
  fi

  IMPORT_URL="https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/${DISCOVERY_LOCATION}/collections/default_collection/dataStores/${DATASTORE_ID}/branches/0/documents:import"
  IMPORT_PAYLOAD="{\"gcsSource\":{\"inputUris\":[\"gs://${PROTOCOLS_BUCKET}/clinical-protocols-txt/*.txt\"],\"dataSchema\":\"content\"},\"reconciliationMode\":\"INCREMENTAL\"}"

  RESP_FILE="${TMP_WORK_DIR}/import-response.json"
  HTTP_CODE="$(curl -sS -o "${RESP_FILE}" -w '%{http_code}' -X POST \
    -H "Authorization: Bearer ${ACCESS_TOKEN}" \
    -H "X-Goog-User-Project: ${PROJECT_ID}" \
    -H "Content-Type: application/json" \
    -d "${IMPORT_PAYLOAD}" \
    "${IMPORT_URL}")"

  if [[ "${HTTP_CODE}" != "200" ]]; then
    echo "[ERROR] Vertex AI Search documents:import failed (HTTP ${HTTP_CODE}):" >&2
    cat "${RESP_FILE}" >&2
    echo "" >&2
    exit 1
  fi

  OP_NAME="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("name","<unknown>"))' "${RESP_FILE}" 2>/dev/null || echo "<submitted>")"
  echo "[PASS] Vertex AI Search documents:import triggered: ${OP_NAME}"
  echo "       Note: Initial document indexing typically completes within 3-5 minutes."
fi

echo "================================================================================"
echo "[PASS] Data seeding completed for ${PROJECT_ID}."
echo "================================================================================"
