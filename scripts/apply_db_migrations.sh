#!/usr/bin/env bash
# ==============================================================================
# scripts/apply_db_migrations.sh -- Apply Versioned SQL Migrations to Cloud SQL
#
# Applies db/migrations/V*.sql in order to Private-IP Cloud SQL via native
# `gcloud sql import sql` staged through a private UBLA+PAP bucket accessible
# only to the Cloud SQL instance service account (zero DB passwords, zero
# public IP exposure).
#
# Supports both named flags and legacy positional syntax:
#   scripts/apply_db_migrations.sh --project <PROJECT_ID> [OPTIONS]
#   scripts/apply_db_migrations.sh <project_id> [region]
# ==============================================================================

set -euo pipefail
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MIGRATIONS_DIR="${SCRIPT_DIR}/../db/migrations"

PROJECT_ID="${GCP_PROJECT_ID:-}"
REGION="${GCP_REGION:-us-central1}"
PREFIX="${RESOURCE_PREFIX:-cymbal-health}"
INSTANCE=""
DATABASE="cymbal_health_db"
CLEANUP_BUCKET="false"

usage() {
  cat << 'EOF'
Usage:
  scripts/apply_db_migrations.sh --project <PROJECT_ID> [OPTIONS]
  scripts/apply_db_migrations.sh <project_id> [region]

Apply idempotent SQL migrations from db/migrations/V*.sql to Cloud SQL.

Options:
  --project <PROJECT_ID>   Target GCP project ID (or positional arg 1 / GCP_PROJECT_ID)
  --region <REGION>        Target GCP region (default: us-central1, or positional arg 2)
  --prefix <PREFIX>        Resource naming prefix (default: cymbal-health)
  --instance <NAME>        Cloud SQL instance name (default: <prefix>-pg-main)
  --db <NAME>              Target PostgreSQL database name (default: cymbal_health_db)
  --cleanup-bucket         Delete the temporary migrations bucket on exit
  --help, -h               Show this help message

Examples:
  scripts/apply_db_migrations.sh --project my-gcp-project
  scripts/apply_db_migrations.sh --project my-gcp-project --region us-east1 --cleanup-bucket
  scripts/apply_db_migrations.sh my-gcp-project us-central1
EOF
}

POSITIONAL=()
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
    --cleanup-bucket)
      CLEANUP_BUCKET="true"
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        POSITIONAL+=("$1")
        shift
      done
      ;;
    -*)
      echo "[ERROR] Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

if [[ "${#POSITIONAL[@]}" -ge 1 && -z "${PROJECT_ID}" ]]; then
  PROJECT_ID="${POSITIONAL[0]}"
fi
if [[ "${#POSITIONAL[@]}" -ge 2 ]]; then
  REGION="${POSITIONAL[1]}"
fi

if [[ -z "${PROJECT_ID}" ]]; then
  echo "[ERROR] project_id is required. Pass --project <PROJECT_ID> or positional <project_id>." >&2
  usage >&2
  exit 1
fi

if [[ ! "${PREFIX}" =~ ^[a-z][a-z0-9-]{1,16}[a-z0-9]$ ]]; then
  echo "[ERROR] Invalid --prefix '${PREFIX}'. Must match ^[a-z][a-z0-9-]{1,16}[a-z0-9]$." >&2
  exit 1
fi

if [[ -z "${INSTANCE}" ]]; then
  INSTANCE="${PREFIX}-pg-main"
fi

if [[ ! -d "${MIGRATIONS_DIR}" ]]; then
  echo "[ERROR] Migrations directory not found: ${MIGRATIONS_DIR}" >&2
  exit 1
fi

PROJECT_NUM="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)' | tr -d '\r')"
if [[ -z "${PROJECT_NUM}" ]]; then
  echo "[ERROR] Could not resolve project number for '${PROJECT_ID}'." >&2
  exit 1
fi

BUCKET="gs://${PREFIX}-db-migrations-${PROJECT_NUM}"

cleanup() {
  if [[ "${CLEANUP_BUCKET}" == "true" ]]; then
    echo "Cleaning up temporary migrations bucket ${BUCKET}..."
    gcloud storage rm --recursive "${BUCKET}" --project="${PROJECT_ID}" --quiet >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

if ! gcloud storage buckets describe "${BUCKET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud storage buckets create "${BUCKET}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --uniform-bucket-level-access \
    --public-access-prevention \
    --quiet
fi

SQL_SA="$(gcloud sql instances describe "${INSTANCE}" --project="${PROJECT_ID}" --format='value(serviceAccountEmailAddress)' | tr -d '\r')"
if [[ -z "${SQL_SA}" ]]; then
  echo "[ERROR] Could not describe Cloud SQL instance '${INSTANCE}' in project '${PROJECT_ID}'." >&2
  exit 1
fi

gcloud storage buckets add-iam-policy-binding "${BUCKET}" \
  --member="serviceAccount:${SQL_SA}" \
  --role="roles/storage.objectViewer" \
  --quiet >/dev/null

shopt -s nullglob
MIGRATION_FILES=("${MIGRATIONS_DIR}"/V*.sql)
shopt -u nullglob

if [[ "${#MIGRATION_FILES[@]}" -eq 0 ]]; then
  echo "[ERROR] No V*.sql migration files found in ${MIGRATIONS_DIR}." >&2
  exit 1
fi

while IFS= read -r migration; do
  [[ -z "${migration}" ]] && continue
  name="$(basename "${migration}")"
  echo "Applying ${name} to ${INSTANCE}/${DATABASE}..."
  gcloud storage cp "${migration}" "${BUCKET}/${name}" --project="${PROJECT_ID}" --quiet >/dev/null
  # gcloud can exit 0 even when PostgreSQL reports an error, so inspect the output.
  output="$(gcloud sql import sql "${INSTANCE}" "${BUCKET}/${name}" \
    --project="${PROJECT_ID}" --database="${DATABASE}" --user=postgres --quiet 2>&1)" || true
  if grep -q "ERROR" <<<"${output}"; then
    echo "${output}" >&2
    echo "[ERROR] Migration ${name} failed; the transaction was rolled back. Stopping." >&2
    exit 1
  fi
done < <(printf '%s\n' "${MIGRATION_FILES[@]}" | sort)

echo "[PASS] All migrations applied to ${INSTANCE}/${DATABASE}."
