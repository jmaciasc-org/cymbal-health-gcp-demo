#!/usr/bin/env bash
# ==============================================================================
# scripts/deploy.sh -- Cymbal Health Terraform Init, Plan, and Apply Wrapper
#
# Runs remote-state Terraform against gs://<prefix>-tfstate-<project_number>,
# imports bootstrap-created cicd_sa and Artifact Registry repo if absent from
# state, shows the plan, confirms interactively (unless --auto-approve), and
# prints key deployment outputs.
# ==============================================================================

set -euo pipefail
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TF_DIR="${REPO_ROOT}/terraform"

PROJECT_ID="${GCP_PROJECT_ID:-}"
REGION=""
PREFIX=""
REGION_EXPLICIT="false"
PREFIX_EXPLICIT="false"
VAR_FILE=""
AUTO_APPROVE="false"
PLAN_ONLY="false"
STATE_PREFIX="terraform/state/cymbal-health"

usage() {
  cat << 'EOF'
Usage: scripts/deploy.sh --project <PROJECT_ID> [OPTIONS]

Initialize remote Terraform state, validate configuration, plan changes, and
apply Cymbal Health infrastructure.

Options:
  --project <PROJECT_ID>   Target GCP project ID (or set GCP_PROJECT_ID)
  --region <REGION>        Target GCP region (default: us-central1)
  --prefix <PREFIX>        Resource naming prefix (default: cymbal-health)
  --var-file <PATH>        Terraform .tfvars file (default: terraform/terraform.tfvars if present)
  --auto-approve           Apply without interactive confirmation prompt
  --plan-only              Run init, validate, and plan only (do not apply)
  --state-prefix <PATH>    GCS backend state prefix (default: terraform/state/cymbal-health)
  --help, -h               Show this help message

Examples:
  scripts/deploy.sh --project my-gcp-project --var-file terraform/terraform.tfvars
  scripts/deploy.sh --project my-gcp-project --plan-only
  scripts/deploy.sh --project my-gcp-project --var-file terraform/terraform.tfvars --auto-approve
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
      REGION_EXPLICIT="true"
      shift 2
      ;;
    --prefix)
      PREFIX="${2:?--prefix requires a value}"
      PREFIX_EXPLICIT="true"
      shift 2
      ;;
    --var-file)
      VAR_FILE="${2:?--var-file requires a value}"
      shift 2
      ;;
    --auto-approve)
      AUTO_APPROVE="true"
      shift
      ;;
    --plan-only)
      PLAN_ONLY="true"
      shift
      ;;
    --state-prefix)
      STATE_PREFIX="${2:?--state-prefix requires a value}"
      shift 2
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

for cmd in gcloud terraform; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "[ERROR] Required CLI '${cmd}' not found in PATH." >&2
    exit 1
  fi
done

if [[ -z "${VAR_FILE}" && -f "${TF_DIR}/terraform.tfvars" ]]; then
  VAR_FILE="${TF_DIR}/terraform.tfvars"
fi

if [[ -n "${VAR_FILE}" ]]; then
  if [[ ! -f "${VAR_FILE}" ]]; then
    echo "[ERROR] Var file not found: ${VAR_FILE}" >&2
    exit 1
  fi
  VAR_FILE="$(cd "$(dirname "${VAR_FILE}")" && pwd)/$(basename "${VAR_FILE}")"
fi

read_tfvar_string() {
  local file="$1"
  local key="$2"
  awk -v key="${key}" '
    /^[[:space:]]*(#|\/\/)/ { next }
    {
      line = $0
      sub(/[[:space:]]*(#|\/\/).*$/, "", line)
      if (match(line, "^[[:space:]]*" key "[[:space:]]*=[[:space:]]*\"([^\"]*)\"[[:space:]]*$")) {
        val = line
        sub("^[[:space:]]*" key "[[:space:]]*=[[:space:]]*\"", "", val)
        sub("\"[[:space:]]*$", "", val)
        print val
        exit
      }
    }
  ' "${file}"
}

PASS_REGION_VAR="false"
PASS_PREFIX_VAR="false"

if [[ "${REGION_EXPLICIT}" == "true" ]]; then
  PASS_REGION_VAR="true"
else
  TFVAR_REGION=""
  if [[ -n "${VAR_FILE}" ]]; then
    TFVAR_REGION="$(read_tfvar_string "${VAR_FILE}" "region")"
  fi
  if [[ -n "${TFVAR_REGION}" ]]; then
    REGION="${TFVAR_REGION}"
  elif [[ -n "${GCP_REGION:-}" ]]; then
    REGION="${GCP_REGION}"
    PASS_REGION_VAR="true"
  else
    REGION="us-central1"
  fi
fi

if [[ "${PREFIX_EXPLICIT}" == "true" ]]; then
  PASS_PREFIX_VAR="true"
else
  TFVAR_PREFIX=""
  if [[ -n "${VAR_FILE}" ]]; then
    TFVAR_PREFIX="$(read_tfvar_string "${VAR_FILE}" "resource_prefix")"
  fi
  if [[ -n "${TFVAR_PREFIX}" ]]; then
    PREFIX="${TFVAR_PREFIX}"
  elif [[ -n "${RESOURCE_PREFIX:-}" ]]; then
    PREFIX="${RESOURCE_PREFIX}"
    PASS_PREFIX_VAR="true"
  else
    PREFIX="cymbal-health"
  fi
fi

if [[ ! "${PREFIX}" =~ ^[a-z][a-z0-9-]{1,16}[a-z0-9]$ ]]; then
  echo "[ERROR] Invalid resource prefix '${PREFIX}'. Must match ^[a-z][a-z0-9-]{1,16}[a-z0-9]$." >&2
  exit 1
fi

PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)' | tr -d '\r')"
if [[ -z "${PROJECT_NUMBER}" ]]; then
  echo "[ERROR] Could not resolve project number for '${PROJECT_ID}'." >&2
  exit 1
fi

STATE_BUCKET="${PREFIX}-tfstate-${PROJECT_NUMBER}"
if ! gcloud storage buckets describe "gs://${STATE_BUCKET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  echo "[ERROR] Remote state bucket gs://${STATE_BUCKET} does not exist." >&2
  echo "        Run scripts/bootstrap.sh --project ${PROJECT_ID} --region ${REGION} --prefix ${PREFIX} first." >&2
  exit 1
fi

PLAN_FILE="$(mktemp /tmp/cymbal-tfplan.XXXXXX)"
cleanup() {
  rm -f "${PLAN_FILE}"
}
trap cleanup EXIT

declare -a TF_VAR_ARGS=()
if [[ -n "${VAR_FILE}" ]]; then
  TF_VAR_ARGS+=("-var-file=${VAR_FILE}")
fi
TF_VAR_ARGS+=("-var=project_id=${PROJECT_ID}")
if [[ "${PASS_REGION_VAR}" == "true" ]]; then
  TF_VAR_ARGS+=("-var=region=${REGION}")
fi
if [[ "${PASS_PREFIX_VAR}" == "true" ]]; then
  TF_VAR_ARGS+=("-var=resource_prefix=${PREFIX}")
fi

echo "================================================================================"
echo "Cymbal Health Terraform Deploy"
echo "  Project      : ${PROJECT_ID} (${PROJECT_NUMBER})"
echo "  Region       : ${REGION}"
echo "  Prefix       : ${PREFIX}"
echo "  State Bucket : gs://${STATE_BUCKET}/${STATE_PREFIX}"
echo "  Var File     : ${VAR_FILE:-<none>}"
echo "================================================================================"

echo "[1/4] Initializing Terraform remote GCS backend..."
terraform -chdir="${TF_DIR}" init \
  -input=false \
  -reconfigure \
  -backend-config="bucket=${STATE_BUCKET}" \
  -backend-config="prefix=${STATE_PREFIX}"

echo "[2/4] Validating Terraform configuration..."
terraform -chdir="${TF_DIR}" validate

# Import bootstrap-created Service Account & Artifact Registry repository if absent from state
CICD_SA_EMAIL="${PREFIX}-cicd-sa@${PROJECT_ID}.iam.gserviceaccount.com"
if ! terraform -chdir="${TF_DIR}" state show google_service_account.cicd_sa >/dev/null 2>&1; then
  if gcloud iam service-accounts describe "${CICD_SA_EMAIL}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    echo "  Importing bootstrap-created Service Account google_service_account.cicd_sa..."
    terraform -chdir="${TF_DIR}" import -input=false "${TF_VAR_ARGS[@]}" \
      google_service_account.cicd_sa \
      "projects/${PROJECT_ID}/serviceAccounts/${CICD_SA_EMAIL}"
  fi
fi

if ! terraform -chdir="${TF_DIR}" state show google_artifact_registry_repository.repo >/dev/null 2>&1; then
  if gcloud artifacts repositories describe "${PREFIX}-repo" \
    --project="${PROJECT_ID}" --location="${REGION}" >/dev/null 2>&1; then
    echo "  Importing bootstrap-created Artifact Registry google_artifact_registry_repository.repo..."
    terraform -chdir="${TF_DIR}" import -input=false "${TF_VAR_ARGS[@]}" \
      google_artifact_registry_repository.repo \
      "projects/${PROJECT_ID}/locations/${REGION}/repositories/${PREFIX}-repo"
  fi
fi

echo "[3/4] Running Terraform plan..."
terraform -chdir="${TF_DIR}" plan \
  -input=false \
  "${TF_VAR_ARGS[@]}" \
  -out="${PLAN_FILE}"

if [[ "${PLAN_ONLY}" == "true" ]]; then
  echo "[PASS] Plan complete (--plan-only specified; no changes applied)."
  exit 0
fi

if [[ "${AUTO_APPROVE}" != "true" ]]; then
  echo ""
  read -r -p "Type 'yes' to apply this Terraform plan to project '${PROJECT_ID}': " CONFIRM
  if [[ "${CONFIRM}" != "yes" ]]; then
    echo "[ABORTED] Terraform apply cancelled by user."
    exit 1
  fi
fi

echo "[4/4] Applying Terraform plan..."
terraform -chdir="${TF_DIR}" apply -input=false "${PLAN_FILE}"

echo ""
echo "================================================================================"
echo "Cymbal Health Deployment Outputs"
echo "================================================================================"
terraform -chdir="${TF_DIR}" output
echo "================================================================================"
echo "Next steps:"
echo "  1. Seed Cloud SQL migrations, 7 sample PDFs, and clinical RAG protocols:"
echo "     scripts/seed_data.sh --project ${PROJECT_ID} --region ${REGION} --prefix ${PREFIX}"
echo "  2. Verify live security controls and health probes:"
echo "     scripts/verify.sh --project ${PROJECT_ID} --region ${REGION} --prefix ${PREFIX}"
echo "================================================================================"
