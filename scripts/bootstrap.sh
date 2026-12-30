#!/usr/bin/env bash
# ==============================================================================
# scripts/bootstrap.sh -- Cymbal Health Initial GCP Bootstrap (Zero Local Docker)
#
# Solves the Terraform chicken-and-egg problem before first `terraform apply`:
#   1. Enables bootstrap APIs (serviceusage, cloudresourcemanager, iam, storage,
#      artifactregistry, cloudbuild).
#   2. Creates UBLA + PAP + versioned GCS Terraform state bucket:
#      gs://<prefix>-tfstate-<project_number>
#   3. Creates <prefix>-cicd-sa and Artifact Registry Docker repo <prefix>-repo.
#   4. Builds and pushes initial container images remotely via Cloud Build
#      (web-portal + clinical-agent, plus optional backlog-mcp).
#      In side_by_side mode, v1 and v3 are exported via git archive and built
#      in two parallel Cloud Build jobs without cross-contaminating code.
# ==============================================================================

set -euo pipefail
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROJECT_ID="${GCP_PROJECT_ID:-}"
REGION="${GCP_REGION:-us-central1}"
PREFIX="${RESOURCE_PREFIX:-cymbal-health}"
DEPLOY_MODE="v3"
INCLUDE_MCP="false"
SKIP_BUILD="false"
STATE_PREFIX="terraform/state/cymbal-health"

usage() {
  cat << 'EOF'
Usage: scripts/bootstrap.sh --project <PROJECT_ID> [OPTIONS]

Bootstrap remote Terraform state, CI/CD service account, Artifact Registry
Docker repository, and initial container images via Google Cloud Build
(requires zero local Docker).

Options:
  --project <PROJECT_ID>        Target GCP project ID (or set GCP_PROJECT_ID)
  --region <REGION>             Target GCP region (default: us-central1)
  --prefix <PREFIX>             Resource naming prefix (default: cymbal-health)
  --deploy-mode <MODE>          Initial images to build: v3 | v1 | side_by_side (default: v3)
                                In side_by_side mode, v1 and v3 are exported from their Git
                                branches via git archive and built in parallel.
  --include-mcp                 Also build and push <prefix>-backlog-mcp:v1.0
  --skip-build                  Skip Cloud Build initial image build/push
  --state-prefix <PATH>         GCS backend state prefix (default: terraform/state/cymbal-health)
  --help, -h                    Show this help message

Examples:
  scripts/bootstrap.sh --project my-gcp-project
  scripts/bootstrap.sh --project my-gcp-project --deploy-mode side_by_side --include-mcp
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
    --deploy-mode)
      DEPLOY_MODE="${2:?--deploy-mode requires a value}"
      shift 2
      ;;
    --include-mcp)
      INCLUDE_MCP="true"
      shift
      ;;
    --skip-build)
      SKIP_BUILD="true"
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

if [[ ! "${PREFIX}" =~ ^[a-z][a-z0-9-]{1,16}[a-z0-9]$ ]]; then
  echo "[ERROR] Invalid --prefix '${PREFIX}'. Must match ^[a-z][a-z0-9-]{1,16}[a-z0-9]$." >&2
  exit 1
fi

case "${DEPLOY_MODE}" in
  v3|v1|side_by_side) ;;
  *)
    echo "[ERROR] Invalid --deploy-mode '${DEPLOY_MODE}'. Allowed: v3 | v1 | side_by_side." >&2
    exit 1
    ;;
esac

if [[ "${DEPLOY_MODE}" == "v1" && "${INCLUDE_MCP}" == "true" ]]; then
  echo "[ERROR] --include-mcp is only supported with --deploy-mode v3 or side_by_side." >&2
  exit 1
fi

if ! command -v gcloud >/dev/null 2>&1; then
  echo "[ERROR] gcloud CLI is required." >&2
  exit 1
fi

PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)' | tr -d '\r')"
if [[ -z "${PROJECT_NUMBER}" ]]; then
  echo "[ERROR] Could not resolve project number for '${PROJECT_ID}'." >&2
  exit 1
fi

STATE_BUCKET="${PREFIX}-tfstate-${PROJECT_NUMBER}"
AR_REPO="${PREFIX}-repo"
CICD_SA_NAME="${PREFIX}-cicd-sa"
CICD_SA_EMAIL="${CICD_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
AR_BASE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}"

TMP_V1_DIR=""
TMP_V3_DIR=""
TMP_CB_V1_CONFIG=""
TMP_CB_V3_CONFIG=""
TMP_CB_V1_LOG=""
TMP_CB_V3_LOG=""

cleanup() {
  local path=""
  for path in \
    "${TMP_CB_V1_CONFIG}" \
    "${TMP_CB_V3_CONFIG}" \
    "${TMP_CB_V1_LOG}" \
    "${TMP_CB_V3_LOG}"; do
    if [[ -n "${path}" && -f "${path}" ]]; then
      rm -f "${path}"
    fi
  done
  for path in "${TMP_V1_DIR}" "${TMP_V3_DIR}"; do
    if [[ -n "${path}" && -d "${path}" ]]; then
      rm -rf "${path}"
    fi
  done
}
trap cleanup EXIT

is_git_repo() {
  command -v git >/dev/null 2>&1 \
    && git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1
}

resolve_branch_ref_local_or_remote() {
  local branch="$1"
  if git -C "${REPO_ROOT}" rev-parse --verify --quiet "refs/heads/${branch}" >/dev/null; then
    printf '%s' "refs/heads/${branch}"
    return 0
  fi
  if git -C "${REPO_ROOT}" rev-parse --verify --quiet "refs/remotes/origin/${branch}" >/dev/null; then
    printf '%s' "refs/remotes/origin/${branch}"
    return 0
  fi
  return 1
}

resolve_branch_ref() {
  local branch="$1"
  local ref=""
  if ref="$(resolve_branch_ref_local_or_remote "${branch}")"; then
    printf '%s' "${ref}"
    return 0
  fi
  if git -C "${REPO_ROOT}" remote get-url origin >/dev/null 2>&1; then
    echo "  Fetching branch '${branch}' from origin..." >&2
    git -C "${REPO_ROOT}" fetch origin "${branch}" >&2 || true
    if ref="$(resolve_branch_ref_local_or_remote "${branch}")"; then
      printf '%s' "${ref}"
      return 0
    fi
  fi
  return 1
}

export_branch_archive() {
  local ref="$1"
  local dest_dir="$2"
  local label="$3"
  local short_sha=""
  if ! command -v tar >/dev/null 2>&1; then
    echo "[ERROR] tar CLI is required to export git archive for ${label}." >&2
    return 1
  fi
  short_sha="$(git -C "${REPO_ROOT}" rev-parse --short "${ref}")"
  echo "  Exporting ${label} (${ref} @ ${short_sha}) via git archive -> ${dest_dir}"
  git -C "${REPO_ROOT}" archive --format=tar "${ref}" | tar -xf - -C "${dest_dir}"
  if [[ ! -f "${dest_dir}/Dockerfile" ]]; then
    echo "[ERROR] Exported ${label} archive (${ref}) is missing Dockerfile." >&2
    return 1
  fi
}

write_v1_cb_config() {
  local cfg_path="$1"
  local v1_img="${AR_BASE}/${PREFIX}-web-portal-v1:v1"
  {
    echo "options:"
    echo "  logging: CLOUD_LOGGING_ONLY"
    echo "  machineType: \"E2_HIGHCPU_8\""
    echo "steps:"
    echo "  - id: \"build-portal-v1\""
    echo "    name: \"gcr.io/cloud-builders/docker\""
    echo "    args:"
    echo "      - \"build\""
    echo "      - \"--tag=${v1_img}\""
    echo "      - \".\""
    echo "images:"
    echo "  - \"${v1_img}\""
    echo "timeout: \"900s\""
  } > "${cfg_path}"
}

write_v3_cb_config() {
  local cfg_path="$1"
  local portal_v3_img="${AR_BASE}/${PREFIX}-web-portal-v3:v3"
  local agent_v3_img="${AR_BASE}/${PREFIX}-clinical-agent-v3:v3"
  local mcp_img="${AR_BASE}/${PREFIX}-backlog-mcp:v1.0"
  {
    echo "options:"
    echo "  logging: CLOUD_LOGGING_ONLY"
    echo "  machineType: \"E2_HIGHCPU_8\""
    echo "steps:"
    echo "  - id: \"build-portal-and-agent-v3\""
    echo "    name: \"gcr.io/cloud-builders/docker\""
    echo "    args:"
    echo "      - \"build\""
    echo "      - \"--tag=${portal_v3_img}\""
    echo "      - \"--tag=${agent_v3_img}\""
    echo "      - \".\""

    if [[ "${INCLUDE_MCP}" == "true" ]]; then
      echo "  - id: \"build-backlog-mcp\""
      echo "    name: \"gcr.io/cloud-builders/docker\""
      echo "    waitFor: [\"-\"]"
      echo "    args:"
      echo "      - \"build\""
      echo "      - \"--file=mcp_backlog_server/Dockerfile\""
      echo "      - \"--tag=${mcp_img}\""
      echo "      - \".\""
    fi

    echo "images:"
    echo "  - \"${portal_v3_img}\""
    echo "  - \"${agent_v3_img}\""
    if [[ "${INCLUDE_MCP}" == "true" ]]; then
      echo "  - \"${mcp_img}\""
    fi
    echo "timeout: \"900s\""
  } > "${cfg_path}"
}

echo "================================================================================"
echo "Cymbal Health Bootstrap"
echo "  Project        : ${PROJECT_ID} (${PROJECT_NUMBER})"
echo "  Region         : ${REGION}"
echo "  Prefix         : ${PREFIX}"
echo "  Deploy Mode    : ${DEPLOY_MODE} (include_mcp=${INCLUDE_MCP})"
echo "  State Bucket   : gs://${STATE_BUCKET}"
echo "  AR Repository  : ${AR_BASE}"
echo "  CI/CD SA       : ${CICD_SA_EMAIL}"
echo "================================================================================"

echo "[1/4] Enabling bootstrap GCP APIs..."
gcloud services enable \
  serviceusage.googleapis.com \
  cloudresourcemanager.googleapis.com \
  iam.googleapis.com \
  storage.googleapis.com \
  artifactregistry.googleapis.com \
  cloudbuild.googleapis.com \
  --project="${PROJECT_ID}" \
  --quiet

echo "[2/4] Ensuring private Terraform state bucket gs://${STATE_BUCKET} (UBLA + PAP + Versioning)..."
if ! gcloud storage buckets describe "gs://${STATE_BUCKET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud storage buckets create "gs://${STATE_BUCKET}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --uniform-bucket-level-access \
    --public-access-prevention \
    --quiet
else
  echo "  Bucket gs://${STATE_BUCKET} already exists; verifying UBLA + PAP."
  gcloud storage buckets update "gs://${STATE_BUCKET}" \
    --project="${PROJECT_ID}" \
    --uniform-bucket-level-access \
    --public-access-prevention \
    --quiet >/dev/null
fi
gcloud storage buckets update "gs://${STATE_BUCKET}" \
  --project="${PROJECT_ID}" \
  --versioning \
  --quiet >/dev/null

echo "[3/4] Ensuring ${CICD_SA_NAME} and Artifact Registry Docker repository ${AR_REPO}..."
SA_CREATED="false"
if ! gcloud iam service-accounts describe "${CICD_SA_EMAIL}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam service-accounts create "${CICD_SA_NAME}" \
    --project="${PROJECT_ID}" \
    --display-name="Cymbal Health CI/CD Builder (${PREFIX})" \
    --quiet
  SA_CREATED="true"
else
  echo "  Service Account ${CICD_SA_EMAIL} already exists."
fi

if ! gcloud artifacts repositories describe "${AR_REPO}" \
  --project="${PROJECT_ID}" --location="${REGION}" >/dev/null 2>&1; then
  gcloud artifacts repositories create "${AR_REPO}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --repository-format=docker \
    --description="Cymbal Health container images (${PREFIX})" \
    --quiet
else
  echo "  Artifact Registry repository ${AR_REPO} already exists."
fi

# Minimal least-privilege permissions for remote Cloud Build image build & push
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${CICD_SA_EMAIL}" \
  --role="roles/logging.logWriter" \
  --condition=None \
  --quiet >/dev/null

gcloud artifacts repositories add-iam-policy-binding "${AR_REPO}" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --member="serviceAccount:${CICD_SA_EMAIL}" \
  --role="roles/artifactregistry.writer" \
  --quiet >/dev/null

gcloud storage buckets add-iam-policy-binding "gs://${STATE_BUCKET}" \
  --member="serviceAccount:${CICD_SA_EMAIL}" \
  --role="roles/storage.objectAdmin" \
  --quiet >/dev/null

if [[ "${SA_CREATED}" == "true" ]]; then
  echo "  Waiting 15s for newly created Service Account IAM propagation..."
  sleep 15
fi

if [[ "${SKIP_BUILD}" == "true" ]]; then
  echo "[4/4] Skipping initial Cloud Build image build (--skip-build)."
else
  echo "[4/4] Building and pushing initial container images remotely via Cloud Build..."

  case "${DEPLOY_MODE}" in
    side_by_side)
      if ! is_git_repo; then
        echo "[ERROR] --deploy-mode side_by_side requires a Git checkout with v1 and v3 branches (or origin remote)." >&2
        exit 1
      fi

      V1_REF="$(resolve_branch_ref_local_or_remote "v1" || true)"
      V3_REF="$(resolve_branch_ref_local_or_remote "v3" || true)"
      if [[ -z "${V1_REF}" || -z "${V3_REF}" ]]; then
        if git -C "${REPO_ROOT}" remote get-url origin >/dev/null 2>&1; then
          echo "  Fetching v1 and v3 branches from origin..."
          git -C "${REPO_ROOT}" fetch origin v1 v3 || true
          [[ -z "${V1_REF}" ]] && V1_REF="$(resolve_branch_ref_local_or_remote "v1" || true)"
          [[ -z "${V3_REF}" ]] && V3_REF="$(resolve_branch_ref_local_or_remote "v3" || true)"
        fi
      fi

      if [[ -z "${V1_REF}" ]]; then
        echo "[ERROR] Could not resolve Git ref for branch 'v1' (checked v1 and origin/v1)." >&2
        exit 1
      fi
      if [[ -z "${V3_REF}" ]]; then
        echo "[ERROR] Could not resolve Git ref for branch 'v3' (checked v3 and origin/v3)." >&2
        exit 1
      fi

      TMP_V1_DIR="$(mktemp -d /tmp/cymbal-bootstrap-v1.XXXXXX)"
      TMP_V3_DIR="$(mktemp -d /tmp/cymbal-bootstrap-v3.XXXXXX)"
      export_branch_archive "${V1_REF}" "${TMP_V1_DIR}" "v1"
      export_branch_archive "${V3_REF}" "${TMP_V3_DIR}" "v3"

      if [[ "${INCLUDE_MCP}" == "true" && ! -f "${TMP_V3_DIR}/mcp_backlog_server/Dockerfile" ]]; then
        echo "[ERROR] --include-mcp requested, but mcp_backlog_server/Dockerfile is missing from ${V3_REF}." >&2
        exit 1
      fi

      TMP_CB_V1_CONFIG="$(mktemp /tmp/cymbal-bootstrap-cb-v1.XXXXXX.yaml)"
      TMP_CB_V3_CONFIG="$(mktemp /tmp/cymbal-bootstrap-cb-v3.XXXXXX.yaml)"
      TMP_CB_V1_LOG="$(mktemp /tmp/cymbal-bootstrap-cb-v1.XXXXXX.log)"
      TMP_CB_V3_LOG="$(mktemp /tmp/cymbal-bootstrap-cb-v3.XXXXXX.log)"

      write_v1_cb_config "${TMP_CB_V1_CONFIG}"
      write_v3_cb_config "${TMP_CB_V3_CONFIG}"

      echo "  Submitting two parallel Cloud Build jobs:"
      echo "    Job A (v1) : ${AR_BASE}/${PREFIX}-web-portal-v1:v1"
      if [[ "${INCLUDE_MCP}" == "true" ]]; then
        echo "    Job B (v3) : ${AR_BASE}/${PREFIX}-web-portal-v3:v3, ${AR_BASE}/${PREFIX}-clinical-agent-v3:v3, ${AR_BASE}/${PREFIX}-backlog-mcp:v1.0"
      else
        echo "    Job B (v3) : ${AR_BASE}/${PREFIX}-web-portal-v3:v3, ${AR_BASE}/${PREFIX}-clinical-agent-v3:v3"
      fi

      gcloud builds submit "${TMP_V1_DIR}" \
        --project="${PROJECT_ID}" \
        --region="${REGION}" \
        --config="${TMP_CB_V1_CONFIG}" \
        --service-account="projects/${PROJECT_ID}/serviceAccounts/${CICD_SA_EMAIL}" \
        --gcs-source-staging-dir="gs://${STATE_BUCKET}/cloudbuild-source/v1" \
        --quiet >"${TMP_CB_V1_LOG}" 2>&1 &
      PID_V1=$!

      gcloud builds submit "${TMP_V3_DIR}" \
        --project="${PROJECT_ID}" \
        --region="${REGION}" \
        --config="${TMP_CB_V3_CONFIG}" \
        --service-account="projects/${PROJECT_ID}/serviceAccounts/${CICD_SA_EMAIL}" \
        --gcs-source-staging-dir="gs://${STATE_BUCKET}/cloudbuild-source/v3" \
        --quiet >"${TMP_CB_V3_LOG}" 2>&1 &
      PID_V3=$!

      RC_V1=0
      RC_V3=0
      wait "${PID_V1}" || RC_V1=$?
      wait "${PID_V3}" || RC_V3=$?

      if [[ "${RC_V1}" -eq 0 ]]; then
        echo "  [PASS] Cloud Build Job A (v1) succeeded."
        tail -n 5 "${TMP_CB_V1_LOG}" | sed 's/^/    [v1] /'
      else
        echo "  [FAIL] Cloud Build Job A (v1) failed (exit code ${RC_V1}):" >&2
        sed 's/^/    [v1] /' "${TMP_CB_V1_LOG}" >&2
      fi

      if [[ "${RC_V3}" -eq 0 ]]; then
        echo "  [PASS] Cloud Build Job B (v3) succeeded."
        tail -n 5 "${TMP_CB_V3_LOG}" | sed 's/^/    [v3] /'
      else
        echo "  [FAIL] Cloud Build Job B (v3) failed (exit code ${RC_V3}):" >&2
        sed 's/^/    [v3] /' "${TMP_CB_V3_LOG}" >&2
      fi

      if [[ "${RC_V1}" -ne 0 || "${RC_V3}" -ne 0 ]]; then
        echo "[ERROR] Parallel side_by_side Cloud Build failed (v1_rc=${RC_V1}, v3_rc=${RC_V3})." >&2
        exit 1
      fi
      ;;

    v1)
      BUILD_SRC_DIR="${REPO_ROOT}"
      if is_git_repo; then
        CURRENT_BRANCH="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "UNKNOWN")"
        if [[ "${CURRENT_BRANCH}" != "v1" ]]; then
          echo "  [INFO] Current Git branch is '${CURRENT_BRANCH}', not 'v1'; exporting branch 'v1' via git archive instead of building the working tree."
          V1_REF="$(resolve_branch_ref "v1" || true)"
          if [[ -z "${V1_REF}" ]]; then
            echo "[ERROR] Could not resolve Git ref for branch 'v1' (checked v1 and origin/v1)." >&2
            exit 1
          fi
          TMP_V1_DIR="$(mktemp -d /tmp/cymbal-bootstrap-v1.XXXXXX)"
          export_branch_archive "${V1_REF}" "${TMP_V1_DIR}" "v1"
          BUILD_SRC_DIR="${TMP_V1_DIR}"
        else
          echo "  Building v1 image from current working tree (branch 'v1')."
        fi
      else
        echo "  [WARN] ${REPO_ROOT} is not a Git repository; building v1 image from working directory."
      fi

      TMP_CB_V1_CONFIG="$(mktemp /tmp/cymbal-bootstrap-cb-v1.XXXXXX.yaml)"
      write_v1_cb_config "${TMP_CB_V1_CONFIG}"

      gcloud builds submit "${BUILD_SRC_DIR}" \
        --project="${PROJECT_ID}" \
        --region="${REGION}" \
        --config="${TMP_CB_V1_CONFIG}" \
        --service-account="projects/${PROJECT_ID}/serviceAccounts/${CICD_SA_EMAIL}" \
        --gcs-source-staging-dir="gs://${STATE_BUCKET}/cloudbuild-source/v1" \
        --quiet
      ;;

    v3)
      BUILD_SRC_DIR="${REPO_ROOT}"
      if is_git_repo; then
        CURRENT_BRANCH="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "UNKNOWN")"
        if [[ "${CURRENT_BRANCH}" != "v3" ]]; then
          echo "  [INFO] Current Git branch is '${CURRENT_BRANCH}', not 'v3'; exporting branch 'v3' via git archive instead of building the working tree."
          V3_REF="$(resolve_branch_ref "v3" || true)"
          if [[ -z "${V3_REF}" ]]; then
            echo "[ERROR] Could not resolve Git ref for branch 'v3' (checked v3 and origin/v3)." >&2
            exit 1
          fi
          TMP_V3_DIR="$(mktemp -d /tmp/cymbal-bootstrap-v3.XXXXXX)"
          export_branch_archive "${V3_REF}" "${TMP_V3_DIR}" "v3"
          BUILD_SRC_DIR="${TMP_V3_DIR}"
        else
          echo "  Building v3 images from current working tree (branch 'v3')."
        fi
      else
        echo "  [WARN] ${REPO_ROOT} is not a Git repository; building v3 images from working directory."
      fi

      if [[ "${INCLUDE_MCP}" == "true" && ! -f "${BUILD_SRC_DIR}/mcp_backlog_server/Dockerfile" ]]; then
        echo "[ERROR] --include-mcp requested, but mcp_backlog_server/Dockerfile is missing from ${BUILD_SRC_DIR}." >&2
        exit 1
      fi

      TMP_CB_V3_CONFIG="$(mktemp /tmp/cymbal-bootstrap-cb-v3.XXXXXX.yaml)"
      write_v3_cb_config "${TMP_CB_V3_CONFIG}"

      gcloud builds submit "${BUILD_SRC_DIR}" \
        --project="${PROJECT_ID}" \
        --region="${REGION}" \
        --config="${TMP_CB_V3_CONFIG}" \
        --service-account="projects/${PROJECT_ID}/serviceAccounts/${CICD_SA_EMAIL}" \
        --gcs-source-staging-dir="gs://${STATE_BUCKET}/cloudbuild-source/v3" \
        --quiet
      ;;
  esac
fi

echo "================================================================================"
echo "[PASS] Bootstrap complete for ${PROJECT_ID} (${PROJECT_NUMBER})."
echo ""
echo "Next steps:"
echo "  1. Create your tfvars file from terraform/terraform.tfvars.example:"
echo "     cp terraform/terraform.tfvars.example terraform/terraform.tfvars"
echo ""
echo "  2. Initialize Terraform with the remote GCS state backend:"
echo "     terraform -chdir=terraform init -backend-config=\"bucket=${STATE_BUCKET}\" -backend-config=\"prefix=${STATE_PREFIX}\""
echo ""
echo "  3. Or run the full init/import/plan/apply wrapper directly:"
echo "     scripts/deploy.sh --project ${PROJECT_ID} --region ${REGION} --prefix ${PREFIX} --var-file terraform/terraform.tfvars"
echo "================================================================================"
