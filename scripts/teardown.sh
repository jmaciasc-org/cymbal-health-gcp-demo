#!/usr/bin/env bash
# ==============================================================================
# scripts/teardown.sh -- Prefix-Guarded Zero-Residue Cymbal Health Teardown
#
# Destroys ONLY resources scoped to `<prefix>-*` (plus legacy trigger names
# `cymbal-pr-security-gate` and `cymbal-v1-merge-deploy` when prefix is
# `cymbal-health`).
#
# Execution stages:
#   1. Terraform destroy (when remote state bucket exists).
#   2. Dependency-ordered dynamic sweep of any remaining `<prefix>-*` resources
#      (global/regional LB, SSL policies, certs, WAF, NEGs, IPs, IAP dest groups,
#      Cloud Build triggers, Cloud Run, Discovery Engine, Model Armor, DLP,
#      Cloud SQL, VPC peering/PSA/firewalls/subnets/VPC, logging sink, Pub/Sub,
#      Artifact Registry repos incl. `<prefix>-tools`, GCS buckets incl.
#      `<prefix>-db-migrations-*`, Secret Manager, IAM Service Accounts).
#   3. Final zero-residue verification audit across all resource categories.
# ==============================================================================

set -euo pipefail
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TF_DIR="${REPO_ROOT}/terraform"

PROJECT_ID="${GCP_PROJECT_ID:-}"
CONFIRM_PROJECT=""
REGION=""
PREFIX=""
REGION_EXPLICIT="false"
PREFIX_EXPLICIT="false"
DISCOVERY_LOCATION="global"
VAR_FILE=""
STATE_PREFIX="terraform/state/cymbal-health"
DRY_RUN="false"
SKIP_TERRAFORM="false"

usage() {
  cat << 'EOF'
Usage: scripts/teardown.sh --project <PROJECT_ID> --confirm-project <PROJECT_ID> [OPTIONS]

Prefix-guarded zero-residue teardown for Cymbal Health resources.

Options:
  --project <PROJECT_ID>          Target GCP project ID (or set GCP_PROJECT_ID)
  --confirm-project <PROJECT_ID>  Must match --project to authorize live destruction
  --region <REGION>               Target GCP region (default: us-central1)
  --prefix <PREFIX>               Resource naming prefix (default: cymbal-health)
  --discovery-location <LOC>      Discovery Engine location (default: global)
  --var-file <PATH>               Optional Terraform .tfvars file for terraform destroy
  --state-prefix <PATH>           GCS backend state prefix (default: terraform/state/cymbal-health)
  --dry-run                       Preview teardown stages without mutating GCP
  --skip-terraform                Skip Stage 1 terraform destroy and run prefix sweep only
  --help, -h                      Show this help message

Examples:
  scripts/teardown.sh --project my-gcp-project --dry-run
  scripts/teardown.sh --project my-gcp-project --confirm-project my-gcp-project
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project)
      PROJECT_ID="${2:?--project requires a value}"
      shift 2
      ;;
    --confirm-project)
      CONFIRM_PROJECT="${2:?--confirm-project requires a value}"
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
    --discovery-location)
      DISCOVERY_LOCATION="${2:?--discovery-location requires a value}"
      shift 2
      ;;
    --var-file)
      VAR_FILE="${2:?--var-file requires a value}"
      shift 2
      ;;
    --state-prefix)
      STATE_PREFIX="${2:?--state-prefix requires a value}"
      shift 2
      ;;
    --dry-run|-n)
      DRY_RUN="true"
      shift
      ;;
    --skip-terraform)
      SKIP_TERRAFORM="true"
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

if [[ "${DRY_RUN}" == "false" && "${CONFIRM_PROJECT}" != "${PROJECT_ID}" ]]; then
  echo "[ERROR] Refusing live teardown without matching --confirm-project '${PROJECT_ID}'." >&2
  echo "        Pass --dry-run to preview safely, or pass --confirm-project ${PROJECT_ID}." >&2
  exit 1
fi

for cmd in gcloud curl; do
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

ALLOWED_PREFIX="${PREFIX}-"
STATE_BUCKET="${PREFIX}-tfstate-${PROJECT_NUMBER}"

log_info() {
  printf '[%s] [TEARDOWN] %s\n' "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" "$*"
}

# Strict prefix isolation guard: blocks deletion of any unrelated project resource.
assert_prefix() {
  local name="$1"
  if [[ "${name}" == ${ALLOWED_PREFIX}* ]]; then
    return 0
  fi
  if [[ "${PREFIX}" == "cymbal-health" && ( "${name}" == "cymbal-pr-security-gate" || "${name}" == "cymbal-v1-merge-deploy" ) ]]; then
    return 0
  fi
  echo "[FATAL] Prefix safety guard blocked operation on unrelated resource: '${name}'" >&2
  exit 2
}

delete_resource() {
  local kind="$1"
  local name="$2"
  shift 2
  assert_prefix "${name}"

  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "  [DRY-RUN] DELETE ${kind}: ${name} -> $*"
    return 0
  fi

  if "$@" >/dev/null 2>&1; then
    log_info "[DELETED] ${kind}: ${name}"
  else
    log_info "[ABSENT/SKIP] ${kind}: ${name}"
  fi
}

delete_with_retry() {
  local kind="$1"
  local name="$2"
  local check_cmd="$3"
  shift 3
  assert_prefix "${name}"

  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "  [DRY-RUN] DELETE (retry up to 6x15s) ${kind}: ${name} -> $*"
    return 0
  fi

  if ! eval "${check_cmd}" >/dev/null 2>&1; then
    log_info "[ABSENT/SKIP] ${kind}: ${name}"
    return 0
  fi

  local attempt=1
  local max_attempts=6
  while [[ "${attempt}" -le "${max_attempts}" ]]; do
    log_info "Deleting ${kind}: ${name} [attempt ${attempt}/${max_attempts}]..."
    if "$@" >/dev/null 2>&1; then
      log_info "[DELETED] ${kind}: ${name}"
      return 0
    fi
    if ! eval "${check_cmd}" >/dev/null 2>&1; then
      log_info "[DELETED] ${kind}: ${name}"
      return 0
    fi
    if [[ "${attempt}" -lt "${max_attempts}" ]]; then
      log_info "Waiting 15s for serverless Direct VPC Egress leases on ${name} to drain..."
      sleep 15
    fi
    attempt=$((attempt + 1))
  done
  log_info "[WARN] ${kind} ${name} still draining; Stage 3 audit will verify final status."
}

echo "================================================================================"
echo "Cymbal Health Prefix-Guarded Zero-Residue Teardown"
echo "  Project       : ${PROJECT_ID} (${PROJECT_NUMBER})"
echo "  Region        : ${REGION}"
echo "  Prefix Guard  : ${ALLOWED_PREFIX}*"
echo "  State Bucket  : gs://${STATE_BUCKET}"
echo "  Mode          : $( [[ "${DRY_RUN}" == "true" ]] && echo "DRY-RUN (0 GCP mutations)" || echo "LIVE DESTRUCTION" )"
echo "================================================================================"

# ------------------------------------------------------------------------------
# Stage 1: Terraform Destroy (when state bucket exists)
# ------------------------------------------------------------------------------
if [[ "${SKIP_TERRAFORM}" == "true" ]]; then
  log_info "Stage 1: Skipped (--skip-terraform)."
elif ! command -v terraform >/dev/null 2>&1; then
  log_info "Stage 1: terraform CLI not in PATH; proceeding directly to Stage 2 sweep."
elif ! gcloud storage buckets describe "gs://${STATE_BUCKET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  log_info "Stage 1: Remote state bucket gs://${STATE_BUCKET} not found; proceeding directly to Stage 2 sweep."
else
  declare -a TF_ARGS=()
  if [[ -n "${VAR_FILE}" ]]; then
    TF_ARGS+=("-var-file=${VAR_FILE}")
  fi
  TF_ARGS+=(
    "-var=project_id=${PROJECT_ID}"
    "-var=sql_deletion_protection=false"
    "-var=allow_demo_destroy=true"
  )
  if [[ "${PASS_REGION_VAR}" == "true" ]]; then
    TF_ARGS+=("-var=region=${REGION}")
  fi
  if [[ "${PASS_PREFIX_VAR}" == "true" ]]; then
    TF_ARGS+=("-var=resource_prefix=${PREFIX}")
  fi

  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "  [DRY-RUN] Stage 1: gcloud sql instances patch ${PREFIX}-pg-main --no-deletion-protection --project=${PROJECT_ID} --quiet"
    echo "  [DRY-RUN] Stage 1: terraform -chdir=${TF_DIR} init -reconfigure -backend-config=bucket=${STATE_BUCKET} -backend-config=prefix=${STATE_PREFIX}"
    echo "  [DRY-RUN] Stage 1: terraform -chdir=${TF_DIR} destroy -auto-approve ${TF_ARGS[*]}"
  else
    log_info "Stage 1: Disabling Cloud SQL deletion protection before terraform destroy..."
    if gcloud sql instances describe "${PREFIX}-pg-main" --project="${PROJECT_ID}" >/dev/null 2>&1; then
      gcloud sql instances patch "${PREFIX}-pg-main" \
        --no-deletion-protection --project="${PROJECT_ID}" --quiet >/dev/null 2>&1 || true
    fi

    log_info "Stage 1: Running terraform init and terraform destroy..."
    if terraform -chdir="${TF_DIR}" init -input=false -reconfigure \
      -backend-config="bucket=${STATE_BUCKET}" \
      -backend-config="prefix=${STATE_PREFIX}"; then
      terraform -chdir="${TF_DIR}" destroy -input=false -auto-approve "${TF_ARGS[@]}" || \
        log_info "[WARN] terraform destroy exited non-zero; continuing with Stage 2 sweep."
    else
      log_info "[WARN] terraform init failed; continuing with Stage 2 sweep."
    fi
  fi
fi

# ------------------------------------------------------------------------------
# Stage 2: Dynamic Dependency-Ordered Prefix Sweep
# ------------------------------------------------------------------------------
log_info "Stage 2: Sweeping any remaining ${ALLOWED_PREFIX}* resources in dependency order..."

# 2.1 Global & Regional Load Balancer Resources (incl. SSL Policies)
while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "GlobalForwardingRule" "${r}" \
    gcloud compute forwarding-rules delete "${r}" --global --project="${PROJECT_ID}" --quiet
done < <(gcloud compute forwarding-rules list --global --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "RegionalForwardingRule" "${r}" \
    gcloud compute forwarding-rules delete "${r}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute forwarding-rules list --regions="${REGION}" --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "GlobalTargetHttpsProxy" "${r}" \
    gcloud compute target-https-proxies delete "${r}" --global --project="${PROJECT_ID}" --quiet
done < <(gcloud compute target-https-proxies list --global --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "RegionalTargetHttpsProxy" "${r}" \
    gcloud compute target-https-proxies delete "${r}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute target-https-proxies list --regions="${REGION}" --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "GlobalTargetHttpProxy" "${r}" \
    gcloud compute target-http-proxies delete "${r}" --global --project="${PROJECT_ID}" --quiet
done < <(gcloud compute target-http-proxies list --global --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "RegionalTargetHttpProxy" "${r}" \
    gcloud compute target-http-proxies delete "${r}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute target-http-proxies list --regions="${REGION}" --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "GlobalUrlMap" "${r}" \
    gcloud compute url-maps delete "${r}" --global --project="${PROJECT_ID}" --quiet
done < <(gcloud compute url-maps list --global --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "RegionalUrlMap" "${r}" \
    gcloud compute url-maps delete "${r}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute url-maps list --regions="${REGION}" --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "SslPolicy" "${r}" \
    gcloud compute ssl-policies delete "${r}" --global --project="${PROJECT_ID}" --quiet
done < <(gcloud compute ssl-policies list --global --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "RegionalSslPolicy" "${r}" \
    gcloud compute ssl-policies delete "${r}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute ssl-policies list --regions="${REGION}" --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "GlobalSslCertificate" "${r}" \
    gcloud compute ssl-certificates delete "${r}" --global --project="${PROJECT_ID}" --quiet
done < <(gcloud compute ssl-certificates list --global --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "RegionalSslCertificate" "${r}" \
    gcloud compute ssl-certificates delete "${r}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute ssl-certificates list --regions="${REGION}" --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "GlobalBackendService" "${r}" \
    gcloud compute backend-services delete "${r}" --global --project="${PROJECT_ID}" --quiet
done < <(gcloud compute backend-services list --global --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "RegionalBackendService" "${r}" \
    gcloud compute backend-services delete "${r}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute backend-services list --regions="${REGION}" --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "CloudArmorPolicy" "${r}" \
    gcloud compute security-policies delete "${r}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute security-policies list --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "ServerlessNEG" "${r}" \
    gcloud compute network-endpoint-groups delete "${r}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute network-endpoint-groups list --regions="${REGION}" --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "GlobalExternalIP" "${r}" \
    gcloud compute addresses delete "${r}" --global --project="${PROJECT_ID}" --quiet
done < <(gcloud compute addresses list --global --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX} AND purpose!=VPC_PEERING" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "RegionalStaticIP" "${r}" \
    gcloud compute addresses delete "${r}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute addresses list --regions="${REGION}" --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  dg_name="${r##*/}"
  delete_resource "IapTcpDestGroup" "${dg_name}" \
    gcloud iap tcp dest-groups delete "${dg_name}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud iap tcp dest-groups list --region="${REGION}" --project="${PROJECT_ID}" \
  --format="value(name)" 2>/dev/null | grep -E "(^|/)${ALLOWED_PREFIX}" || true)

# 2.2 Cloud Build Triggers (regional + global, including legacy trigger names for cymbal-health)
for cb_loc in "${REGION}" "global"; do
  while IFS= read -r r; do
    [[ -z "${r}" ]] && continue
    delete_resource "CloudBuildTrigger(${cb_loc})" "${r}" \
      gcloud builds triggers delete "${r}" --region="${cb_loc}" --project="${PROJECT_ID}" --quiet
  done < <(gcloud builds triggers list --region="${cb_loc}" --project="${PROJECT_ID}" \
    --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

  if [[ "${PREFIX}" == "cymbal-health" ]]; then
    for legacy_trig in "cymbal-pr-security-gate" "cymbal-v1-merge-deploy"; do
      if gcloud builds triggers describe "${legacy_trig}" --region="${cb_loc}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
        delete_resource "CloudBuildTrigger(${cb_loc})" "${legacy_trig}" \
          gcloud builds triggers delete "${legacy_trig}" --region="${cb_loc}" --project="${PROJECT_ID}" --quiet
      fi
    done
  fi
done

# 2.3 Cloud Run Services
while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "CloudRunService" "${r}" \
    gcloud run services delete "${r}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud run services list --region="${REGION}" --project="${PROJECT_ID}" \
  --filter="metadata.name~^${ALLOWED_PREFIX}" --format="value(metadata.name)" 2>/dev/null || true)

# 2.4 Vertex AI Search (Discovery Engine), Model Armor & Cloud DLP
ACCESS_TOKEN="$(gcloud auth print-access-token 2>/dev/null || gcloud auth application-default print-access-token 2>/dev/null || true)"
if [[ -n "${ACCESS_TOKEN}" ]]; then
  DE_ENGINES="$(curl -fsSL \
    -H "Authorization: Bearer ${ACCESS_TOKEN}" \
    -H "X-Goog-User-Project: ${PROJECT_ID}" \
    "https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/${DISCOVERY_LOCATION}/collections/default_collection/engines" 2>/dev/null \
    | grep -oE "\"name\"[[:space:]]*:[[:space:]]*\"[^\"]+/engines/${ALLOWED_PREFIX}[a-z0-9_-]+\"" \
    | sed -E 's|.*/engines/([^"]+)"|\1|' | sort -u || true)"
  while IFS= read -r eng; do
    [[ -z "${eng}" ]] && continue
    assert_prefix "${eng}"
    if [[ "${DRY_RUN}" == "true" ]]; then
      echo "  [DRY-RUN] DELETE DiscoveryEngineSearchEngine: ${eng}"
    else
      curl -fsSL -X DELETE \
        -H "Authorization: Bearer ${ACCESS_TOKEN}" \
        -H "X-Goog-User-Project: ${PROJECT_ID}" \
        "https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/${DISCOVERY_LOCATION}/collections/default_collection/engines/${eng}" >/dev/null 2>&1 || true
      log_info "[DELETED] DiscoveryEngineSearchEngine: ${eng}"
      sleep 5
    fi
  done <<< "${DE_ENGINES}"

  DE_STORES="$(curl -fsSL \
    -H "Authorization: Bearer ${ACCESS_TOKEN}" \
    -H "X-Goog-User-Project: ${PROJECT_ID}" \
    "https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/${DISCOVERY_LOCATION}/collections/default_collection/dataStores" 2>/dev/null \
    | grep -oE "\"name\"[[:space:]]*:[[:space:]]*\"[^\"]+/dataStores/${ALLOWED_PREFIX}[a-z0-9_-]+\"" \
    | sed -E 's|.*/dataStores/([^"]+)"|\1|' | sort -u || true)"
  while IFS= read -r ds; do
    [[ -z "${ds}" ]] && continue
    assert_prefix "${ds}"
    if [[ "${DRY_RUN}" == "true" ]]; then
      echo "  [DRY-RUN] DELETE DiscoveryEngineDataStore: ${ds}"
    else
      curl -fsSL -X DELETE \
        -H "Authorization: Bearer ${ACCESS_TOKEN}" \
        -H "X-Goog-User-Project: ${PROJECT_ID}" \
        "https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/${DISCOVERY_LOCATION}/collections/default_collection/dataStores/${ds}" >/dev/null 2>&1 || true
      log_info "[DELETED] DiscoveryEngineDataStore: ${ds}"
    fi
  done <<< "${DE_STORES}"
fi

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  ma_name="${r##*/}"
  delete_resource "ModelArmorTemplate" "${ma_name}" \
    gcloud model-armor templates delete "${ma_name}" --location="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud model-armor templates list --location="${REGION}" --project="${PROJECT_ID}" \
  --format="value(name)" 2>/dev/null | grep -E "(^|/)${ALLOWED_PREFIX}" || true)

if [[ -n "${ACCESS_TOKEN}" ]]; then
  for dlp_kind in inspectTemplates deidentifyTemplates; do
    DLP_ITEMS="$(curl -fsSL \
      -H "Authorization: Bearer ${ACCESS_TOKEN}" \
      -H "X-Goog-User-Project: ${PROJECT_ID}" \
      "https://dlp.googleapis.com/v2/projects/${PROJECT_ID}/locations/${REGION}/${dlp_kind}" 2>/dev/null \
      | grep -oE "\"name\"[[:space:]]*:[[:space:]]*\"[^\"]+/${dlp_kind}/${ALLOWED_PREFIX}[a-z0-9_-]+\"" \
      | sed -E "s|.*/${dlp_kind}/([^\"]+)\"|\1|" | sort -u || true)"
    while IFS= read -r tpl; do
      [[ -z "${tpl}" ]] && continue
      assert_prefix "${tpl}"
      if [[ "${DRY_RUN}" == "true" ]]; then
        echo "  [DRY-RUN] DELETE DLP ${dlp_kind}: ${tpl}"
      else
        curl -fsSL -X DELETE \
          -H "Authorization: Bearer ${ACCESS_TOKEN}" \
          -H "X-Goog-User-Project: ${PROJECT_ID}" \
          "https://dlp.googleapis.com/v2/projects/${PROJECT_ID}/locations/${REGION}/${dlp_kind}/${tpl}" >/dev/null 2>&1 || true
        log_info "[DELETED] DLP ${dlp_kind}: ${tpl}"
      fi
    done <<< "${DLP_ITEMS}"
  done
fi

# 2.5 Cloud SQL Instances
while IFS= read -r sql_inst; do
  [[ -z "${sql_inst}" ]] && continue
  assert_prefix "${sql_inst}"
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "  [DRY-RUN] PATCH --no-deletion-protection + DELETE CloudSqlInstance: ${sql_inst}"
  else
    gcloud sql instances patch "${sql_inst}" --no-deletion-protection --project="${PROJECT_ID}" --quiet >/dev/null 2>&1 || true
    delete_resource "CloudSqlInstance" "${sql_inst}" \
      gcloud sql instances delete "${sql_inst}" --project="${PROJECT_ID}" --quiet
  fi
done < <(gcloud sql instances list --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

# 2.6 VPC Service Networking Peering, PSA Range, Firewalls, Subnets, and VPC
while IFS= read -r vpc; do
  [[ -z "${vpc}" ]] && continue
  assert_prefix "${vpc}"
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "  [DRY-RUN] DELETE Service Networking peering on VPC ${vpc}"
  else
    gcloud services vpc-peerings delete \
      --service=servicenetworking.googleapis.com \
      --network="${vpc}" \
      --project="${PROJECT_ID}" \
      --quiet >/dev/null 2>&1 || true
  fi
done < <(gcloud compute networks list --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "PsaInternalRange" "${r}" \
    gcloud compute addresses delete "${r}" --global --project="${PROJECT_ID}" --quiet
done < <(gcloud compute addresses list --global --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "FirewallRule" "${r}" \
    gcloud compute firewall-rules delete "${r}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute firewall-rules list --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_with_retry "Subnetwork" "${r}" \
    "gcloud compute networks subnets describe '${r}' --region='${REGION}' --project='${PROJECT_ID}'" \
    gcloud compute networks subnets delete "${r}" --region="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute networks subnets list --regions="${REGION}" --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_with_retry "VpcNetwork" "${r}" \
    "gcloud compute networks describe '${r}' --project='${PROJECT_ID}'" \
    gcloud compute networks delete "${r}" --project="${PROJECT_ID}" --quiet
done < <(gcloud compute networks list --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

# 2.7 Cloud Audit Logs Sink & Pub/Sub
while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  delete_resource "LoggingSink" "${r}" \
    gcloud logging sinks delete "${r}" --project="${PROJECT_ID}" --quiet
done < <(gcloud logging sinks list --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  sub_name="${r##*/}"
  delete_resource "PubSubSubscription" "${sub_name}" \
    gcloud pubsub subscriptions delete "${sub_name}" --project="${PROJECT_ID}" --quiet
done < <(gcloud pubsub subscriptions list --project="${PROJECT_ID}" \
  --filter="name~${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  topic_name="${r##*/}"
  delete_resource "PubSubTopic" "${topic_name}" \
    gcloud pubsub topics delete "${topic_name}" --project="${PROJECT_ID}" --quiet
done < <(gcloud pubsub topics list --project="${PROJECT_ID}" \
  --filter="name~${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

# 2.8 Artifact Registry Repositories (covers <prefix>-repo and <prefix>-tools)
while IFS= read -r r; do
  [[ -z "${r}" ]] && continue
  repo_name="${r##*/}"
  delete_resource "ArtifactRegistryRepo" "${repo_name}" \
    gcloud artifacts repositories delete "${repo_name}" --location="${REGION}" --project="${PROJECT_ID}" --quiet
done < <(gcloud artifacts repositories list --location="${REGION}" --project="${PROJECT_ID}" \
  --format="value(name)" 2>/dev/null | grep -E "(^|/)${ALLOWED_PREFIX}" || true)

# 2.9 Cloud Storage Buckets (covers soportes, protocols, cb-logs, tfstate, db-migrations)
while IFS= read -r b; do
  [[ -z "${b}" ]] && continue
  b_name="${b#gs://}"
  b_name="${b_name%/}"
  delete_resource "StorageBucket" "${b_name}" \
    gcloud storage rm --recursive "gs://${b_name}" --project="${PROJECT_ID}" --quiet
done < <(gcloud storage buckets list --project="${PROJECT_ID}" \
  --filter="name~^${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

# 2.10 Secret Manager Secrets
while IFS= read -r s; do
  [[ -z "${s}" ]] && continue
  s_name="${s##*/}"
  delete_resource "SecretManagerSecret" "${s_name}" \
    gcloud secrets delete "${s_name}" --project="${PROJECT_ID}" --quiet
done < <(gcloud secrets list --project="${PROJECT_ID}" \
  --filter="name~${ALLOWED_PREFIX}" --format="value(name)" 2>/dev/null || true)

# 2.11 IAM Service Accounts (prune project bindings first, then delete SA)
while IFS= read -r sa_email; do
  [[ -z "${sa_email}" ]] && continue
  sa_short="${sa_email%@*}"
  assert_prefix "${sa_short}"
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "  [DRY-RUN] Prune project IAM bindings and DELETE ServiceAccount: ${sa_email}"
  else
    BOUND_ROLES="$(gcloud projects get-iam-policy "${PROJECT_ID}" \
      --flatten="bindings[].members" \
      --filter="bindings.members:serviceAccount:${sa_email}" \
      --format="value(bindings.role)" 2>/dev/null || true)"
    while IFS= read -r role; do
      [[ -z "${role}" ]] && continue
      gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${sa_email}" \
        --role="${role}" --all --quiet >/dev/null 2>&1 || true
    done <<< "${BOUND_ROLES}"
    delete_resource "ServiceAccount" "${sa_short}" \
      gcloud iam service-accounts delete "${sa_email}" --project="${PROJECT_ID}" --quiet
  fi
done < <(gcloud iam service-accounts list --project="${PROJECT_ID}" \
  --filter="email~^${ALLOWED_PREFIX}" --format="value(email)" 2>/dev/null || true)

# ------------------------------------------------------------------------------
# Stage 3: Final Zero-Residue Verification Audit
# ------------------------------------------------------------------------------
if [[ "${DRY_RUN}" == "true" ]]; then
  echo "================================================================================"
  echo "[PASS] DRY-RUN COMPLETE: 0 GCP mutations executed on project '${PROJECT_ID}'."
  echo "================================================================================"
  exit 0
fi

log_info "Stage 3: Running final zero-residue audit for '${ALLOWED_PREFIX}*' in ${PROJECT_ID}..."
RESIDUAL_COUNT=0

check_zero() {
  local label="$1"
  shift
  local found
  found="$("$@" 2>/dev/null || true)"
  if [[ -n "${found}" ]]; then
    printf "  [RESIDUAL] %-36s : %s\n" "${label}" "$(printf '%s' "${found}" | tr '\n' ' ')"
    RESIDUAL_COUNT=$((RESIDUAL_COUNT + 1))
  else
    printf "  [0 RESID ] %-36s : clean\n" "${label}"
  fi
}

check_zero "Cloud Run Services" \
  gcloud run services list --region="${REGION}" --project="${PROJECT_ID}" --filter="metadata.name~^${ALLOWED_PREFIX}" --format="value(metadata.name)"
check_zero "VPC Networks" \
  gcloud compute networks list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "VPC Subnets" \
  gcloud compute networks subnets list --regions="${REGION}" --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "VPC Firewall Rules" \
  gcloud compute firewall-rules list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Forwarding Rules" \
  gcloud compute forwarding-rules list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Target HTTPS Proxies" \
  gcloud compute target-https-proxies list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Target HTTP Proxies" \
  gcloud compute target-http-proxies list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "URL Maps" \
  gcloud compute url-maps list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "SSL Policies" \
  gcloud compute ssl-policies list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Managed SSL Certificates" \
  gcloud compute ssl-certificates list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Backend Services" \
  gcloud compute backend-services list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Cloud Armor Security Policies" \
  gcloud compute security-policies list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Serverless NEGs" \
  gcloud compute network-endpoint-groups list --regions="${REGION}" --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Compute Addresses (IP & PSA)" \
  gcloud compute addresses list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Cloud SQL Instances" \
  gcloud sql instances list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Cloud Storage Buckets" \
  gcloud storage buckets list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Artifact Registry Repositories" \
  bash -c "gcloud artifacts repositories list --location='${REGION}' --project='${PROJECT_ID}' --format='value(name)' 2>/dev/null | grep -E '(^|/)${ALLOWED_PREFIX}' || true"
check_zero "Cloud Build Triggers (${REGION})" \
  bash -c "gcloud builds triggers list --region='${REGION}' --project='${PROJECT_ID}' --format='value(name)' 2>/dev/null | grep -E '^(${ALLOWED_PREFIX}|cymbal-pr-security-gate$|cymbal-v1-merge-deploy$)' || true"
check_zero "Cloud Build Triggers (global)" \
  bash -c "gcloud builds triggers list --region='global' --project='${PROJECT_ID}' --format='value(name)' 2>/dev/null | grep -E '^(${ALLOWED_PREFIX}|cymbal-pr-security-gate$|cymbal-v1-merge-deploy$)' || true"
check_zero "Model Armor Templates" \
  bash -c "gcloud model-armor templates list --location='${REGION}' --project='${PROJECT_ID}' --format='value(name)' 2>/dev/null | grep -E '(^|/)${ALLOWED_PREFIX}' || true"
check_zero "Pub/Sub Topics" \
  gcloud pubsub topics list --project="${PROJECT_ID}" --filter="name~${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Pub/Sub Subscriptions" \
  gcloud pubsub subscriptions list --project="${PROJECT_ID}" --filter="name~${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Logging Sinks" \
  gcloud logging sinks list --project="${PROJECT_ID}" --filter="name~^${ALLOWED_PREFIX}" --format="value(name)"
check_zero "Secret Manager Secrets" \
  gcloud secrets list --project="${PROJECT_ID}" --filter="name~${ALLOWED_PREFIX}" --format="value(name)"
check_zero "IAM Service Accounts" \
  gcloud iam service-accounts list --project="${PROJECT_ID}" --filter="email~^${ALLOWED_PREFIX}" --format="value(email)"

if [[ -n "${ACCESS_TOKEN}" ]]; then
  DE_REMAIN="$(curl -fsSL \
    -H "Authorization: Bearer ${ACCESS_TOKEN}" \
    -H "X-Goog-User-Project: ${PROJECT_ID}" \
    "https://discoveryengine.googleapis.com/v1/projects/${PROJECT_ID}/locations/${DISCOVERY_LOCATION}/collections/default_collection/dataStores" 2>/dev/null \
    | grep -oE "${ALLOWED_PREFIX}[a-z0-9_-]+" || true)"
  if [[ -n "${DE_REMAIN}" ]]; then
    printf "  [RESIDUAL] %-36s : %s\n" "Discovery Engine Data Stores" "$(printf '%s' "${DE_REMAIN}" | tr '\n' ' ')"
    RESIDUAL_COUNT=$((RESIDUAL_COUNT + 1))
  else
    printf "  [0 RESID ] %-36s : clean\n" "Discovery Engine Data Stores"
  fi
fi

echo "================================================================================"
if [[ "${RESIDUAL_COUNT}" -gt 0 ]]; then
  echo "[FAIL] Post-teardown audit found ${RESIDUAL_COUNT} category/categories with remaining '${ALLOWED_PREFIX}*' resources." >&2
  exit 1
fi

echo "[PASS] Zero-residue teardown verified: 0 remaining '${ALLOWED_PREFIX}*' resources in ${PROJECT_ID}."
echo "================================================================================"
