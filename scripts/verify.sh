#!/usr/bin/env bash
# ==============================================================================
# scripts/verify.sh -- Cymbal Health Live Deployment & Security Verifier
#
# End-to-end read-only verification of a live deployment:
#   - HTTP -> HTTPS 301 redirect
#   - TLS >= 1.2 enforcement (and TLS 1.1 rejection)
#   - IAP enforcement (302 redirect to accounts.google.com under external_alb_iap)
#   - Direct *.run.app 404 edge block (INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER)
#   - Cloud Armor WAF 403 block on SQLi probe
#   - /healthz and /readyz application readiness checks
# ==============================================================================

set -euo pipefail
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TF_DIR="${REPO_ROOT}/terraform"

PROJECT_ID="${GCP_PROJECT_ID:-}"
REGION="${GCP_REGION:-us-central1}"
PREFIX="${RESOURCE_PREFIX:-cymbal-health}"
BASE_URL=""
EXPOSURE_MODE=""
RUN_URL=""
IAP_CLIENT_ID=""
AUTH_HEADER=""
COOKIE_VALUE=""

usage() {
  cat << 'EOF'
Usage: scripts/verify.sh [OPTIONS]

Run end-to-end security and health checks against a live Cymbal Health
deployment. Automatically reads Terraform outputs when --url or --exposure-mode
are omitted.

Options:
  --project <PROJECT_ID>     Target GCP project ID (default: GCP_PROJECT_ID or Terraform output)
  --region <REGION>          Target GCP region (default: us-central1)
  --prefix <PREFIX>          Resource naming prefix (default: cymbal-health)
  --url <URL>                Portal base URL (e.g., https://cymbal-health.example.com)
  --exposure-mode <MODE>     external_alb_iap | internal_alb | proxy_only | external_alb_public_demo
  --run-url <URL>            Direct Cloud Run *.run.app URL to verify 404 edge block
  --iap-client-id <ID>       Custom OAuth client ID for IAP OIDC token health probes
  --auth-header <HEADER>     Optional custom Authorization header for /healthz and /readyz
  --cookie <COOKIE>          Optional authenticated session Cookie for IAP /healthz and /readyz
  --help, -h                 Show this help message

Examples:
  scripts/verify.sh --project my-gcp-project
  scripts/verify.sh --project my-gcp-project --url https://portal.example.com --exposure-mode external_alb_iap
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
    --url)
      BASE_URL="${2:?--url requires a value}"
      shift 2
      ;;
    --exposure-mode)
      EXPOSURE_MODE="${2:?--exposure-mode requires a value}"
      shift 2
      ;;
    --run-url)
      RUN_URL="${2:?--run-url requires a value}"
      shift 2
      ;;
    --iap-client-id)
      IAP_CLIENT_ID="${2:?--iap-client-id requires a value}"
      shift 2
      ;;
    --auth-header)
      AUTH_HEADER="${2:?--auth-header requires a value}"
      shift 2
      ;;
    --cookie)
      COOKIE_VALUE="${2:?--cookie requires a value}"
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

if [[ ! "${PREFIX}" =~ ^[a-z][a-z0-9-]{1,16}[a-z0-9]$ ]]; then
  echo "[ERROR] Invalid --prefix '${PREFIX}'. Must match ^[a-z][a-z0-9-]{1,16}[a-z0-9]$." >&2
  exit 1
fi

for cmd in curl openssl; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "[ERROR] Required CLI '${cmd}' not found in PATH." >&2
    exit 1
  fi
done

tf_output_raw() {
  local key="$1"
  if command -v terraform >/dev/null 2>&1 && [[ -d "${TF_DIR}/.terraform" ]]; then
    terraform -chdir="${TF_DIR}" output -raw "${key}" 2>/dev/null || true
  fi
}

if [[ -z "${PROJECT_ID}" ]]; then
  PROJECT_ID="$(tf_output_raw project_id)"
fi
if [[ -z "${PROJECT_ID}" ]] && command -v gcloud >/dev/null 2>&1; then
  PROJECT_ID="$(gcloud config get-value project 2>/dev/null | tr -d '\r' || true)"
  [[ "${PROJECT_ID}" == "(unset)" ]] && PROJECT_ID=""
fi

if [[ -z "${EXPOSURE_MODE}" ]]; then
  EXPOSURE_MODE="$(tf_output_raw exposure_mode)"
  [[ -z "${EXPOSURE_MODE}" ]] && EXPOSURE_MODE="external_alb_iap"
fi

if [[ -z "${BASE_URL}" ]]; then
  candidate="$(tf_output_raw portal_public_https_url)"
  if [[ -n "${candidate}" && "${candidate}" != "null" && "${candidate}" == http* ]]; then
    BASE_URL="${candidate}"
  fi
fi
BASE_URL="${BASE_URL%/}"

PROJECT_NUMBER=""
if [[ -n "${PROJECT_ID}" ]] && command -v gcloud >/dev/null 2>&1; then
  PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)' 2>/dev/null | tr -d '\r' || true)"
fi

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0
declare -a RESULTS=()

record_result() {
  local status="$1"
  local check_name="$2"
  local detail="$3"
  RESULTS+=("${status}|${check_name}|${detail}")
  case "${status}" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    WARN) WARN_COUNT=$((WARN_COUNT + 1)) ;;
    FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
  esac
}

HOST=""
SCHEME=""
if [[ -n "${BASE_URL}" ]]; then
  SCHEME="${BASE_URL%%://*}"
  HOST_PORT="${BASE_URL#*://}"
  HOST_PORT="${HOST_PORT%%/*}"
  HOST="${HOST_PORT%%:*}"
fi

# ------------------------------------------------------------------------------
# 1. External ALB Network Edge Checks (HTTP->HTTPS 301, TLS >= 1.2, IAP, WAF)
# ------------------------------------------------------------------------------
if [[ "${EXPOSURE_MODE}" == "external_alb_iap" || "${EXPOSURE_MODE}" == "external_alb_public_demo" ]]; then
  if [[ -z "${BASE_URL}" || -z "${HOST}" ]]; then
    record_result "FAIL" "config:url" "No target --url provided and could not read Terraform output"
  else
    # 1a. HTTP -> HTTPS 301 redirect
    HTTP_CHECK="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}|%{redirect_url}' "http://${HOST}/" 2>/dev/null || echo "000|")"
    HTTP_CODE="${HTTP_CHECK%%|*}"
    HTTP_LOC="${HTTP_CHECK#*|}"
    if [[ "${HTTP_CODE}" == "301" && "${HTTP_LOC}" == https://* ]]; then
      record_result "PASS" "edge:http-to-https-301" "HTTP 301 -> ${HTTP_LOC}"
    else
      record_result "FAIL" "edge:http-to-https-301" "Expected 301 to https://, got HTTP ${HTTP_CODE} (${HTTP_LOC:-no redirect})"
    fi

    # 1b. TLS >= 1.2 enforcement
    TLS_OUT="$(echo | openssl s_client -connect "${HOST}:443" -servername "${HOST}" 2>/dev/null || true)"
    TLS_PROTO="$(printf '%s\n' "${TLS_OUT}" | awk -F': ' '/Protocol[[:space:]]*:/{print $2; exit}' | tr -d '[:space:]')"
    if [[ -z "${TLS_PROTO}" ]]; then
      TLS_PROTO="$(printf '%s\n' "${TLS_OUT}" | sed -nE 's/^New, (TLSv[0-9.]+),.*$/\1/p' | head -n1)"
    fi
    if [[ "${TLS_PROTO}" == "TLSv1.2" || "${TLS_PROTO}" == "TLSv1.3" ]]; then
      # Negative test: confirm TLS 1.1 is rejected
      if echo | openssl s_client -connect "${HOST}:443" -servername "${HOST}" -tls1_1 >/dev/null 2>&1; then
        record_result "FAIL" "edge:tls-min-1.2" "Negotiated ${TLS_PROTO} but server still accepted TLSv1.1"
      else
        record_result "PASS" "edge:tls-min-1.2" "Negotiated ${TLS_PROTO}; TLSv1.1 rejected"
      fi
    else
      record_result "FAIL" "edge:tls-min-1.2" "Could not verify TLS >= 1.2 on ${HOST}:443 (detected: ${TLS_PROTO:-none})"
    fi

    # 1c. IAP enforcement check
    if [[ "${EXPOSURE_MODE}" == "external_alb_iap" ]]; then
      IAP_HEADERS="$(curl -sS --max-time 15 -D - -o /dev/null "${BASE_URL}/" 2>/dev/null || true)"
      IAP_CODE="$(printf '%s\n' "${IAP_HEADERS}" | awk 'NR==1{print $2}' | tr -d '\r')"
      IAP_LOC="$(printf '%s\n' "${IAP_HEADERS}" | awk 'tolower($1)=="location:"{print $2; exit}' | tr -d '\r')"
      if [[ "${IAP_CODE}" == "302" && "${IAP_LOC}" == *accounts.google.com* ]]; then
        record_result "PASS" "edge:iap-enforcement" "Unauthenticated GET / redirected with HTTP 302 to accounts.google.com"
      elif [[ "${IAP_CODE}" == "403" ]]; then
        record_result "WARN" "edge:iap-enforcement" "Unauthenticated GET / returned HTTP 403 (Cloud Armor IP allowlist likely active before IAP)"
      elif [[ "${IAP_CODE}" == "200" ]]; then
        record_result "FAIL" "edge:iap-enforcement" "Unauthenticated GET / returned HTTP 200 OK; IAP is NOT enforced"
      else
        record_result "FAIL" "edge:iap-enforcement" "Expected HTTP 302 to accounts.google.com, got HTTP ${IAP_CODE:-000} (${IAP_LOC:-none})"
      fi
    fi

    # 1d. Cloud Armor WAF 403 SQLi probe
    WAF_CODE="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "${BASE_URL}/?q=%27%20OR%201=1--" 2>/dev/null || echo "000")"
    if [[ "${WAF_CODE}" == "403" ]]; then
      record_result "PASS" "edge:cloud-armor-sqli" "SQLi probe blocked at edge with HTTP 403"
    else
      record_result "FAIL" "edge:cloud-armor-sqli" "Expected HTTP 403 for SQLi probe, got HTTP ${WAF_CODE}"
    fi
  fi
else
  record_result "WARN" "edge:external-alb" "Skipped external HTTP/TLS/WAF checks (exposure_mode=${EXPOSURE_MODE})"
fi

# ------------------------------------------------------------------------------
# 2. Direct *.run.app 404 Edge Block Check
# ------------------------------------------------------------------------------
declare -a RUN_URLS=()
if [[ -n "${RUN_URL}" ]]; then
  RUN_URLS+=("${RUN_URL}")
else
  for key in web_portal_v3_internal_uri web_portal_v1_internal_uri clinical_agent_v3_internal_uri backlog_mcp_internal_uri; do
    val="$(tf_output_raw "${key}")"
    if [[ -n "${val}" && "${val}" != "null" && "${val}" == https://*.run.app* ]]; then
      RUN_URLS+=("${val}")
    fi
  done

  if [[ "${#RUN_URLS[@]}" -eq 0 && -n "${PROJECT_ID}" ]] && command -v gcloud >/dev/null 2>&1; then
    while IFS= read -r uri; do
      [[ -n "${uri}" ]] && RUN_URLS+=("${uri}")
    done < <(gcloud run services list \
      --project="${PROJECT_ID}" \
      --region="${REGION}" \
      --filter="metadata.name~^${PREFIX}-" \
      --format='value(status.url)' 2>/dev/null || true)
  fi
fi

if [[ "${#RUN_URLS[@]}" -eq 0 ]]; then
  record_result "WARN" "run:direct-url-404" "No Cloud Run *.run.app URLs discovered (pass --run-url or --project)"
else
  for rurl in "${RUN_URLS[@]}"; do
    R_CODE="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "${rurl}/healthz" 2>/dev/null || echo "000")"
    SVC_HOST="${rurl#https://}"
    SVC_HOST="${SVC_HOST%%/*}"
    if [[ "${R_CODE}" == "404" ]]; then
      record_result "PASS" "run:direct-404:${SVC_HOST%%.*}" "Direct *.run.app request blocked at edge (HTTP 404)"
    else
      record_result "FAIL" "run:direct-404:${SVC_HOST%%.*}" "Expected HTTP 404 on direct ${rurl}/healthz, got HTTP ${R_CODE}"
    fi
  done
fi

# ------------------------------------------------------------------------------
# 3. Application /healthz and /readyz Checks
# ------------------------------------------------------------------------------
declare -a AUTH_CURL_ARGS=()
HAS_AUTH_CREDS="false"

if [[ -n "${AUTH_HEADER}" ]]; then
  AUTH_CURL_ARGS+=(-H "Authorization: ${AUTH_HEADER}")
  HAS_AUTH_CREDS="true"
elif [[ -n "${COOKIE_VALUE}" ]]; then
  AUTH_CURL_ARGS+=(-H "Cookie: ${COOKIE_VALUE}")
  HAS_AUTH_CREDS="true"
elif [[ -n "${IAP_CLIENT_ID}" ]] && command -v gcloud >/dev/null 2>&1; then
  ID_TOKEN="$(gcloud auth print-identity-token --audiences="${IAP_CLIENT_ID}" 2>/dev/null || true)"
  if [[ -n "${ID_TOKEN}" ]]; then
    AUTH_CURL_ARGS+=(-H "Authorization: Bearer ${ID_TOKEN}")
    HAS_AUTH_CREDS="true"
  else
    record_result "WARN" "auth:iap-id-token" "Could not mint OIDC identity token for audience ${IAP_CLIENT_ID}"
  fi
fi

probe_health_endpoint() {
  local path="$1"
  local expected_key="$2"
  local tmp_body
  tmp_body="$(mktemp /tmp/cymbal-probe.XXXXXX)"
  local code
  code="$(curl -sS --max-time 15 "${AUTH_CURL_ARGS[@]}" -o "${tmp_body}" -w '%{http_code}' "${BASE_URL}${path}" 2>/dev/null || echo "000")"
  local body
  body="$(cat "${tmp_body}" 2>/dev/null || true)"
  rm -f "${tmp_body}"

  if [[ "${code}" == "200" && "${body}" == *"${expected_key}"* ]]; then
    record_result "PASS" "app:${path}" "HTTP 200 OK (${body:0:110})"
  elif [[ "${EXPOSURE_MODE}" == "external_alb_iap" && "${HAS_AUTH_CREDS}" == "false" && ( "${code}" == "302" || "${code}" == "401" || "${code}" == "403" ) ]]; then
    record_result "WARN" "app:${path}" "Protected by IAP/edge (HTTP ${code}); verify interactively in browser or pass --iap-client-id / --cookie"
  else
    record_result "FAIL" "app:${path}" "Expected HTTP 200 containing ${expected_key}, got HTTP ${code} (${body:0:110})"
  fi
}

if [[ -n "${BASE_URL}" ]]; then
  probe_health_endpoint "/healthz" '"status":"ok"'
  probe_health_endpoint "/readyz" '"status":"ready"'
else
  record_result "WARN" "app:health-probes" "Skipped /healthz and /readyz (pass --url <URL> for internal_alb/proxy_only tunnel)"
fi

# ------------------------------------------------------------------------------
# 4. Summary Table
# ------------------------------------------------------------------------------
echo "================================================================================"
echo "Cymbal Health Live Verification Summary"
echo "  Project       : ${PROJECT_ID:-<unset>} (${PROJECT_NUMBER:-unknown})"
echo "  Region        : ${REGION}"
echo "  Prefix        : ${PREFIX}"
echo "  Exposure Mode : ${EXPOSURE_MODE}"
echo "  Target URL    : ${BASE_URL:-<unset>}"
echo "================================================================================"
printf "%-6s | %-38s | %s\n" "STATUS" "CHECK" "DETAIL"
printf "%-6s-+-%-38s-+-%s\n" "------" "--------------------------------------" "----------------------------------------"
for row in "${RESULTS[@]}"; do
  IFS='|' read -r st chk det <<< "${row}"
  printf "%-6s | %-38s | %s\n" "${st}" "${chk}" "${det}"
done
echo "================================================================================"
echo "Totals: PASS=${PASS_COUNT}  WARN=${WARN_COUNT}  FAIL=${FAIL_COUNT}"

if [[ "${FAIL_COUNT}" -gt 0 ]]; then
  echo "[FAIL] Verification detected ${FAIL_COUNT} failing check(s)." >&2
  exit 1
fi

echo "[PASS] Verification completed with 0 failures."
