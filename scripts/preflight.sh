#!/usr/bin/env bash
# ==============================================================================
# scripts/preflight.sh -- Cymbal Health GCP Environment Preflight Checks
#
# Read-only verification of local tooling, gcloud auth/project, billing,
# VPC CIDR collision checks, and common GCP Organization Policies.
# ==============================================================================

set -euo pipefail
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

PROJECT_ID="${GCP_PROJECT_ID:-}"
REGION="${GCP_REGION:-us-central1}"
PREFIX="${RESOURCE_PREFIX:-cymbal-health}"
SUBNET_CIDR="10.28.0.0/24"
PSA_CIDR="10.28.16.0/20"
PROXY_CIDR="10.28.2.0/23"

usage() {
  cat << 'EOF'
Usage: scripts/preflight.sh [OPTIONS]

Run read-only local and GCP environment checks before bootstrapping or deploying
Cymbal Health.

Options:
  --project <PROJECT_ID>     Target GCP project ID (default: GCP_PROJECT_ID or active gcloud project)
  --region <REGION>          Target GCP region (default: us-central1)
  --prefix <PREFIX>          Resource naming prefix (default: cymbal-health)
  --subnet-cidr <CIDR>       Planned primary VPC subnet CIDR (default: 10.28.0.0/24)
  --psa-cidr <CIDR>          Planned Cloud SQL PSA CIDR (default: 10.28.16.0/20)
  --proxy-cidr <CIDR>        Planned internal ALB proxy subnet CIDR (default: 10.28.2.0/23)
  --help, -h                 Show this help message

Examples:
  scripts/preflight.sh --project my-gcp-project
  scripts/preflight.sh --project my-gcp-project --region us-east1 --prefix cymbal-health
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
    --subnet-cidr)
      SUBNET_CIDR="${2:?--subnet-cidr requires a value}"
      shift 2
      ;;
    --psa-cidr)
      PSA_CIDR="${2:?--psa-cidr requires a value}"
      shift 2
      ;;
    --proxy-cidr)
      PROXY_CIDR="${2:?--proxy-cidr requires a value}"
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

# ------------------------------------------------------------------------------
# 1. Local Tooling Checks (Zero Local Docker Required)
# ------------------------------------------------------------------------------
HAS_GCLOUD="false"
HAS_PYTHON="false"

if command -v gcloud >/dev/null 2>&1; then
  HAS_GCLOUD="true"
  GCLOUD_VER="$(gcloud version --format='value(core)' 2>/dev/null || gcloud --version 2>/dev/null | head -n1 || echo 'installed')"
  record_result "PASS" "tool:gcloud" "Installed (${GCLOUD_VER})"
else
  record_result "FAIL" "tool:gcloud" "gcloud CLI not found in PATH"
fi

if command -v terraform >/dev/null 2>&1; then
  TF_RAW="$(terraform version 2>/dev/null | head -n1 || true)"
  TF_VER="$(printf '%s\n' "${TF_RAW}" | sed -nE 's/^Terraform v([0-9]+\.[0-9]+(\.[0-9]+)?).*$/\1/p')"
  if [[ -n "${TF_VER}" ]]; then
    TF_MAJOR="${TF_VER%%.*}"
    TF_REST="${TF_VER#*.}"
    TF_MINOR="${TF_REST%%.*}"
    if [[ "${TF_MAJOR}" -gt 1 ]] || { [[ "${TF_MAJOR}" -eq 1 ]] && [[ "${TF_MINOR}" -ge 6 ]]; }; then
      record_result "PASS" "tool:terraform" "Installed (v${TF_VER} >= 1.6)"
    else
      record_result "FAIL" "tool:terraform" "Found v${TF_VER}; Terraform >= 1.6 is required"
    fi
  else
    record_result "WARN" "tool:terraform" "Installed, but could not parse version (${TF_RAW})"
  fi
else
  record_result "FAIL" "tool:terraform" "terraform >= 1.6 not found in PATH"
fi

if command -v python3 >/dev/null 2>&1; then
  HAS_PYTHON="true"
  PY_VER="$(python3 --version 2>&1 || echo 'installed')"
  record_result "PASS" "tool:python3" "Installed (${PY_VER})"
else
  record_result "FAIL" "tool:python3" "python3 not found in PATH"
fi

if command -v curl >/dev/null 2>&1; then
  CURL_VER="$(curl --version 2>/dev/null | head -n1 | awk '{print $1, $2}' || echo 'installed')"
  record_result "PASS" "tool:curl" "Installed (${CURL_VER})"
else
  record_result "FAIL" "tool:curl" "curl not found in PATH"
fi

if command -v openssl >/dev/null 2>&1; then
  OPENSSL_VER="$(openssl version 2>/dev/null | awk '{print $1, $2}' || echo 'installed')"
  record_result "PASS" "tool:openssl" "Installed (${OPENSSL_VER})"
else
  record_result "FAIL" "tool:openssl" "openssl not found in PATH"
fi

# ------------------------------------------------------------------------------
# 2. Active gcloud Account, Target Project, ADC, and Billing
# ------------------------------------------------------------------------------
PROJECT_NUMBER=""
if [[ "${HAS_GCLOUD}" == "true" ]]; then
  ACTIVE_ACCOUNT="$(gcloud config get-value account 2>/dev/null | tr -d '\r' || true)"
  if [[ -n "${ACTIVE_ACCOUNT}" && "${ACTIVE_ACCOUNT}" != "(unset)" ]]; then
    record_result "PASS" "gcloud:account" "Active account: ${ACTIVE_ACCOUNT}"
  else
    record_result "FAIL" "gcloud:account" "No active gcloud account; run 'gcloud auth login'"
  fi

  if [[ -z "${PROJECT_ID}" ]]; then
    PROJECT_ID="$(gcloud config get-value project 2>/dev/null | tr -d '\r' || true)"
    [[ "${PROJECT_ID}" == "(unset)" ]] && PROJECT_ID=""
  fi

  if [[ -n "${PROJECT_ID}" ]]; then
    PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)' 2>/dev/null | tr -d '\r' || true)"
    if [[ -n "${PROJECT_NUMBER}" ]]; then
      record_result "PASS" "gcloud:project" "Project ${PROJECT_ID} (number: ${PROJECT_NUMBER})"
    else
      record_result "FAIL" "gcloud:project" "Unable to describe project '${PROJECT_ID}'; verify ID and IAM permissions"
    fi
  else
    record_result "FAIL" "gcloud:project" "No target project specified; pass --project <PROJECT_ID> or set GCP_PROJECT_ID"
  fi

  if gcloud auth application-default print-access-token >/dev/null 2>&1; then
    record_result "PASS" "gcloud:adc" "Application Default Credentials available for Terraform"
  else
    record_result "WARN" "gcloud:adc" "ADC not configured; run 'gcloud auth application-default login' before terraform apply"
  fi

  if [[ -n "${PROJECT_NUMBER}" ]]; then
    BILLING_ENABLED="$(gcloud billing projects describe "${PROJECT_ID}" --format='value(billingEnabled)' 2>/dev/null | tr -d '\r' || true)"
    if [[ "${BILLING_ENABLED}" == "True" || "${BILLING_ENABLED}" == "true" ]]; then
      record_result "PASS" "gcp:billing" "Billing is enabled on ${PROJECT_ID}"
    elif [[ "${BILLING_ENABLED}" == "False" || "${BILLING_ENABLED}" == "false" ]]; then
      record_result "FAIL" "gcp:billing" "Billing is disabled on ${PROJECT_ID}; link a billing account before deploying"
    else
      record_result "WARN" "gcp:billing" "Could not verify billing status (check cloudbilling API or viewer role)"
    fi
  fi
fi

# ------------------------------------------------------------------------------
# 3. VPC CIDR Collision Checks (10.28.0.0/24, 10.28.16.0/20, 10.28.2.0/23)
# ------------------------------------------------------------------------------
if [[ "${HAS_GCLOUD}" == "true" && "${HAS_PYTHON}" == "true" && -n "${PROJECT_NUMBER}" ]]; then
  SUBNETS_CSV="$(gcloud compute networks subnets list --project="${PROJECT_ID}" \
    --format='csv[no-heading](name,region,ipCidrRange,network)' 2>/dev/null || true)"
  ADDRS_CSV="$(gcloud compute addresses list --global --project="${PROJECT_ID}" \
    --filter='addressType=INTERNAL' \
    --format='csv[no-heading](name,address,prefixLength,purpose)' 2>/dev/null || true)"

  CIDR_REPORT="$(
    SUBNETS_CSV="${SUBNETS_CSV}" \
    ADDRS_CSV="${ADDRS_CSV}" \
    PREFIX="${PREFIX}" \
    SUBNET_CIDR="${SUBNET_CIDR}" \
    PSA_CIDR="${PSA_CIDR}" \
    PROXY_CIDR="${PROXY_CIDR}" \
    python3 - << 'PYEOF'
import ipaddress
import os

prefix = os.environ["PREFIX"] + "-"
planned = [
    ("subnet", os.environ["SUBNET_CIDR"]),
    ("psa", os.environ["PSA_CIDR"]),
    ("proxy", os.environ["PROXY_CIDR"]),
]

existing = []
for raw_line in os.environ.get("SUBNETS_CSV", "").splitlines():
    parts = [p.strip() for p in raw_line.split(",")]
    if len(parts) >= 3 and parts[2]:
        existing.append(("subnet", parts[0], parts[2]))

for raw_line in os.environ.get("ADDRS_CSV", "").splitlines():
    parts = [p.strip() for p in raw_line.split(",")]
    if len(parts) >= 3 and parts[1] and parts[2]:
        existing.append(("global-address", parts[0], f"{parts[1]}/{parts[2]}"))

for label, cidr_str in planned:
    try:
        planned_net = ipaddress.ip_network(cidr_str, strict=False)
    except ValueError:
        print(f"FAIL|cidr:{label}|Invalid CIDR: {cidr_str}")
        continue

    external_hits = []
    prefix_hits = []
    for kind, name, ex_cidr in existing:
        try:
            ex_net = ipaddress.ip_network(ex_cidr, strict=False)
        except ValueError:
            continue
        if planned_net.overlaps(ex_net):
            entry = f"{kind}/{name} ({ex_cidr})"
            if name.startswith(prefix):
                prefix_hits.append(entry)
            else:
                external_hits.append(entry)

    if external_hits:
        print(
            f"FAIL|cidr:{label}|Planned {cidr_str} overlaps non-{prefix}* resources: "
            + ", ".join(external_hits)
        )
    elif prefix_hits:
        print(
            f"WARN|cidr:{label}|Planned {cidr_str} already used by existing {prefix}* resources: "
            + ", ".join(prefix_hits)
        )
    else:
        print(f"PASS|cidr:{label}|No overlap detected for {cidr_str}")
PYEOF
  )"

  while IFS='|' read -r status name detail; do
    [[ -z "${status}" ]] && continue
    record_result "${status}" "${name}" "${detail}"
  done <<< "${CIDR_REPORT}"
elif [[ -n "${PROJECT_ID}" ]]; then
  record_result "WARN" "cidr:check" "Skipped CIDR collision check (requires gcloud, python3, and accessible project)"
fi

# ------------------------------------------------------------------------------
# 4. Generic GCP Organization Policy Checks
# ------------------------------------------------------------------------------
fetch_effective_org_policy() {
  local constraint="$1"
  local out=""
  out="$(gcloud org-policies describe "constraints/${constraint}" \
    --project="${PROJECT_ID}" --effective --format=json 2>/dev/null || true)"
  if [[ -n "${out}" ]]; then
    printf '%s' "${out}"
    return 0
  fi
  out="$(gcloud resource-manager org-policies describe "${constraint}" \
    --project="${PROJECT_ID}" --effective --format=json 2>/dev/null || true)"
  if [[ -n "${out}" ]]; then
    printf '%s' "${out}"
    return 0
  fi
  return 1
}

if [[ "${HAS_GCLOUD}" == "true" && "${HAS_PYTHON}" == "true" && -n "${PROJECT_NUMBER}" ]]; then
  ORG_POLICIES=(
    "compute.restrictLoadBalancerCreationForTypes"
    "run.allowedIngress"
    "iam.allowedPolicyMemberDomains"
    "sql.restrictPublicIp"
    "storage.publicAccessPrevention"
  )

  for policy in "${ORG_POLICIES[@]}"; do
    POLICY_JSON="$(fetch_effective_org_policy "${policy}" || true)"
    if [[ -z "${POLICY_JSON}" ]]; then
      record_result "WARN" "orgpolicy:${policy}" "Unable to read effective policy (API disabled or missing orgpolicy.policy.get); verify with GCP admin"
      continue
    fi

    POLICY_EVAL="$(
      POLICY_NAME="${policy}" POLICY_JSON="${POLICY_JSON}" python3 - << 'PYEOF'
import json
import os

name = os.environ["POLICY_NAME"]
raw = os.environ["POLICY_JSON"]
try:
    data = json.loads(raw)
except json.JSONDecodeError:
    print(f"WARN|orgpolicy:{name}|Could not parse policy JSON")
    raise SystemExit(0)

# Normalize Org Policy v2 (spec.rules) and legacy resource-manager format.
enforced = False
allowed = []
denied = []
allow_all = False
deny_all = False

spec = data.get("spec")
if isinstance(spec, dict) and isinstance(spec.get("rules"), list):
    for rule in spec["rules"]:
        if rule.get("enforce") is True:
            enforced = True
        if rule.get("allowAll") is True:
            allow_all = True
        if rule.get("denyAll") is True:
            deny_all = True
        vals = rule.get("values") or {}
        allowed.extend(vals.get("allowedValues") or [])
        denied.extend(vals.get("deniedValues") or [])
else:
    bp = data.get("booleanPolicy") or {}
    if bp.get("enforced") is True:
        enforced = True
    lp = data.get("listPolicy") or {}
    if lp.get("allValues") == "ALLOW":
        allow_all = True
    elif lp.get("allValues") == "DENY":
        deny_all = True
    allowed.extend(lp.get("allowedValues") or [])
    denied.extend(lp.get("deniedValues") or [])

if name == "compute.restrictLoadBalancerCreationForTypes":
    if deny_all:
        print(f"WARN|orgpolicy:{name}|All LB creation denied; use exposure_mode=proxy_only")
    elif allowed and not allow_all:
        ext_ok = any(
            v in ("GLOBAL_EXTERNAL_MANAGED_HTTP_HTTPS", "in:EXTERNAL", "GLOBAL")
            for v in allowed
        )
        if ext_ok:
            print(f"PASS|orgpolicy:{name}|Allows external managed ALB ({', '.join(allowed)})")
        else:
            print(
                f"WARN|orgpolicy:{name}|Restricted to ({', '.join(allowed)}); "
                "external_alb_iap needs GLOBAL_EXTERNAL_MANAGED_HTTP_HTTPS or use exposure_mode=internal_alb/proxy_only"
            )
    elif denied and any(v in ("GLOBAL_EXTERNAL_MANAGED_HTTP_HTTPS", "in:EXTERNAL") for v in denied):
        print(f"WARN|orgpolicy:{name}|External managed ALB denied ({', '.join(denied)}); use internal_alb or proxy_only")
    else:
        print(f"PASS|orgpolicy:{name}|No restriction blocking external or internal managed ALB")

elif name == "run.allowedIngress":
    if deny_all:
        print(f"WARN|orgpolicy:{name}|All Cloud Run ingress values denied")
    elif allowed and not allow_all:
        compatible = any(
            "internal-and-cloud-load-balancing" in v for v in allowed
        )
        if compatible:
            print(f"PASS|orgpolicy:{name}|Compatible with INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER ({', '.join(allowed)})")
        else:
            print(f"WARN|orgpolicy:{name}|Allowed ingress values ({', '.join(allowed)}) may conflict with INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER")
    else:
        print(f"PASS|orgpolicy:{name}|Compatible with INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER")

elif name == "iam.allowedPolicyMemberDomains":
    if allowed or denied or deny_all:
        print(
            f"WARN|orgpolicy:{name}|Domain restriction active; use external_alb_iap/internal_alb/proxy_only "
            "with org-authorized principals in iap_allowed_members (never allUsers)"
        )
    else:
        print(f"PASS|orgpolicy:{name}|No domain restriction active (IAP still recommended as default)")

elif name == "sql.restrictPublicIp":
    if enforced:
        print(f"PASS|orgpolicy:{name}|Enforced; compatible (Cloud SQL uses Private IP via PSA only)")
    else:
        print(f"PASS|orgpolicy:{name}|Not enforced; Cloud SQL still enforces Private IP only")

elif name == "storage.publicAccessPrevention":
    if enforced:
        print(f"PASS|orgpolicy:{name}|Enforced; compatible (all buckets enforce PAP + UBLA)")
    else:
        print(f"PASS|orgpolicy:{name}|Not enforced; all Cymbal Health buckets still enforce PAP + UBLA")
PYEOF
    )"

    while IFS='|' read -r status name detail; do
      [[ -z "${status}" ]] && continue
      record_result "${status}" "${name}" "${detail}"
    done <<< "${POLICY_EVAL}"
  done
fi

# ------------------------------------------------------------------------------
# 5. Summary Table
# ------------------------------------------------------------------------------
echo "================================================================================"
echo "Cymbal Health Preflight Summary"
echo "  Project : ${PROJECT_ID:-<unset>} (${PROJECT_NUMBER:-unknown})"
echo "  Region  : ${REGION}"
echo "  Prefix  : ${PREFIX}"
echo "  CIDRs   : subnet=${SUBNET_CIDR} | psa=${PSA_CIDR} | proxy=${PROXY_CIDR}"
echo "================================================================================"
printf "%-6s | %-46s | %s\n" "STATUS" "CHECK" "DETAIL"
printf "%-6s-+-%-46s-+-%s\n" "------" "----------------------------------------------" "----------------------------------------"
for row in "${RESULTS[@]}"; do
  IFS='|' read -r st chk det <<< "${row}"
  printf "%-6s | %-46s | %s\n" "${st}" "${chk}" "${det}"
done
echo "================================================================================"
echo "Totals: PASS=${PASS_COUNT}  WARN=${WARN_COUNT}  FAIL=${FAIL_COUNT}"

if [[ "${FAIL_COUNT}" -gt 0 ]]; then
  echo "[FAIL] Resolve the FAIL items above before running scripts/bootstrap.sh." >&2
  exit 1
fi

echo "[PASS] Preflight completed with 0 blocking failures."
