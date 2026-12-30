# Cymbal Health (v3.0.0)

Cymbal Health is a clinical authorization platform for Colombian healthcare workflows (CUPS and CIE-10 coding, Ley 1581 data masking, signed vector PDF orders, and a governed clinical assistant built with Google Agent Development Kit). It runs on Google Cloud using keyless authentication throughout (Application Default Credentials, Cloud Run service-to-service OIDC tokens, and Cloud SQL IAM database authentication) with zero static API keys or JSON service account keys.

## Architecture Summary

```text
[Authorized Users / Clinical Auditors]
        |
        v  HTTPS (TLS 1.2+ MODERN SSL Policy, HTTP->HTTPS 301)
[Global External Application Load Balancer + Cloud Armor WAF + Backend-Service IAP]
        |  (or Regional Internal ALB / VPC-tunneled proxy)
        v  INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER + IAP SA roles/run.invoker
[Tier 1 Cloud Run: <prefix>-web-portal-v3] (SA: <prefix>-portal-sa, UID 10001)
        |  Direct VPC Egress: ALL_TRAFFIC (routes internal .run.app hop via subnet PGA)
        |  FastAPI IAP JWT verification (REQUIRE_IAP_JWT=true)
        |
        +---> [Cloud SQL PostgreSQL 15: <prefix>-pg-main] (Private IP via PSA 10.28.16.0/20, IAM DB Auth)
        +---> [Private GCS: <prefix>-soportes-<project_number>] (UBLA + PAP, signed PDF orders)
        |
        v  OIDC ID token + INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER (no public NEG)
[Tier 2 Cloud Run: <prefix>-clinical-agent-v3] (Google ADK, SA: <prefix>-agent-sa, UID 10001)
        |  Direct VPC Egress: PRIVATE_RANGES_ONLY (reaches regional Model Armor without Cloud NAT)
        |
        +---> [Ring 1: Model Armor (<30 ms, fail-closed) + Indirect RAG injection quarantine]
        +---> [Ring 2: Cloud DLP masking for Colombian national IDs, cards, and emails]
        +---> [Ring 3: Typed ADK tools against clinical_orders_public_v (SELECT-only role)]
        +---> [Datastore A: Vertex AI Search (<prefix>-clinical-protocols-ds, 6 CUPS protocols)]
        +---> [Datastore B: Cloud SQL view clinical_orders_public_v (excludes confidential = 1)]
        +---> [Model: Vertex AI Gemini via ADC]
```

Architectural invariants enforced in Terraform and application code:

- Every Cloud Run service uses `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER`, explicit instance caps (`min=0`, `max=5` by default), `60s` timeout, and non-root containers (`UID 10001:10001`). Tier 2 services have no external NEG attached, so direct `*.run.app` calls return HTTP `404`.
- Direct VPC Egress is split per service: `web-portal-v3` uses `ALL_TRAFFIC` so its OIDC hop to `clinical-agent-v3` stays private over subnet Private Google Access, while `clinical-agent-v3`, `web-portal-v1`, and optional `backlog-mcp` use `PRIVATE_RANGES_ONLY` so regional endpoints (`modelarmor.<region>.rep.googleapis.com`) remain reachable without Cloud NAT.
- Each component runs under its own dedicated service account (`<prefix>-portal-sa`, `<prefix>-agent-sa`, `<prefix>-mcp-sa`, `<prefix>-cicd-sa`) with zero primitive IAM roles (`owner`, `editor`, `viewer`).
- Database schema, roles, and seed records are managed exclusively by idempotent migrations in `db/migrations/V001..V003`, applied via `gcloud sql import sql` over a private bucket with no public database IP and no database passwords.

## Exposure Modes

Set `exposure_mode` in `terraform/terraform.tfvars` to match your network and Organization Policy constraints.

| `exposure_mode` | Network & Auth Topology | External IP | When to Use |
| :--- | :--- | :---: | :--- |
| `external_alb_iap` *(default)* | Global External Managed ALB (`EXTERNAL_MANAGED`), TLS 1.2+ `MODERN` SSL policy, HTTP->HTTPS 301, Cloud Armor WAF, Backend-Service IAP (`iap_allowed_members`), Cloud Run `invoker_iam_disabled = false` with `roles/run.invoker` granted exclusively to the IAP service agent, and FastAPI IAP JWT verification (`REQUIRE_IAP_JWT=true`). | Yes | Default secure browser access for live demos and reviews. |
| `internal_alb` | Regional Internal Managed ALB (`INTERNAL_MANAGED`), `/23` `REGIONAL_MANAGED_PROXY` subnet (`10.28.2.0/23`), IAP TCP firewall ingress (`35.235.240.0/20`), and optional IAP TCP destination group (`enable_iap_tcp_dest_group = true`) for `gcloud compute start-iap-tunnel`. | No | Strict environments where `compute.restrictLoadBalancerCreationForTypes` allows only `in:INTERNAL`. |
| `proxy_only` | No load balancer. Cloud Run keeps `invoker_iam_disabled = false` and grants `roles/run.invoker` to `iap_allowed_members` for VPC-tunneled `gcloud run services proxy`. | No | Lowest cost and zero LB footprint (must run the proxy from inside the VPC or a private workstation with Private Google Access). |
| `external_alb_public_demo` | Explicit opt-in unauthenticated External ALB. Defaults Cloud Armor to `deny(403)` with mandatory `waf_allowed_ip_ranges` (unless `allow_world_open_demo = true` is explicitly set). | Yes | Temporary IP-restricted browser demos when OAuth/IAP cannot be used. |

## Deploy Modes

Set `deploy_mode` in `terraform/terraform.tfvars`:

| `deploy_mode` | Services Deployed | Notes |
| :--- | :--- | :--- |
| `v3` *(default)* | `<prefix>-web-portal-v3`, `<prefix>-clinical-agent-v3` | Full portal plus ADK agent, Vertex AI Search RAG, Model Armor, and Cloud DLP. |
| `v1` | `<prefix>-web-portal-v1` | Baseline clinical authorization portal without AI services or Discovery Engine. |
| `side_by_side` | `<prefix>-web-portal-v1`, `<prefix>-web-portal-v3`, `<prefix>-clinical-agent-v3` | Separate NEGs and backend services behind a host-routed URL map (`v1` and base domain -> `-v1`, `v3` subdomain -> `-v3`) with a multi-SAN Managed SSL certificate. Run `scripts/bootstrap.sh --deploy-mode side_by_side` to build `v1` and `v3` in parallel from their respective Git branches without cross-contaminating code. |

Set `enable_backlog_mcp = true` to also deploy `<prefix>-backlog-mcp` (and run `scripts/bootstrap.sh --include-mcp` before deploying).

## Pre-conditions

### Prerequisites Matrix by Demo Act

The core `v3` stack (portal, Cloud SQL, GCS PDFs, ADK agent, Vertex AI Search RAG, Model Armor, Cloud DLP, Cloud Armor, and IAP) runs without third-party credentials. Enable CI/CD triggers and optional demo acts only if you plan to walk through them.

| Demo Scope | Requirement | Prerequisites | Configuration |
| :--- | :--- | :--- | :--- |
| Core GCP Stack (`v1`, `v3`, or `side_by_side`) | Mandatory | Billing-enabled GCP project, local CLI tools (`gcloud`, `terraform >= 1.6`, `python3 >= 3.12`, `curl`, `openssl`), operator IAM roles below, and one-time Google Auth Platform setup (for `external_alb_iap`). | `terraform/terraform.tfvars` (`project_id`, `deploy_mode`, `exposure_mode`, `iap_allowed_members`). |
| GitHub Fork and Cloud Build 2nd-Gen CI/CD | Optional | Fork of this repository and a Cloud Build 2nd-gen GitHub host connection with the forked repository linked in your target region. | `enable_github_triggers = true`, `github_repo_uri`, `github_trigger_branch_regex`. |
| Act 1 (Optional): Backlog MCP and Grounding Docs | Optional | Personal access token stored in Secret Manager (`<prefix>-github-pat`) and callers listed for Cloud Run invocation; reference specs live in `docs/drive-grounding/`. | `scripts/bootstrap.sh --include-mcp`, `enable_backlog_mcp = true`, `mcp_authorized_invokers`. |
| Act 2 (Optional): Shift-Left PR Security Gates | Optional | Wiz service account credentials in `<prefix>-wiz-client-id` and `<prefix>-wiz-client-secret` for Wiz scans; verified CodeMender `cm` archive uploaded to `<prefix>-tools` for SARIF scans. | Cloud Build substitutions `_ENABLE_WIZ` and `_ENABLE_CODEMENDER` (`auto`, `true`, `false`), plus `enable_codemender_tools_repo = true` for CodeMender. |
| Act 3 (Optional): Runtime AI Security and CDR Subscribers | Optional | Core `v3` already deploys Model Armor, Cloud DLP, structured Cloud Logging, and the audit sink to `<prefix>-wiz-audit-topic` / `<prefix>-wiz-audit-sub`. Add an external Wiz CDR or Google SecOps subscriber only if you want live downstream ingestion. | Optionally set `manage_project_audit_configs = true` on dedicated projects to enable project-wide Data Access audit logs for AI and data APIs. |

### Local Tooling

- `gcloud` CLI authenticated (`gcloud auth login` and `gcloud auth application-default login`)
- `terraform >= 1.6.0`
- `python3 >= 3.12`
- `curl` and `openssl`
- Google Cloud Build builds and pushes all container images remotely; local Docker is not required.

### GCP Project, Billing, and Networking

- A billing-enabled GCP project. Use a dedicated project when possible so VPC CIDRs (`10.28.0.0/24`, `10.28.16.0/20`, `10.28.2.0/23`) do not collide with existing workloads and teardown stays isolated.
- If deploying into a shared project, keep `manage_project_audit_configs = false` (default) and verify CIDR availability with `scripts/preflight.sh`.

### Operator IAM Roles

The deploying principal needs Project Owner or these non-primitive roles during bootstrap and Terraform apply:

- `roles/serviceusage.serviceUsageAdmin`, `roles/iam.serviceAccountAdmin`, `roles/resourcemanager.projectIamAdmin`
- `roles/compute.networkAdmin`, `roles/compute.loadBalancerAdmin`, `roles/compute.securityAdmin`, `roles/iap.admin`
- `roles/cloudsql.admin`, `roles/run.admin`, `roles/storage.admin`, `roles/artifactregistry.admin`
- `roles/secretmanager.admin`, `roles/pubsub.admin`, `roles/logging.configWriter`
- `roles/dlp.admin`, `roles/modelarmor.admin`, `roles/discoveryengine.admin`, `roles/cloudbuild.builds.editor`

### Required GCP APIs

`scripts/bootstrap.sh` enables the 6 bootstrap APIs (`serviceusage`, `cloudresourcemanager`, `iam`, `storage`, `artifactregistry`, `cloudbuild`). Terraform enables the remaining runtime APIs automatically: `aiplatform`, `cloudtrace`, `compute`, `containerscanning`, `discoveryengine`, `dlp`, `iap`, `logging`, `modelarmor`, `pubsub`, `run`, `secretmanager`, `servicenetworking`, and `sqladmin`.

### GCP Organization Policy Compatibility

| Organization Policy | Compatibility Notes |
| :--- | :--- |
| `compute.restrictLoadBalancerCreationForTypes` | `external_alb_iap` requires `GLOBAL_EXTERNAL_MANAGED_HTTP_HTTPS`. If your org restricts to `in:INTERNAL`, use `exposure_mode = "internal_alb"` or `"proxy_only"`. |
| `run.allowedIngress` | All Cloud Run services use `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER`, satisfying `is:internal-and-cloud-load-balancing`. |
| `iam.allowedPolicyMemberDomains` | Compatible. `external_alb_iap`, `internal_alb`, and `proxy_only` grant access only to explicitly listed principals in `iap_allowed_members` (never `allUsers`). |
| `iam.disableServiceAccountKeyCreation` | Compliant. Zero JSON service account keys are created or mounted. |
| `sql.restrictPublicIp` & `sql.restrictAuthorizedNetworks` | Compliant. Cloud SQL disables IPv4 and connects exclusively over Private Service Access. |
| `storage.publicAccessPrevention` & `storage.uniformBucketLevelAccess` | Compliant. Every bucket enforces UBLA and `public_access_prevention = "enforced"`. |

### OAuth, IAP, and Domains

- Same-organization access: leave `iap_oauth2_client_id` and `iap_oauth2_client_secret` empty to use Google-managed OAuth on the backend service, and populate `iap_allowed_members` with organization accounts (for example `["user:operator@example.com"]`).
- Cross-organization access: create an External OAuth 2.0 Web Client in Google Auth Platform with redirect URI `https://iap.googleapis.com/v1/oauth/clientIds/<CLIENT_ID>:handleRedirect` and pass `iap_oauth2_client_id` and `iap_oauth2_client_secret`.
- Domains: setting `custom_domain` (and optionally `cloud_dns_managed_zone` to automate A records) avoids public CA rate limits and wildcard domain restrictions associated with the default `nip.io` fallback.

## Quickstart

Set your target project and region once:

```bash
export GCP_PROJECT_ID="<YOUR_PROJECT_ID>"
export GCP_REGION="us-central1"
```

### 1. Preflight

Check local tooling, authentication, billing, CIDR availability, and effective Org Policies:

```bash
scripts/preflight.sh --project "${GCP_PROJECT_ID}" --region "${GCP_REGION}"
```

### 2. Bootstrap

Enable bootstrap APIs, create the remote Terraform state bucket, CI/CD service account, Artifact Registry repository, and build initial container images remotely on Cloud Build:

```bash
scripts/bootstrap.sh --project "${GCP_PROJECT_ID}" --region "${GCP_REGION}"
```

For `deploy_mode = "side_by_side"`, run `scripts/bootstrap.sh --project "${GCP_PROJECT_ID}" --region "${GCP_REGION}" --deploy-mode side_by_side` (add `--include-mcp` if enabling `mcp_backlog_server`). That command exports `v1` and `v3` via `git archive` into isolated temporary directories and submits two Cloud Build jobs in parallel so `v1` and `v3` images build from their own Git branches without cross-contaminating code. Single-mode runs (`--deploy-mode v1` or `v3`) build from your working tree when your checked-out branch matches, and automatically export the target branch via `git archive` when it does not.

### One-Time Console Prerequisite: Google Auth Platform (Branding / Audience)

Required once per GCP project before Step 3 when `exposure_mode = "external_alb_iap"` (default). Skip this step if you use `internal_alb`, `proxy_only`, or `external_alb_public_demo`.

Google Cloud retired the legacy programmatic OAuth brand creation API, so Terraform cannot initialize the project's OAuth consent screen. If you run `scripts/deploy.sh` first, enabling IAP on the External ALB backend service fails until Branding and Audience are initialized in Google Cloud Console:

1. Open Google Cloud Console, select `${GCP_PROJECT_ID}`, and navigate to Google Auth Platform -> Overview (or Branding and Audience).
2. Click Get started, enter an application name and user support email, and set Audience to Internal (for same-organization Google-managed OAuth) or External (for cross-organization access with a custom OAuth 2.0 Web Client).
3. Enter a developer contact email, accept the Google API Services User Data Policy notice, and save.
4. Only if using External Audience: open Clients, create a Web application OAuth 2.0 client with authorized redirect URI `https://iap.googleapis.com/v1/oauth/clientIds/<CLIENT_ID>:handleRedirect`, and set `iap_oauth2_client_id` and `iap_oauth2_client_secret` in `terraform/terraform.tfvars`.

### 3. Configure and Deploy

Copy the example variables file and fill in `project_id`, `iap_allowed_members`, and optional `custom_domain` / `cloud_dns_managed_zone`:

```bash
cp terraform/terraform.tfvars.example terraform/terraform.tfvars
$EDITOR terraform/terraform.tfvars

scripts/deploy.sh \
  --project "${GCP_PROJECT_ID}" \
  --region "${GCP_REGION}" \
  --var-file terraform/terraform.tfvars
```

Google-managed SSL certificates typically finish provisioning within 10 to 20 minutes after DNS points to the external IP.

### 4. Seed Database, Sample PDFs, and Clinical Protocols

Apply `db/migrations/V001..V003`, generate and upload the 7 clinical authorization PDFs, upload the 6 protocol documents from `docs/clinical-protocols/`, and trigger the Vertex AI Search import:

```bash
scripts/seed_data.sh \
  --project "${GCP_PROJECT_ID}" \
  --region "${GCP_REGION}" \
  --cleanup-migrations-bucket
```

### 5. Verify

Check HTTP->HTTPS 301 redirect, TLS >= 1.2 enforcement, IAP redirect, direct `*.run.app` 404 edge block, Cloud Armor SQLi 403 block, and `/healthz` + `/readyz`:

```bash
scripts/verify.sh --project "${GCP_PROJECT_ID}" --region "${GCP_REGION}"
```

### 6. Teardown (Zero-Residue)

Preview the prefix-guarded teardown plan first, then execute with explicit project confirmation:

```bash
scripts/teardown.sh --project "${GCP_PROJECT_ID}" --region "${GCP_REGION}" --dry-run

scripts/teardown.sh \
  --project "${GCP_PROJECT_ID}" \
  --confirm-project "${GCP_PROJECT_ID}" \
  --region "${GCP_REGION}"
```

Equivalent `Makefile` shortcuts are available for every step (`make preflight`, `make bootstrap`, `make deploy`, `make seed`, `make verify`, `make teardown-dry-run`, `make teardown`, passing `PROJECT_ID=<YOUR_PROJECT_ID>`).

## Local Development and Tests

```bash
# Run unit, 5-ring guardrail, IAP JWT, and repo hygiene tests
make test

# Validate Terraform HCL formatting/config and bash script syntax
make validate

# Start the local web portal (SQLite mirror, REQUIRE_IAP_JWT=false by default)
make run-local

# Start the optional Backlog MCP server locally
uvicorn mcp_backlog_server.server:app --host 127.0.0.1 --port 8090
```
