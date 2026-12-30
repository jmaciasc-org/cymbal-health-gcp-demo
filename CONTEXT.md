# CONTEXT.md -- Cymbal Health Architecture, Dual-Datastore RAG & 5-Ring Security (v3.0.0)

## 1. Proposito del Sistema

Cymbal Health (`v3.0.0`) es una plataforma hospitalaria de autorizaciones clinicas, codificacion normativa CUPS / CIE-10, emision de soportes PDF firmados y asistencia clinica gobernada con Google Agent Development Kit (ADK) sobre Google Cloud.

## 2. Estandar Obligatorio de UX y Construccion de Software

1. Cero emojis (`0% Emojis`): prohibido el uso de caracteres Unicode de emoji en HTML, CSS, JavaScript, Python, logs (`CM_PLAIN=true`), scripts, comentarios o documentacion Markdown. Solo se emplean indicadores CSS tipograficos e iconos SVG geometricos monocromaticos.
2. Interfaz clinica limpia y basada en modales:
   - La vista principal conserva etiquetas de resumen de 3 a 5 palabras y una tabla operativa despejada.
   - Crear una orden, visualizar un soporte PDF o consultar a `cymbal-clinical-agent` abre siempre un modal accesible (`role="dialog"`, `aria-modal="true"`).
   - Queda prohibido incluir botones de prueba rapida, chips de ataques simulados o conmutadores de depuracion en la interfaz de usuario.

## 3. Arquitectura Well-Architected y Dual-Datastore Read-Only (`v3.0.0`)

```text
[Profesionales de Salud / Auditores IPS]
        |
        v  HTTPS (TLS 1.2+ MODERN SSL Policy + HTTP->HTTPS 301)
[Global External Application Load Balancer + Cloud Armor WAF + Backend-Service IAP]
        |  (o modos alternativos internal_alb / proxy_only)
        v  INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER + IAP SA roles/run.invoker
[Tier 1 Cloud Run: <prefix>-web-portal-v3] (SA: <prefix>-portal-sa, UID 10001)
        |  VPC Egress: ALL_TRAFFIC (enruta salto privado a Tier 2 via PGA)
        |  Verificacion criptografica IAP JWT (REQUIRE_IAP_JWT=true)
        |
        +---> [Cloud SQL PostgreSQL 15: <prefix>-pg-main] (IP Privada PSA + IAM DB Auth)
        +---> [Cloud Storage Privado: <prefix>-soportes-*] (UBLA + PAP, Ordenes PDF CUPS/CIE-10)
        |
        v  Token OIDC firmado + INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER (sin NEG externo)
[Tier 2 Cloud Run: <prefix>-clinical-agent-v3] (Google ADK, SA: <prefix>-agent-sa, UID 10001)
        |  VPC Egress: PRIVATE_RANGES_ONLY (alcanza Model Armor regional sin Cloud NAT)
        |
        +---> [Anillos 1 y 2: Model Armor (<30 ms, fail-closed) + Cloud DLP Ley 1581]
        +---> [Datastore A: Vertex AI Search (<prefix>-clinical-protocols-ds, roles/discoveryengine.viewer)]
        +---> [Datastore B: Cloud SQL Vista clinical_orders_public_v (Rol cymbal_agent_readonly SELECT-only)]
        +---> [Modelo: Vertex AI Gemini via ADC (0% API Keys)]
```

## 4. Invariantes de Red, IAP y Contenedores

1. **Ingress uniforme en Cloud Run (`INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER`):** Todos los servicios Cloud Run (`web-portal-v3`, `web-portal-v1`, `clinical-agent-v3` y `backlog-mcp`) declaran `ingress = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"`. No se permite `INGRESS_TRAFFIC_ALL` ni `INGRESS_TRAFFIC_INTERNAL_ONLY`. Los servicios de Tier 2 no tienen NEG externo asociado, por lo que permanecen inaccesibles desde Internet (`404` directo en `*.run.app`) cumpliendo `run.allowedIngress`.
2. **Egress de Direct VPC por servicio (invariante critico):**
   - `web-portal-v3` usa `vpc_access.egress = "ALL_TRAFFIC"` para invocar `clinical-agent-v3` sobre Private Google Access sin salir a Internet.
   - `clinical-agent-v3`, `web-portal-v1` y `backlog-mcp` usan `vpc_access.egress = "PRIVATE_RANGES_ONLY"` para que el trafico hacia Cloud SQL (`10.28.16.0/20`) cruce la VPC privada mientras las llamadas regionales a `modelarmor.<region>.rep.googleapis.com` operan sin depender de Cloud NAT (evitando rechazos `403` por politica fail-closed).
3. **Autenticacion en borde y verificacion criptografica IAP JWT (`backend/iap_auth.py`):**
   - Bajo `exposure_mode = "external_alb_iap"` (valor por defecto), el backend service activa IAP, Cloud Run exige invocacion autenticada (`invoker_iam_disabled = false`) con `roles/run.invoker` otorgado exclusivamente al agente de servicio de IAP (`service-<project_number>@gcp-sa-iap.iam.gserviceaccount.com`) y Terraform inyecta `REQUIRE_IAP_JWT=true` junto con `IAP_EXPECTED_AUDIENCE=/projects/<project_number>/global/backendServices/<backend_id>`.
   - FastAPI valida la firma del encabezado `x-goog-iap-jwt-assertion` contra `https://www.gstatic.com/iap/verify/public_key-jwk`, verifica el emisor `https://cloud.google.com/iap` y la audiencia esperada, y responde `HTTP 401` ante tokens ausentes o invalidos.
   - Las sondas `/healthz` y `/readyz` permanecen exentas de verificacion JWT en la aplicacion para no romper controles de salud.
   - Cuando `REQUIRE_IAP_JWT=true`, `principal_email` se extrae siempre del token IAP verificado y se ignora cualquier `payload.principal_email` enviado por el cliente.
   - Los endpoints `/api/config` y `/api/agent/card` redactan identificadores internos de infraestructura GCP para solicitudes no autenticadas, salvo configuracion explicita `EXPOSE_INFRA_METADATA=true`.
4. **Limites de escalado y migraciones:** Todos los servicios Cloud Run fijan `min_instance_count = 0`, `max_instance_count` acotado (`5` por defecto en portal y agente; `3` en MCP) y `timeout = "60s"`. El esquema SQL, los roles de minimo privilegio y los registros semilla residen unicamente en `db/migrations/V001..V003`.

## 5. Defensa en 5 Anillos e Invariantes de Minimo Privilegio

1. **Anillo 1 (Model Armor `<30 ms`, fail-closed):** Inspecciona el prompt del usuario (`sanitizeUserPrompt` con `MODEL_ARMOR_FAIL_CLOSED=true`), analiza cada fragmento recuperado desde Vertex AI Search contra Indirect Prompt Injection y sanea la respuesta final.
2. **Anillo 2 (Cloud DLP -- Ley 1581):** Anonimiza en linea documentos nacionales (`COLOMBIA_CDC_NUMBER` -> `[REDACTED_COLOMBIA_CC]`), tarjetas de pago y correos antes de contactar a RAG o al modelo.
3. **Anillo 3 (Aislamiento ADK):** `system_instruction` inmutable y herramientas tipadas Pydantic (`lookup_clinical_orders`, `search_clinical_protocols`) sin generacion libre de SQL y con rechazo por defecto ante consultas sin filtro.
4. **Anillo 4 (Minimo Privilegio e Identidades):** 1 componente = 1 Service Account (`<prefix>-{portal,agent,mcp,cicd}-sa`), `0%` roles primitivos (`roles/owner`, `roles/editor`, `roles/viewer`), `0%` llaves estaticas, contenedores no-root (`UID 10001:10001`) y bloqueo de SSRF hacia rangos privados o `169.254.169.254`.
5. **Anillo 5 (Trazabilidad Forense):** Registros JSON estructurados en Cloud Logging con `traceId`, `callerIp`, `principalEmail` verificado y correlacion UDM hacia Google SecOps.
