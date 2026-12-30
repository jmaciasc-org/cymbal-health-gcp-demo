# CONTEXT.md -- Cymbal Health Clinical Authorizations Portal (v1.0.0)

## 1. Proposito del Sistema

**Cymbal Health (`v1.0.0`)** es una plataforma hospitalaria de gestion de autorizaciones clinicas, codificacion normativa **CUPS / CIE-10** y emision de soportes medicos firmados en PDF sobre **Google Cloud**, sin componentes de IA generativa.

---

## 2. Estandar Obligatorio de UX y Construccion de Software

1. **Cero Emojis (`0% Emojis`):** Prohibido el uso de emojis Unicode en HTML, CSS, JavaScript, Python, logs (`CM_PLAIN=true`), scripts, comentarios o documentacion Markdown. Solo se utilizan indicadores CSS tipograficos e iconos SVG geometricos monocromaticos.
2. **Texto Minimo en Pantalla:** La vista principal mantiene etiquetas de resumen de **3 a 5 palabras** y una tabla operativa limpia sin bloques densos de texto.
3. **Interaccion por Modales:** La emision de nuevas autorizaciones y la visualizacion de ordenes PDF se abren en ventanas modales accesibles (`role="dialog"`, `aria-modal="true"`) sin saturar ni recargar la vista principal, y sin botones de prueba ni conmutadores artificiales en la interfaz clinica.

---

## 3. Arquitectura Base (`v1.0.0`)

```text
[Profesionales de Salud / Auditores IPS]
        |
        v  HTTPS (TLS 1.2+ MODERN SSL Policy + HTTP->HTTPS 301)
[Global External Application Load Balancer + Cloud Armor WAF + Backend-Service IAP]
        |  (o modos alternativos internal_alb / proxy_only)
        v  INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER + IAP SA roles/run.invoker
[Tier 1 Cloud Run: <prefix>-web-portal-v1] (SA: <prefix>-portal-sa, UID 10001)
        |  VPC Egress: PRIVATE_RANGES_ONLY
        |  Verificacion criptografica IAP JWT (REQUIRE_IAP_JWT=true)
        |
        +---> [Cloud SQL PostgreSQL 15: <prefix>-pg-main] (IP Privada PSA + IAM DB Auth)
        +---> [Cloud Storage Privado: <prefix>-soportes-*] (UBLA + PAP, Ordenes PDF CUPS/CIE-10)
```

---

## 4. Invariantes de Red, IAP, Minimo Privilegio y Contenedores

1. **Ingress uniforme en Cloud Run (`INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER`):** El servicio `web-portal-v1` declara `ingress = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"`. No se permite `INGRESS_TRAFFIC_ALL` ni `INGRESS_TRAFFIC_INTERNAL_ONLY`, asegurando rechazo directo `HTTP 404` en `*.run.app` en cumplimiento de `run.allowedIngress`.
2. **Egress de Direct VPC (`PRIVATE_RANGES_ONLY`):** El portal `web-portal-v1` enruta trafico privado hacia Cloud SQL (`10.28.16.0/20`) sobre la VPC privada sin requerir Cloud NAT.
3. **Autenticacion en borde y verificacion criptografica IAP JWT (`backend/iap_auth.py`):**
   - Bajo `exposure_mode = "external_alb_iap"` (valor por defecto), el backend service activa IAP, Cloud Run exige invocacion autenticada (`invoker_iam_disabled = false`) con `roles/run.invoker` otorgado exclusivamente al agente de servicio de IAP (`service-<project_number>@gcp-sa-iap.iam.gserviceaccount.com`) y Terraform inyecta `REQUIRE_IAP_JWT=true` junto con `IAP_EXPECTED_AUDIENCE=/projects/<project_number>/global/backendServices/<backend_id>`.
   - FastAPI valida la firma del encabezado `x-goog-iap-jwt-assertion` contra `https://www.gstatic.com/iap/verify/public_key-jwk`, verifica el emisor `https://cloud.google.com/iap` y la audiencia esperada, y responde `HTTP 401` ante tokens ausentes o invalidos preservando los encabezados de seguridad (`X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`).
   - Las sondas `/healthz` y `/readyz` permanecen exentas de verificacion JWT en la aplicacion para no romper controles de salud.
   - Los endpoints `/api/config` y `/api/orders/{order_code}` redactan identificadores internos de infraestructura GCP para solicitudes no autenticadas, salvo configuracion explicita `EXPOSE_INFRA_METADATA=true` o sesion verificada por IAP.
4. **Identidades Dedicadas y Cero Credenciales Estaticas (`0% Static Keys`):**
   - Service Accounts dedicadas (`<prefix>-portal-sa`, `<prefix>-cicd-sa`) sin roles primitivos (`roles/owner`, `roles/editor`, `roles/viewer`) ni Service Accounts predeterminadas.
   - Autenticacion 100% basada en **Application Default Credentials (ADC)** e **IAM Database Authentication** hacia **Cloud SQL for PostgreSQL 15** (solo IP privada) y **Cloud Storage** privado (`public_access_prevention = enforced`, `uniform_bucket_level_access = true`).
5. **Limites de Escalado, Migraciones y Ley 1581 de 2012:**
   - Cloud Run fija `min_instance_count = 0`, `max_instance_count` acotado (`5` por defecto) y `timeout = "60s"`, en contenedores no-root (`USER 10001:10001` con `HEALTHCHECK`).
   - El esquema SQL, los roles de minimo privilegio y los registros semilla residen unicamente en `db/migrations/V001..V002`.
   - Consultas SQL 100% parametrizadas sobre la vista autorizada `clinical_orders_public_v` (`confidential = 0`) con enmascaramiento automatico de documentos (`CC ***XXXX`).
