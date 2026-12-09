#!/usr/bin/env bash
# =============================================================================
# threatfeed-add-domain.sh — Wazuh Active Response (server-side)
#
# Envía un dominio al Threat Feed Service. Se ejecuta en el MANAGER
# (location: server), no en el agente. Dos modos:
#
#   1. AUTOMÁTICO (regla del grupo ar_block_domain): sin argumentos. Toma el
#      dominio de la alerta y lo añade como permanent. Campos, por prioridad:
#        data.win.eventdata.queryName  → Sysmon Event ID 22 (DNS query)
#        data.dns.question.name        → Suricata dns
#        data.query                    → decoders genericos
#        data.hostname                 → varios decoders
#        data.url / data.http.url      → extrae host de la URL
#
#   2. MANUAL (API de Wazuh, PUT /active-response): "arguments" = [dominio, duración, comentario]
#        dominio    obligatorio
#        duración   "permanente" (por defecto), segundos (3600) o con unidad (30m, 1h, 24h, 7d)
#        comentario texto libre (opcional)
#      Sin deduplicación (es una acción explícita del analista). Ver api_threatfeed.txt
#
# Despliegue:
#   cp threatfeed-add-domain.sh /var/ossec/active-response/bin/
#   chmod 750 /var/ossec/active-response/bin/threatfeed-add-domain.sh
#   chown root:wazuh /var/ossec/active-response/bin/threatfeed-add-domain.sh
#
# Requiere /var/ossec/etc/threatfeed.conf (igual que threatfeed-add-ip.sh).
# THREATFEED_DEDUP_WINDOW aplica al modo automático: una ráfaga de consultas DNS
# al mismo dominio solo cuenta una vez por incidente.
# =============================================================================

set -euo pipefail

CONF_FILE="/var/ossec/etc/threatfeed.conf"
LOG_FILE="/var/ossec/logs/active-responses.log"
DEDUP_DIR="/tmp/threatfeed_dedup"
SCRIPT="threatfeed-add-domain"

log() { echo "$(date '+%Y/%m/%d %H:%M:%S') $SCRIPT: $*" >> "$LOG_FILE"; }

# ── Configuracion ─────────────────────────────────────────────────────────────
if [[ ! -f "$CONF_FILE" ]]; then
    log "ERROR: $CONF_FILE no encontrado."
    exit 1
fi
# shellcheck source=/dev/null
source "$CONF_FILE"
if [[ -z "${THREATFEED_HOST:-}" || -z "${THREATFEED_API_KEY:-}" ]]; then
    log "ERROR: THREATFEED_HOST o THREATFEED_API_KEY no definidos en $CONF_FILE"
    exit 1
fi
DEDUP_WINDOW="${THREATFEED_DEDUP_WINDOW:-300}"

# ── Leer el JSON de wazuh-execd y preparar la petición (un solo paso de Python) ─
PAYLOAD_FILE="/tmp/threatfeed_dom_payload_$$.json"
RESP_FILE="/tmp/threatfeed_dom_response_$$.json"
trap 'rm -f "$PAYLOAD_FILE" "$RESP_FILE"' EXIT

# wazuh-execd envía la alerta como UNA línea JSON por stdin y NO cierra stdin
# (el protocolo admite diálogo check_keys -> continue/abort). Leer solo esa línea:
# con `cat` el script se queda colgado y bloquea la cola execq de TODAS las AR.
INPUT=""
IFS= read -r -t 5 INPUT || true

INFO=$(PAYLOAD_FILE="$PAYLOAD_FILE" python3 -c '
import json, os, re, sys, urllib.parse

DOMINIO_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")

def host_de_url(url):
    try:
        return urllib.parse.urlparse(str(url)).hostname or ""
    except Exception:
        return ""

d = json.load(sys.stdin)
accion = str(d.get("command", "add"))
par = d.get("parameters", {}) or {}
args = [str(a).strip() for a in (par.get("extra_args") or []) if str(a).strip()]
alerta = par.get("alert", {}) or {}
regla = alerta.get("rule", {}) or {}

if args:                                   # ── MANUAL (API) ──
    modo, dominio = "manual", args[0]
    dur = args[1].lower() if len(args) > 1 else "permanente"
    comentario = " ".join(args[2:]) or "Alta manual por API de Wazuh"
    if dur in ("permanente", "permanent", "perm", "0"):
        entry, segundos, etiqueta = "permanent", None, "permanent"
    else:
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}
        segundos = int(dur[:-1]) * mult[dur[-1]] if dur[-1:] in mult else int(dur)
        entry, etiqueta = "temporary", f"temporary {segundos}s"
    origen, rid = "wazuh-api-manual", "manual"
    comentario = f"Wazuh API (manual) | {comentario}"
else:                                      # ── AUTOMÁTICO (regla) ──
    modo = "auto"
    data = alerta.get("data", {}) or {}
    candidatos = [
        ((data.get("win") or {}).get("eventdata") or {}).get("queryName", ""),
        ((data.get("dns") or {}).get("question") or {}).get("name", ""),
        data.get("query", ""),
        data.get("hostname", ""),
        host_de_url(data.get("url", "")),
        host_de_url((data.get("http") or {}).get("url", "")),
    ]
    dominio = next((str(c).strip().rstrip(".") for c in candidatos
                    if DOMINIO_RE.match(str(c).strip().rstrip("."))), "")
    nivel = regla.get("level", 10)
    entry, segundos, etiqueta = "permanent", None, "permanent"
    origen, rid = "wazuh-ar", str(regla.get("id", "unknown"))
    desc = str(regla.get("description", ""))[:200]
    comentario = f"Wazuh AR | Regla {rid} (nivel {nivel}) | {desc}"

dominio = dominio.lower().rstrip(".")
if not dominio or not DOMINIO_RE.match(dominio):
    marca = dominio or "-"
    print(f"{accion}\t{modo}\t{marca}\tINVALIDO\t{rid}")
    sys.exit(0)

payload = {"element": dominio, "data_type": "domain", "entry_type": entry,
           "source": origen, "comment": comentario[:500]}
if segundos:
    payload["duration_seconds"] = segundos
with open(os.environ["PAYLOAD_FILE"], "w") as f:
    json.dump(payload, f)
print(f"{accion}\t{modo}\t{dominio}\t{etiqueta}\t{rid}")
' <<< "$INPUT" 2>>"$LOG_FILE") || { log "ERROR: no se pudo leer el JSON de entrada (¿python3 disponible?)"; exit 1; }

IFS=$'\t' read -r ACTION MODO ELEMENTO ETIQUETA RULE_ID <<< "$INFO"

[[ "$ACTION" != "add" ]] && exit 0

if [[ "$ETIQUETA" == "INVALIDO" ]]; then
    log "Dominio no encontrado o no valido ('$ELEMENTO', modo $MODO, regla $RULE_ID). Saliendo."
    exit 0
fi

# ── Deduplicacion (solo modo automatico) ──────────────────────────────────────
DEDUP_FILE=""
if [[ "$MODO" == "auto" ]] && (( DEDUP_WINDOW > 0 )); then
    mkdir -p "$DEDUP_DIR"
    find "$DEDUP_DIR" -mmin +1440 -delete 2>/dev/null || true
    DEDUP_FILE="$DEDUP_DIR/dom_$(printf '%s' "$ELEMENTO" | md5sum | cut -d' ' -f1)"
    if [[ -f "$DEDUP_FILE" ]]; then
        ELAPSED=$(( $(date +%s) - $(cat "$DEDUP_FILE" 2>/dev/null || echo 0) ))
        if (( ELAPSED < DEDUP_WINDOW )); then
            log "DEDUP: $ELEMENTO ignorado (reportado hace ${ELAPSED}s, ventana=${DEDUP_WINDOW}s | regla=$RULE_ID)"
            exit 0
        fi
    fi
fi

# ── Enviar al Threat Feed Service ─────────────────────────────────────────────
HTTP_STATUS=$(curl -s --connect-timeout 5 --max-time 10 -o "$RESP_FILE" -w "%{http_code}" \
    -X POST "$THREATFEED_HOST/api/feed" \
    -H "X-API-Key: $THREATFEED_API_KEY" \
    -H "Content-Type: application/json" \
    --data @"$PAYLOAD_FILE" 2>/dev/null) || true
HTTP_STATUS="${HTTP_STATUS:-000}"

if [[ "$HTTP_STATUS" == "200" ]]; then
    RESUMEN=$(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
n = d.get("occurrences_count", "?")
print(f"ocurrencias={n}")
' "$RESP_FILE" 2>/dev/null || echo "ocurrencias=?")
    log "OK ($MODO): $ELEMENTO → $ETIQUETA | $RESUMEN | regla=$RULE_ID"
    [[ -n "$DEDUP_FILE" ]] && date +%s > "$DEDUP_FILE"
else
    log "ERROR HTTP $HTTP_STATUS ($MODO): $ELEMENTO | regla=$RULE_ID | $(head -c 300 "$RESP_FILE" 2>/dev/null)"
fi
exit 0
