#!/usr/bin/env bash
# =============================================================================
# threatfeed-add-ip.sh — Wazuh Active Response (server-side)
#
# Envía una IP (o CIDR) al Threat Feed Service. Se ejecuta en el MANAGER
# (location: server), no en el agente. Dos modos:
#
#   1. AUTOMÁTICO (regla del grupo ar_block): sin argumentos. Toma la IP de la
#      alerta (data.srcip…) y la duración según el nivel:
#        nivel < 14 → temporary 3600 s (1 h)   ·   nivel >= 14 → temporary 86400 s (24 h)
#      Reincidencias >= THRESHOLD_PROMOTION → el servicio la promueve a permanent.
#
#   2. MANUAL (API de Wazuh, PUT /active-response): "arguments" = [ip, duración, comentario]
#        ip         IP o CIDR (obligatorio)
#        duración   segundos (3600), con unidad (30m, 1h, 24h, 7d) o "permanente"
#                   (opcional; por defecto 24h)
#        comentario texto libre (opcional)
#      Sin deduplicación (es una acción explícita del analista). Ver api_threatfeed.txt
#
# Despliegue:
#   cp threatfeed-add-ip.sh /var/ossec/active-response/bin/
#   chmod 750 /var/ossec/active-response/bin/threatfeed-add-ip.sh
#   chown root:wazuh /var/ossec/active-response/bin/threatfeed-add-ip.sh
#
# Configuracion — /var/ossec/etc/threatfeed.conf:
#   THREATFEED_HOST="http://10.0.0.100:8000"
#   THREATFEED_API_KEY="tu-clave-aqui"
#   THREATFEED_DEDUP_WINDOW="300"   # segundos entre reportes AUTOMÁTICOS del mismo elemento
#                                   # (evita que una rafaga de alertas promueva la IP a
#                                   # permanent de golpe). 0 = dedup desactivado.
# =============================================================================

set -euo pipefail

CONF_FILE="/var/ossec/etc/threatfeed.conf"
LOG_FILE="/var/ossec/logs/active-responses.log"
DEDUP_DIR="/tmp/threatfeed_dedup"
SCRIPT="threatfeed-add-ip"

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
# Salida: una línea "accion<TAB>modo<TAB>elemento<TAB>etiqueta<TAB>regla" y el payload
# JSON en $PAYLOAD_FILE (json.dumps: sin problemas de comillas en el comentario).
PAYLOAD_FILE="/tmp/threatfeed_payload_$$.json"
RESP_FILE="/tmp/threatfeed_response_$$.json"
trap 'rm -f "$PAYLOAD_FILE" "$RESP_FILE"' EXIT

# wazuh-execd envía la alerta como UNA línea JSON por stdin y NO cierra stdin
# (el protocolo admite diálogo check_keys -> continue/abort). Leer solo esa línea:
# con `cat` el script se queda colgado y bloquea la cola execq de TODAS las AR.
INPUT=""
IFS= read -r -t 5 INPUT || true

INFO=$(PAYLOAD_FILE="$PAYLOAD_FILE" python3 -c '
import ipaddress, json, os, sys

d = json.load(sys.stdin)
accion = str(d.get("command", "add"))
par = d.get("parameters", {}) or {}
args = [str(a).strip() for a in (par.get("extra_args") or []) if str(a).strip()]
alerta = par.get("alert", {}) or {}
regla = alerta.get("rule", {}) or {}

def es_ip(v):
    try:
        ipaddress.ip_network(v, strict=False)
        return True
    except ValueError:
        return False

if args:                                   # ── MANUAL (API) ──
    modo, elemento = "manual", args[0]
    dur = args[1].lower() if len(args) > 1 else "86400"
    comentario = " ".join(args[2:]) or "Alta manual por API de Wazuh"
    if dur in ("permanente", "permanent", "perm", "0"):
        entry, segundos, etiqueta = "permanent", None, "permanent"
    else:
        # segundos (3600) o con unidad: 30m, 1h, 24h, 7d
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}
        segundos = int(dur[:-1]) * mult[dur[-1]] if dur[-1:] in mult else int(dur)
        entry, etiqueta = "temporary", f"temporary {segundos}s"
    origen, rid = "wazuh-api-manual", "manual"
    comentario = f"Wazuh API (manual) | {comentario}"
else:                                      # ── AUTOMÁTICO (regla) ──
    modo = "auto"
    data = alerta.get("data", {}) or {}
    elemento = ""
    for campo in ("srcip", "src_ip", "win.eventdata.ipAddress", "win.eventdata.sourceIp"):
        v = data
        for k in campo.split("."):
            v = v.get(k, {}) if isinstance(v, dict) else {}
        if isinstance(v, str) and v:
            elemento = v
            break
    if not elemento and isinstance(alerta.get("srcip"), str):
        elemento = alerta["srcip"]        # alerta "plana" (algunas llamadas por API)
    nivel = int(regla.get("level", 10) or 10)
    segundos = 86400 if nivel >= 14 else 3600
    entry, etiqueta = "temporary", ("24h" if nivel >= 14 else "1h")
    origen, rid = "wazuh-ar", str(regla.get("id", "unknown"))
    desc = str(regla.get("description", ""))[:200]
    comentario = f"Wazuh AR | Regla {rid} (nivel {nivel}) | {desc}"

if not elemento or not es_ip(elemento):
    marca = elemento or "-"
    print(f"{accion}\t{modo}\t{marca}\tINVALIDO\t{rid}")
    sys.exit(0)

tipo = "cidr" if "/" in elemento else "ip"
payload = {"element": elemento, "data_type": tipo, "entry_type": entry,
           "source": origen, "comment": comentario[:500]}
if segundos:
    payload["duration_seconds"] = segundos
with open(os.environ["PAYLOAD_FILE"], "w") as f:
    json.dump(payload, f)
print(f"{accion}\t{modo}\t{elemento}\t{etiqueta}\t{rid}")
' <<< "$INPUT" 2>>"$LOG_FILE") || { log "ERROR: no se pudo leer el JSON de entrada (¿python3 disponible?)"; exit 1; }

IFS=$'\t' read -r ACTION MODO ELEMENTO ETIQUETA RULE_ID <<< "$INFO"

# Solo el alta: el TTL lo gestiona el Threat Feed de forma nativa
[[ "$ACTION" != "add" ]] && exit 0

if [[ "$ETIQUETA" == "INVALIDO" ]]; then
    log "IP no encontrada o no valida ('$ELEMENTO', modo $MODO, regla $RULE_ID). Saliendo."
    exit 0
fi

# ── Deduplicacion (solo modo automatico) ──────────────────────────────────────
# Una rafaga de alertas del mismo ataque solo cuenta UNA vez por ventana.
DEDUP_FILE=""
if [[ "$MODO" == "auto" ]] && (( DEDUP_WINDOW > 0 )); then
    mkdir -p "$DEDUP_DIR"
    find "$DEDUP_DIR" -mmin +1440 -delete 2>/dev/null || true
    DEDUP_FILE="$DEDUP_DIR/ip_$(printf '%s' "$ELEMENTO" | md5sum | cut -d' ' -f1)"
    if [[ -f "$DEDUP_FILE" ]]; then
        ELAPSED=$(( $(date +%s) - $(cat "$DEDUP_FILE" 2>/dev/null || echo 0) ))
        if (( ELAPSED < DEDUP_WINDOW )); then
            log "DEDUP: $ELEMENTO ignorada (reportada hace ${ELAPSED}s, ventana=${DEDUP_WINDOW}s | regla=$RULE_ID)"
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
print(f"ocurrencias={n}" + (" | PROMOVIDA A PERMANENTE" if d.get("promoted_to_permanent") else ""))
' "$RESP_FILE" 2>/dev/null || echo "ocurrencias=?")
    log "OK ($MODO): $ELEMENTO → $ETIQUETA | $RESUMEN | regla=$RULE_ID"
    [[ -n "$DEDUP_FILE" ]] && date +%s > "$DEDUP_FILE"
else
    log "ERROR HTTP $HTTP_STATUS ($MODO): $ELEMENTO | regla=$RULE_ID | $(head -c 300 "$RESP_FILE" 2>/dev/null)"
fi
exit 0
