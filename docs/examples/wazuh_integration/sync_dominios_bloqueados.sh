#!/usr/bin/env bash
# =============================================================================
# sync_dominios_bloqueados.sh
#
# Descarga la lista de dominios permanentes del Threat Feed y actualiza
# la CDB dominios_bloqueados. Escribe en /var/ossec/etc/lists/ y recarga Wazuh.
# Sin token de Wazuh. Solo requiere THREATFEED_HOST en threatfeed.conf.
#
# Tambien se autocomprueba en el primer arranque:
#   - Crea el fichero dominios_bloqueados si no existe
#   - Añade <list>etc/lists/dominios_bloqueados</list> al <ruleset> de ossec.conf
#     si no estaba declarado
#
# Configuracion — /var/ossec/etc/threatfeed.conf:
#   THREATFEED_HOST="http://<nombre-servicio-docker>:8000"
#
# Cron en el host (3:30am, media hora despues del sync de IPs):
#   30 3 * * * root docker exec wazuh-manager \
#       /var/ossec/active-response/bin/sync_dominios_bloqueados.sh
# =============================================================================

set -euo pipefail

CONF_FILE="/var/ossec/etc/threatfeed.conf"
LIST_FILE="/var/ossec/etc/lists/dominios_bloqueados"
OSSEC_CONF="/var/ossec/etc/ossec.conf"
LOG_FILE="/var/ossec/logs/threatfeed_sync.log"
TMP="/tmp/dominios_bloqueados_$$.txt"
MIN_DOMAINS=1
LIST_ENTRY="etc/lists/dominios_bloqueados"

DOMAIN_RE='^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'

log() { echo "$(date '+%Y/%m/%d %H:%M:%S') sync_dominios_bloqueados: $*" >> "$LOG_FILE"; }
trap 'rm -f "$TMP" "$TMP.raw"' EXIT

# ── 1. Crear fichero de lista si no existe ────────────────────────────────────
if [[ ! -f "$LIST_FILE" ]]; then
    touch "$LIST_FILE"
    chmod 640 "$LIST_FILE"
    chown root:wazuh "$LIST_FILE" 2>/dev/null || true
    log "INFO: $LIST_FILE creado (no existia)"
fi

# ── 2. Verificar que esta declarado en ossec.conf <ruleset> ──────────────────
if [[ -f "$OSSEC_CONF" ]]; then
    if ! grep -q "<list>${LIST_ENTRY}</list>" "$OSSEC_CONF"; then
        sed -i "s|</ruleset>|    <list>${LIST_ENTRY}</list>\n</ruleset>|" "$OSSEC_CONF"
        log "INFO: <list>${LIST_ENTRY}</list> añadido a $OSSEC_CONF"
    fi
else
    log "AVISO: $OSSEC_CONF no encontrado — verificar manualmente"
fi

# ── 3. Config ─────────────────────────────────────────────────────────────────
[[ -f "$CONF_FILE" ]] && source "$CONF_FILE"
: "${THREATFEED_HOST:?ERROR: THREATFEED_HOST no definido en $CONF_FILE}"

# ── 4. Descargar lista de dominios permanentes ────────────────────────────────
HTTP=$(curl -s -o "$TMP.raw" -w "%{http_code}" --max-time 15 \
    "$THREATFEED_HOST/feed/domain/permanent")

[[ "$HTTP" != "200" ]] && { log "ERROR: GET /feed/domain/permanent HTTP $HTTP"; exit 1; }

# ── 5. Convertir a CDB: dominio:threatfeed ───────────────────────────────────
# Filtra lineas vacias, comentarios e invalidas. Normaliza a minusculas.
grep -Ev '^\s*(#|$)' "$TMP.raw" \
    | tr '[:upper:]' '[:lower:]' \
    | sed 's/[[:space:]]//g; s/\.$//' \
    | grep -E "$DOMAIN_RE" \
    | awk '{print $1":threatfeed"}' \
    > "$TMP" || true

COUNT=$(wc -l < "$TMP" | tr -d ' ')

(( COUNT < MIN_DOMAINS )) && {
    log "AVISO: feed vacio ($COUNT dominios). Lista no actualizada."
    exit 0
}

# ── 6. Escribir lista y recargar Wazuh ───────────────────────────────────────
cp "$TMP" "$LIST_FILE"
chmod 640 "$LIST_FILE"
chown root:wazuh "$LIST_FILE" 2>/dev/null || true

/var/ossec/bin/wazuh-control reload >> "$LOG_FILE" 2>&1

log "OK: $COUNT dominios → $LIST_FILE | Wazuh recargado"
exit 0
