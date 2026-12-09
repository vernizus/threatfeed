#!/usr/bin/env bash
# =============================================================================
# iplistfw / Threat Feed Service — CLI de gestion LOCAL (desde el propio server)
#
# Usa los endpoints HTTP del servicio (ver docs/api-reference.md) y lee la
# API_KEY del .env que esta junto a este script (build/.env).
#
# Requisitos: bash, curl. jq opcional (solo para imprimir JSON bonito).
#
# Uso:  ./manage.sh <comando> [opciones]
#       ./manage.sh help
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${ENV_FILE:-$SCRIPT_DIR/.env}"

# Host del servicio. Al correr en el mismo server, localhost por defecto.
PORT="${PORT:-8000}"
HOST="${HOST:-http://127.0.0.1:$PORT}"

# help/-h/--help no necesitan .env ni API_KEY
if [[ ! "${1:-help}" =~ ^(help|-h|--help)$ ]]; then
  # --- cargar .env (API_KEY, y opcionalmente HOST/PORT) ---------------------
  # Si API_KEY ya viene del entorno, el .env es opcional.
  if [[ -f "$ENV_FILE" ]]; then
    set -a; # shellcheck disable=SC1090
    . "$ENV_FILE"; set +a
  fi
  if [[ -z "${API_KEY:-}" ]]; then
    echo "ERROR: falta API_KEY. Define build/.env (cp .env.example .env) o exporta API_KEY." >&2
    exit 1
  fi
fi

# jq opcional
if command -v jq >/dev/null 2>&1; then HAS_JQ=1; else HAS_JQ=0; fi

# --- helpers ----------------------------------------------------------------
# Escapa una cadena para incrustarla como valor JSON (comillas, barras, etc.)
json_str() {
  local s=${1//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\t'/\\t}
  printf '"%s"' "$s"
}

# pretty: imprime JSON con jq si esta, si no tal cual
pretty() { if [[ $HAS_JQ -eq 1 ]]; then jq . 2>/dev/null || cat; else cat; fi; }

# req METODO RUTA [DATOS] [auth]
#   auth = "auth" -> envia cabecera X-API-Key
# Imprime cuerpo y falla si el codigo HTTP es >=400.
req() {
  local method="$1" path="$2" data="${3:-}" auth="${4:-}"
  local -a args=(-sS -X "$method" "$HOST$path" -w $'\n%{http_code}')
  [[ "$auth" == "auth" ]] && args+=(-H "X-API-Key: $API_KEY")
  if [[ -n "$data" ]]; then args+=(-H "Content-Type: application/json" -d "$data"); fi
  local resp code body
  resp="$(curl "${args[@]}")" || { echo "ERROR: fallo de conexion a $HOST" >&2; exit 2; }
  code="${resp##*$'\n'}"; body="${resp%$'\n'*}"
  printf '%s\n' "$body" | pretty
  if [[ "$code" -ge 400 ]]; then echo "HTTP $code" >&2; return 1; fi
}

die() { echo "ERROR: $*" >&2; exit 1; }

# --- comandos ---------------------------------------------------------------
cmd_health()  { req GET /health; }
cmd_stats()   { req GET /api/stats "" auth; }
cmd_history() { req GET /feed/history "" auth; }

# feed <ip|domain> [active|permanent|temporary] [--detail]
cmd_feed() {
  local dtype="${1:-}"; local scope="${2:-active}"
  [[ "$dtype" =~ ^(ip|domain)$ ]] || die "tipo: ip|domain"
  [[ "$scope" =~ ^(active|permanent|temporary)$ ]] || die "scope: active|permanent|temporary"
  if [[ "${3:-}" == "--detail" ]]; then
    req GET "/feed/$dtype/$scope?detail=true" "" auth
  else
    req GET "/feed/$dtype/$scope"
  fi
}

# lookup <elemento> [--full]
cmd_lookup() {
  local el="${1:?uso: lookup <elemento> [--full]}"
  if [[ "${2:-}" == "--full" ]]; then
    req GET "/api/feed/lookup?element=$el" "" auth
  else
    req GET "/api/feed/lookup?element=$el"
  fi
}

# add <elemento> --type ip|cidr|domain --entry permanent|temporary
#     [--duration N] [--source S] [--comment "..."]
cmd_add() {
  local el="${1:?uso: add <elemento> --type .. --entry ..}"; shift
  local dtype="" entry="" dur="" src="manual" com=""
  while [[ $# -gt 0 ]]; do case "$1" in
    --type) dtype="$2"; shift 2;;
    --entry) entry="$2"; shift 2;;
    --duration) dur="$2"; shift 2;;
    --source) src="$2"; shift 2;;
    --comment) com="$2"; shift 2;;
    *) die "opcion desconocida: $1";;
  esac; done
  [[ "$dtype" =~ ^(ip|cidr|domain)$ ]] || die "--type ip|cidr|domain"
  [[ "$entry" =~ ^(permanent|temporary)$ ]] || die "--entry permanent|temporary"
  [[ "$entry" == "temporary" && -z "$dur" ]] && die "temporary requiere --duration <segundos>"
  local json="{\"element\":$(json_str "$el"),\"data_type\":$(json_str "$dtype"),\"entry_type\":$(json_str "$entry"),\"source\":$(json_str "$src")"
  [[ -n "$dur" ]] && json+=",\"duration_seconds\":$dur"
  [[ -n "$com" ]] && json+=",\"comment\":$(json_str "$com")"
  json+="}"
  req POST /api/feed "$json" auth
}

# del <elemento>
cmd_del() {
  local el="${1:?uso: del <elemento>}"
  req DELETE /api/feed "{\"element\":$(json_str "$el")}" auth
}

# bulk <fichero.json>   (el fichero debe ser {"items":[...]})
cmd_bulk() {
  local f="${1:?uso: bulk <fichero.json>}"
  [[ -f "$f" ]] || die "no existe $f"
  req POST /api/feed/bulk "$(cat "$f")" auth
}

# import --url URL --type ip|domain [--entry permanent|temporary]
#        [--duration N] --source S [--comment "..."]
cmd_import() {
  local url="" dtype="" entry="permanent" dur="" src="" com=""
  while [[ $# -gt 0 ]]; do case "$1" in
    --url) url="$2"; shift 2;;
    --type) dtype="$2"; shift 2;;
    --entry) entry="$2"; shift 2;;
    --duration) dur="$2"; shift 2;;
    --source) src="$2"; shift 2;;
    --comment) com="$2"; shift 2;;
    *) die "opcion desconocida: $1";;
  esac; done
  [[ -n "$url" ]] || die "--url requerido"
  [[ "$dtype" =~ ^(ip|domain)$ ]] || die "--type ip|domain"
  [[ -n "$src" ]] || die "--source requerido"
  [[ "$entry" == "temporary" && -z "$dur" ]] && die "temporary requiere --duration <segundos>"
  local json="{\"url\":$(json_str "$url"),\"data_type\":$(json_str "$dtype"),\"entry_type\":$(json_str "$entry"),\"source\":$(json_str "$src")"
  [[ -n "$dur" ]] && json+=",\"duration_seconds\":$dur"
  [[ -n "$com" ]] && json+=",\"comment\":$(json_str "$com")"
  json+="}"
  req POST /api/feed/import "$json" auth
}

# whitelist list | add <el> [--comment "..."] | del <el>
cmd_whitelist() {
  local sub="${1:-list}"; shift || true
  case "$sub" in
    list) req GET /api/whitelist "" auth;;
    add)
      local el="${1:?uso: whitelist add <elemento> [--comment ..]}"; shift
      local com=""; [[ "${1:-}" == "--comment" ]] && com="$2"
      local json="{\"element\":$(json_str "$el")"
      [[ -n "$com" ]] && json+=",\"comment\":$(json_str "$com")"
      json+="}"
      req POST /api/whitelist "$json" auth;;
    del)
      local el="${1:?uso: whitelist del <elemento>}"
      req DELETE /api/whitelist "{\"element\":$(json_str "$el")}" auth;;
    *) die "whitelist: list|add|del";;
  esac
}

usage() {
  cat <<EOF
iplistfw — CLI de gestion local (HOST=$HOST)

  ./manage.sh health                         Estado del servicio
  ./manage.sh stats                          Estadisticas
  ./manage.sh history                        Historial de reincidencias

  ./manage.sh feed <ip|domain> [active|permanent|temporary] [--detail]
  ./manage.sh lookup <elemento> [--full]     Consultar un elemento

  ./manage.sh add <elemento> --type ip|cidr|domain --entry permanent|temporary \\
              [--duration <seg>] [--source <s>] [--comment "..."]
  ./manage.sh del <elemento>                 Eliminar del feed
  ./manage.sh bulk <fichero.json>            Importar lote ({"items":[...]})
  ./manage.sh import --url <URL> --type ip|domain --source <s> \\
              [--entry permanent|temporary] [--duration <seg>] [--comment "..."]

  ./manage.sh whitelist list
  ./manage.sh whitelist add <elemento> [--comment "..."]
  ./manage.sh whitelist del <elemento>

Variables: ENV_FILE (def: junto al script), HOST (def: http://127.0.0.1:8000), PORT.
EOF
}

# --- dispatch ---------------------------------------------------------------
cmd="${1:-help}"; shift || true
case "$cmd" in
  health) cmd_health;;
  stats) cmd_stats;;
  history) cmd_history;;
  feed) cmd_feed "$@";;
  lookup) cmd_lookup "$@";;
  add) cmd_add "$@";;
  del|delete) cmd_del "$@";;
  bulk) cmd_bulk "$@";;
  import) cmd_import "$@";;
  whitelist|wl) cmd_whitelist "$@";;
  help|-h|--help) usage;;
  *) echo "comando desconocido: $cmd" >&2; usage; exit 1;;
esac
