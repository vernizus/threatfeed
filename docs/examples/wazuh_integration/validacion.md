# Validación de la integración en el manager de Wazuh

Comprobaciones a ejecutar después de desplegar los scripts (ver `despliegue.md`).
Cada paso tiene dos variantes:

- **Docker** (single-node y multi-node): bucle sobre los contenedores de `$M`.
- **Host** (Wazuh instalado como paquete): mismos comandos, como root, sin `docker exec`.

## 0. Preparación

```bash
# wazuh-docker single-node
M="single-node-wazuh.manager-1"

# wazuh-docker multi-node (master y todos los workers)
M="multi-node-wazuh.master-1 multi-node-wazuh.worker-1"
MASTER="multi-node-wazuh.master-1"
```

Comprobar los nombres reales con `docker ps --format '{{.Names}}'`.
En single-node, `MASTER` es el mismo contenedor: `MASTER="$M"`.

---

## 1. Owner y permisos de los scripts

Esperado: `root:wazuh 750` en los cuatro.

```bash
# Docker
for m in $M; do echo "== $m"; docker exec $m bash -c 'stat -c "%U:%G %a %n" /var/ossec/active-response/bin/{threatfeed-add-ip,threatfeed-add-domain,sync_ips_atacantes,sync_dominios_bloqueados}.sh'; done

# Host
stat -c "%U:%G %a %n" /var/ossec/active-response/bin/{threatfeed-add-ip,threatfeed-add-domain,sync_ips_atacantes,sync_dominios_bloqueados}.sh
```

## 2. Versión corregida de los scripts

Esperado: una línea con `read -r -t 5` por script.
Si aparece `$(cat)`, es la versión antigua (se cuelga): volver a copiarla.

```bash
# Docker
for m in $M; do echo "== $m"; docker exec $m grep -n 'read -r -t 5\|\$(cat)' /var/ossec/active-response/bin/threatfeed-add-ip.sh /var/ossec/active-response/bin/threatfeed-add-domain.sh; done

# Host
grep -n 'read -r -t 5\|\$(cat)' /var/ossec/active-response/bin/threatfeed-add-ip.sh /var/ossec/active-response/bin/threatfeed-add-domain.sh
```

## 3. Dependencias

Esperado: ruta de `python3` y de `curl`. Sin `python3` los scripts fallan.

```bash
# Docker
for m in $M; do echo "== $m"; docker exec $m bash -c 'command -v python3 curl'; done

# Host
command -v python3 curl
```

## 4. threatfeed.conf y conexión con el servicio

Esperado: `root:wazuh 640` y `200`.

```bash
# Docker
for m in $M; do echo "== $m"; docker exec $m bash -c 'stat -c "%U:%G %a" /var/ossec/etc/threatfeed.conf; source /var/ossec/etc/threatfeed.conf; curl -s -o /dev/null -w "%{http_code}\n" --connect-timeout 5 "$THREATFEED_HOST/health"'; done

# Host
stat -c "%U:%G %a" /var/ossec/etc/threatfeed.conf
( source /var/ossec/etc/threatfeed.conf; curl -s -o /dev/null -w "%{http_code}\n" --connect-timeout 5 "$THREATFEED_HOST/health" )
```

## 5. Comandos registrados en execd

Esperado: `threatfeed-add-ip0` y `threatfeed-add-domain0`.
Si no aparecen: falta el snippet en `ossec.conf` o reiniciar el manager.

```bash
# Docker
for m in $M; do echo "== $m"; docker exec $m grep threatfeed /var/ossec/etc/shared/ar.conf; done

# Host
grep threatfeed /var/ossec/etc/shared/ar.conf
```

## 6. Procesos de Active Response colgados

Esperado: ninguna salida (los scripts duran segundos).
Si aparece alguno, ver [Proceso colgado](#proceso-colgado).

```bash
# Docker
for m in $M; do echo "== $m"; docker exec $m ps -eo pid,etime,cmd | grep active-response/bin | grep -v grep; done

# Host
ps -eo pid,etime,cmd | grep active-response/bin | grep -v grep
```

## 7. Errores de la cola execq

Esperado: ningún error, o solo errores anteriores al despliegue del arreglo (mirar la hora).

```bash
# Docker
for m in $M; do echo "== $m"; docker exec $m bash -c 'grep "queue/alerts/execq" /var/ossec/logs/ossec.log | tail -2; date "+ahora: %Y/%m/%d %H:%M:%S"'; done

# Host
grep "queue/alerts/execq" /var/ossec/logs/ossec.log | tail -2; date "+ahora: %Y/%m/%d %H:%M:%S"
```

## 8. Prueba del script con stdin abierto

`wazuh-execd` no cierra stdin; esta prueba lo imita. Envía al feed **real** la IP de
documentación `203.0.113.250` durante 5 minutos (caduca sola).

Esperado: `exit=0` y en el log `OK (manual): 203.0.113.250`. `exit=124` = script colgado.
El tiempo total puede ser ~40 s por el `sleep` del pipeline; lo que cuenta es el `exit`.

```bash
J='{"version":1,"command":"add","parameters":{"extra_args":["203.0.113.250","5m","validacion"],"alert":{}}}'

# Docker
for m in $M; do echo "== $m"; (echo "$J"; sleep 40) | timeout 30 docker exec -i $m /var/ossec/active-response/bin/threatfeed-add-ip.sh; echo "exit=$?"; docker exec $m tail -1 /var/ossec/logs/active-responses.log; done

# Host
(echo "$J"; sleep 40) | timeout 30 /var/ossec/active-response/bin/threatfeed-add-ip.sh; echo "exit=$?"
tail -1 /var/ossec/logs/active-responses.log
```

## 9. Prueba completa por la API de Wazuh

`agents_list=000` = el propio manager (en multi-node, el master).
Esperado: `OK (manual): 203.0.113.251` en el log del master.

```bash
TOKEN=$(curl -sk -u USUARIO:PASSWORD -X POST "https://MANAGER:55000/security/user/authenticate?raw=true")
curl -sk -X PUT "https://MANAGER:55000/active-response?agents_list=000" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"command":"threatfeed-add-ip0","arguments":["203.0.113.251","5m","validacion API"]}'

# Docker
docker exec $MASTER tail -2 /var/ossec/logs/active-responses.log

# Host
tail -2 /var/ossec/logs/active-responses.log
```

## 10. Sincronización de las listas CDB

Lanzar el sync **solo en el master**: el clúster replica `etc/lists` a los workers.
Esperado: `OK: N IPs/dominios` en el log y el mismo número de líneas en todos los nodos.

```bash
# Docker
docker exec $MASTER /var/ossec/active-response/bin/sync_ips_atacantes.sh
docker exec $MASTER /var/ossec/active-response/bin/sync_dominios_bloqueados.sh
docker exec $MASTER tail -2 /var/ossec/logs/threatfeed_sync.log
for m in $M; do echo "== $m"; docker exec $m wc -l /var/ossec/etc/lists/ips_atacantes /var/ossec/etc/lists/dominios_bloqueados; done

# Host
/var/ossec/active-response/bin/sync_ips_atacantes.sh
/var/ossec/active-response/bin/sync_dominios_bloqueados.sh
tail -2 /var/ossec/logs/threatfeed_sync.log
wc -l /var/ossec/etc/lists/ips_atacantes /var/ossec/etc/lists/dominios_bloqueados
```

## 11. Alerta real

Cuando salte una regla de `ar_block` / `ar_block_domain`, debe aparecer `OK (auto)` o
`DEDUP` en el nodo que procesó la alerta (en multi-node, cualquiera).

```bash
# Docker
for m in $M; do echo "== $m"; docker exec $m grep 'threatfeed-add-.*(auto)\|DEDUP' /var/ossec/logs/active-responses.log | tail -3; done

# Host
grep 'threatfeed-add-.*(auto)\|DEDUP' /var/ossec/logs/active-responses.log | tail -3
```

---

## Proceso colgado

Un proceso de una versión antigua del script (con `cat`) sigue vivo aunque se haya
copiado la nueva: hay que matarlo a mano. Mientras viva, `wazuh-execd` no ejecuta
**ninguna** Active Response y `ossec.log` registra errores `execq`.

```bash
# Docker (sustituir <contenedor> y <pid> con la salida del paso 6)
docker exec <contenedor> ps -eo pid,ppid,etime,cmd | grep -E '<pid>|cat$' | grep -v grep
docker exec <contenedor> bash -c 'pkill -P <pid>; kill <pid>'

# Host
ps -eo pid,ppid,etime,cmd | grep -E '<pid>|cat$' | grep -v grep
pkill -P <pid>; kill <pid>
```

Después, execd vacía su cola y ejecuta las Active Responses pendientes (puede
salir una ráfaga en el log). Repetir los pasos 6 y 7 al minuto.

Si se cuelga un proceso **nuevo**, ver qué ejecuta y de dónde lee stdin:

```bash
# Docker
docker exec <contenedor> bash -c 'for p in $(pgrep -f active-response/bin); do echo "== $p"; tr "\0" " " < /proc/$p/cmdline; echo; ls -l /proc/$p/fd/0; pgrep -P $p -a; done'

# Host
for p in $(pgrep -f active-response/bin); do echo "== $p"; tr "\0" " " < /proc/$p/cmdline; echo; ls -l /proc/$p/fd/0; pgrep -P $p -a; done
```
