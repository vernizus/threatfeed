# Despliegue de los scripts en el manager de Wazuh

Scripts que se copian a `/var/ossec/active-response/bin/` del manager:

| Script | Qué hace |
|--------|----------|
| `threatfeed-add-ip.sh` | Active Response: envía la IP de la alerta al Threat Feed |
| `threatfeed-add-domain.sh` | Active Response: envía el dominio de la alerta al Threat Feed |
| `sync_ips_atacantes.sh` | Cron: descarga el feed de IPs a la CDB `ips_atacantes` |
| `sync_dominios_bloqueados.sh` | Cron: descarga el feed de dominios a la CDB `dominios_bloqueados` |

Todos con owner `root:wazuh` y permisos `750`. Además hace falta
`/var/ossec/etc/threatfeed.conf` (owner `root:wazuh`, permisos `640`) con
`THREATFEED_HOST` y `THREATFEED_API_KEY`.

Ejecutar los comandos desde esta carpeta (`docs/examples/wazuh_integration/`).

---

## 1. Wazuh instalado en el host (paquete)

```bash
SCRIPTS="threatfeed-add-ip.sh threatfeed-add-domain.sh sync_ips_atacantes.sh sync_dominios_bloqueados.sh"
DEST=/var/ossec/active-response/bin

for f in $SCRIPTS; do
    sudo install -o root -g wazuh -m 750 "$f" "$DEST/$f"
done
```

`install` copia, cambia owner y permisos en un solo paso.

---

## 2. wazuh-docker single-node

En wazuh-docker, `active-response/bin` es un **volumen**
(`single-node_wazuh_active_response`), no un bind mount de `config/`.
Por eso los scripts se copian con `docker cp` y los permisos se ajustan dentro del contenedor.

```bash
MANAGER="single-node-wazuh.manager-1"     # comprobar con: docker ps --format '{{.Names}}'
SCRIPTS="threatfeed-add-ip.sh threatfeed-add-domain.sh sync_ips_atacantes.sh sync_dominios_bloqueados.sh"
DEST=/var/ossec/active-response/bin

for f in $SCRIPTS; do
    docker cp "$f" "$MANAGER:$DEST/$f"
    docker exec "$MANAGER" chown root:wazuh "$DEST/$f"
    docker exec "$MANAGER" chmod 750 "$DEST/$f"
done
```

---

## 3. wazuh-docker multi-node

Mismo proceso, repetido en cada manager (master y workers).
`threatfeed-add-*` tienen `<location>server</location>`: se ejecutan en el nodo
que procesa la alerta, que puede ser cualquiera del clúster.

```bash
MANAGERS="multi-node-wazuh.master-1 multi-node-wazuh.worker-1"
SCRIPTS="threatfeed-add-ip.sh threatfeed-add-domain.sh sync_ips_atacantes.sh sync_dominios_bloqueados.sh"
DEST=/var/ossec/active-response/bin

for m in $MANAGERS; do
    for f in $SCRIPTS; do
        docker cp "$f" "$m:$DEST/$f"
        docker exec "$m" chown root:wazuh "$DEST/$f"
        docker exec "$m" chmod 750 "$DEST/$f"
    done
    echo "== $m"
    docker exec "$m" ls -l "$DEST" | grep -E 'threatfeed|sync_'
done
```

---

## 4. threatfeed.conf

Crear el fichero una vez y copiarlo igual que los scripts, con permisos `640`
(contiene la API key: no debe ser legible por otros usuarios).

```bash
# Host
sudo install -o root -g wazuh -m 640 threatfeed.conf /var/ossec/etc/threatfeed.conf

# Docker (repetir por cada manager)
docker cp threatfeed.conf "$MANAGER:/var/ossec/etc/threatfeed.conf"
docker exec "$MANAGER" chown root:wazuh /var/ossec/etc/threatfeed.conf
docker exec "$MANAGER" chmod 640 /var/ossec/etc/threatfeed.conf
```

No subir `threatfeed.conf` con la clave real al repositorio.

---

## 5. Comprobar

```bash
# Permisos: -rwxr-x--- root wazuh
docker exec "$MANAGER" ls -l /var/ossec/active-response/bin/ | grep -E 'threatfeed|sync_'

# Ningún script de AR colgado (deben durar segundos)
docker exec "$MANAGER" ps -eo pid,etime,cmd | grep active-response

# Último envío al feed
docker exec "$MANAGER" tail -5 /var/ossec/logs/active-responses.log
```

En instalación en host, los mismos comandos sin `docker exec "$MANAGER"`.

Validación completa paso a paso (host, single-node y multi-node): ver `validacion.md`.

Siguientes pasos (snippet de `ossec.conf`, cron de sincronización):
ver `threatfeed_ar_snippet.xml` y `../../wazuh-integration.md`.
