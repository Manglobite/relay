# Развёртывание Relay

Каталог содержит артефакты запуска и установки. Исходный код, `go.mod`, `web/` и Makefile остаются в корне проекта.

| Файл | Назначение |
|---|---|
| `Dockerfile` | Multi-stage сборка статического бинарника Relay |
| `Dockerfile.dockerignore` | Исключения build context для Dockerfile из `CI/` |
| `compose.yaml` | Запуск контейнера в host network с томом `relay-data` |
| `.env.example` | Пример переменных `RELAY_BIND_IP`, `RELAY_WEB_PORT`, `TZ` |
| `relay.service` | systemd unit для установки бинарника на хост |

## Docker

```sh
cp CI/.env.example CI/.env
# 127.0.0.1 — только хост, 192.168.1.62 — доступ из LAN.
make docker-up
make docker-logs
make docker-down
```

`RELAY_BIND_IP` задаёт IP для Web UI и всех SOCKS-портов. `0.0.0.0` и публичные адреса не принимаются. Используется `network_mode: host`, потому что SOCKS-порты узлов и балансировщиков создаются динамически.

## systemd

```sh
sudo install -m 0755 bin/relay /usr/local/bin/relay
sudo install -m 0644 CI/relay.service /etc/systemd/system/relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now relay.service
journalctl -u relay.service -f
```

Unit использует `DynamicUser=yes` и БД `/var/lib/relay/relay.db`, отдельную от ручной `data/relay.db`.

Подробности по переменным, томам, резервному копированию и bind-mount — в разделе Docker основного `README.md`.
