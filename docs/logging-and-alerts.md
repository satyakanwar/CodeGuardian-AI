# Logs (ELK stack) and alerts

CodeGuardian runs three observability pieces side by side:

| Question | Tool | Where |
|---|---|---|
| How much / how fast / how often? (metrics) | Prometheus + Grafana | `https://<domain>/grafana/` ([monitoring.md](monitoring.md)) |
| What exactly happened? (logs) | **ELK**: Filebeat → Logstash → Elasticsearch → Kibana | `https://<domain>/kibana/` |
| Is something down? (alerts) | Grafana alerting → e-mail + Kibana "Alerts" dashboard | e-mail, Grafana → Alerting, Kibana |

```
every container ──stdout──> Docker json-file logs ──> Filebeat ──5044──> Logstash ──> Elasticsearch <── Kibana (/kibana/)
                                                                           ▲
Prometheus ──> Grafana alert rules ──firing / resolved──> e-mail (SMTP)    │
                                   └───────────────────webhook :8090──────┘ (codeguardian-alerts index)
```

## Components

| Container | Image | Memory limit | Reachable from |
|---|---|---|---|
| elasticsearch | `docker.elastic.co/elasticsearch/elasticsearch:9.6.0` | 2 GB (1 GB heap) | Logstash, Kibana only (no published port) |
| logstash | `docker.elastic.co/logstash/logstash:9.6.0` | 1 GB (512 MB heap) | Filebeat, Grafana webhook (internal) |
| kibana | `docker.elastic.co/kibana/kibana:9.6.0` | 1 GB | `https://<domain>/kibana/` via Caddy (login) |
| filebeat | `docker.elastic.co/beats/filebeat:9.6.0` | 256 MB | — (reads Docker logs, read-only) |
| elk-setup, kibana-setup | Elasticsearch image, run once | — | — |

All four Elastic components must share one version (`ELASTIC_VERSION`, default 9.6.0). They use Elastic's free
Basic licence. Data lives in the `elasticsearch-data` volume; log lines are kept `LOG_RETENTION_DAYS` days
(default 7, enforced by an index lifecycle policy), alert history 90 days.

**Security**
- Elasticsearch security is on.
  - `elastic` (superuser, `ELASTIC_PASSWORD`): only for you and the setup jobs.
  - `kibana_system`: used by Kibana.
  - `logstash_writer`: may only write to `codeguardian-logs-*` / `codeguardian-alerts-*`.
- Elasticsearch, Logstash and Filebeat have no published ports. Internal traffic stays on the private `logging` network.
- Kibana is reachable only through Caddy (HTTPS). You can restrict it further with `KIBANA_ALLOWED_CIDRS`.
- Secrets are masked by the application before they are logged.
- Filebeat reads the Docker socket **read-only**, only to learn container names.

## What the logs contain

Index `codeguardian-logs-YYYY.MM.dd`, one document per log line:

| Field | Example | Notes |
|---|---|---|
| `@timestamp` | 2026-12-17T07:01:02Z | |
| `service.name` | `scanner` | Compose service (all 18 services + RabbitMQ, frontend, Caddy, Grafana, …) |
| `log.level` | `info`, `warning`, `error`, `critical` | normalised across services |
| `message` | `scan finished` | |
| `scan_id` | `3f2c…` | **follow one scan through every service** |
| `correlation_id` | `9a1b…` | follow one request |
| `log.logger`, `error.stack_trace`, `container.name`, `app.*` | | `app.*` = extra fields the service logged |

## Kibana

Log in at `https://<domain>/kibana/` with user **elastic** and `ELASTIC_PASSWORD`, then go to
**Analytics → Dashboards**:

- **CodeGuardian - Logs overview**
  - Header: log lines, errors, warnings, services logging, scans seen.
  - Charts: log volume by service, log levels, errors by service, top error messages.
  - Searches: errors and warnings, all logs.
- **CodeGuardian - Alerts**
  - Every alert notification (firing and resolved), alerts over time and by service, and the full alert history.

**Discover** with data view *CodeGuardian logs*:
- `scan_id : "<id>"` shows one scan across all services.
- `service.name : scanner and log.level : error` shows the scanner's errors.

**Kibana rules** (Stack Management → Rules; also visible under Observability → Alerts):
- *CodeGuardian: errors in logs (last 5 min)*: active while error or critical lines are being logged.
- *CodeGuardian: service or container down*: active while a "service down" or "container down" alert is firing.

Kibana's free licence can show alerts but cannot send e-mail, so e-mails come from Grafana (below).

## Alerts

Grafana alert rules (folder *CodeGuardian*), evaluated every minute:

| Alert | Fires when | Severity |
|---|---|---|
| **CodeGuardian service down** | any of the 18 services, Node Exporter or cAdvisor stops answering for 1 minute | critical |
| **CodeGuardian container down** | RabbitMQ, frontend, Caddy, Elasticsearch, Logstash, Kibana or Filebeat is not running for 1 minute | critical |
| CodeGuardian container restarting | a container restarted more than twice in 15 minutes | warning |
| VM disk almost full | root disk above 85 % for 5 minutes | warning |
| VM memory almost exhausted | memory above 92 % for 10 minutes | warning |
| CodeGuardian API error rate high | more than 5 % of a service's requests fail (5xx) for 5 minutes | warning |
| CodeGuardian agent failures | an agent failed more than 3 times in 15 minutes | warning |

Grafana and Prometheus themselves are covered differently:
- If Prometheus is down, every rule goes into an error state, which also notifies.
- Grafana cannot alert about itself. Check it with `docker compose ps`.

Every notification goes to:
1. **E-mail**, if `GRAFANA_SMTP_ENABLED=true`.
2. **Kibana**: the *CodeGuardian - Alerts* dashboard, through Logstash.
3. **Grafana → Alerting → Alert rules**, on screen.

A resolved message follows when the problem is fixed. Repeats are sent every 4 hours while it lasts.

### E-mail with Gmail

1. In your Google account, turn on 2-step verification, then create an **app password**:
   myaccount.google.com → Security → App passwords.
2. In `.env`:
   ```
   ALERT_EMAIL_TO=you@example.com
   GRAFANA_SMTP_ENABLED=true
   GRAFANA_SMTP_HOST=smtp.gmail.com:587
   GRAFANA_SMTP_USER=your.address@gmail.com
   GRAFANA_SMTP_PASSWORD=<16-character app password, no spaces>
   ```
3. Run `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d grafana`.
4. In Grafana go to **Alerting → Contact points → codeguardian-notify → Test**. A test e-mail should arrive.

Other providers work the same way; use their SMTP host and port.

## Set up (VM)

Requirements:
- About 2.5 GB more memory than the application alone. Use a VM with **8 GB** or more.
- Elasticsearch's kernel setting: `sudo sysctl -w vm.max_map_count=262144`. Make it permanent with
  `echo vm.max_map_count=262144 | sudo tee /etc/sysctl.d/99-elasticsearch.conf`.

```bash
cd <repository>
for k in ELASTIC_PASSWORD KIBANA_SYSTEM_PASSWORD LOGSTASH_WRITER_PASSWORD KIBANA_ENCRYPTION_KEY; do
  grep -q "^$k=" .env || echo "$k=" >> .env
  grep -q "^$k=." .env || sed -i "s|^$k=.*|$k=$(openssl rand -hex 32)|" .env   # only fills empty values
done
grep ^ELASTIC_PASSWORD .env          # your Kibana password (user: elastic)
C="docker compose -f docker-compose.yml -f docker-compose.prod.yml"
$C pull --ignore-buildable
$C up -d
$C logs -f elk-setup kibana-setup    # wait for "Elasticsearch setup complete" and "Kibana setup complete"
scripts/check-elk.sh
```

The loop only fills empty values, so it is safe to run again. Do not change `ELASTIC_PASSWORD` after the first
start: Elasticsearch stores it in its volume on the first start. To change it later, use Kibana → Stack Management →
Users, then update `.env`.

The first start takes 3–5 minutes: Elasticsearch, then the setup job, then Logstash and Kibana, then the Kibana
objects and Filebeat.

## Verify

| Check | How | Expected |
|---|---|---|
| Whole ELK chain | `scripts/check-elk.sh` | `RESULT: OK` |
| Logs arrive | run a scan, open *CodeGuardian - Logs overview* | lines from gateway, orchestrator, scanner, … within ~10 s |
| Trace a scan | Discover: `scan_id : "<id from the app URL>"` | the scan's lines from every service, in order |
| Service-down alert | `$C stop scanner`, wait 2 minutes | e-mail (if enabled); Grafana rule *Firing*; entry on Kibana *Alerts* dashboard; Kibana rule active |
| Resolved message | `$C start scanner`, wait 2 minutes | "resolved" e-mail and Kibana entry |
| Container-down alert | `$C stop rabbitmq` … `$C start rabbitmq` | same as above for `rabbitmq` |
| Survives restarts | `$C restart elasticsearch kibana`; `sudo reboot` | logs, dashboards and alert history still there |

## Troubleshooting

| Symptom | Fix |
|---|---|
| `docker compose` says "set ELASTIC_PASSWORD in .env" | generate the four secrets (Set up) |
| elasticsearch keeps restarting, exit code 137 | not enough memory: resize the VM to 8 GB, or lower `ES_HEAP=512m` and `ES_MEM_LIMIT=1g` in `.env` |
| elasticsearch log: `max virtual memory areas vm.max_map_count [65530] is too low` | run the `sysctl` commands above |
| elk-setup failed | `$C logs elk-setup`; then `$C up -d elk-setup` (safe to run again) |
| Kibana shows "Kibana server is not ready yet" | wait 2–3 minutes; `$C logs kibana --tail=50` |
| dashboards missing | `$C logs kibana-setup`; then `$C up -d kibana-setup` |
| no logs in Kibana | `$C logs filebeat --tail=30` and `$C logs logstash --tail=30`; set the time picker to "Last 15 minutes" |
| no e-mails | Grafana → Alerting → Contact points → Test; check `GRAFANA_SMTP_*` and the app password |
| changed `ELASTIC_PASSWORD` after the first start | Elasticsearch keeps the first one: put the old value back, or change it in Kibana → Stack Management → Users |
