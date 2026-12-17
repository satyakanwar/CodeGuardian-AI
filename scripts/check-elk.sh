#!/usr/bin/env bash
# Checks the ELK stack and the alerting on the VM. Run from the repository folder:
#   scripts/check-elk.sh            (uses docker-compose.yml + docker-compose.prod.yml)
# Elasticsearch and Kibana are not published, so the checks run inside their own containers.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
C=(docker compose -f docker-compose.yml -f docker-compose.prod.yml)
problems=0
ok()   { printf '  OK    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; problems=$((problems + 1)); }
info() { printf '  ..    %s\n' "$*"; }

es()  { "${C[@]}" exec -T elasticsearch bash -c 'curl -s -u "elastic:$ELASTIC_PASSWORD" "http://localhost:9200$0"' "$1"; }
kb()  { "${C[@]}" exec -T kibana bash -c 'curl -s -u "elastic:$1" -H "kbn-xsrf: true" "http://localhost:5601/kibana$0"' "$1" "$(grep -E '^ELASTIC_PASSWORD=' .env | cut -d= -f2-)"; }
gf()  { "${C[@]}" exec -T logstash bash -c 'curl -s -u "$1:$2" "http://grafana:3000$0"' "$1" \
          "$(grep -E '^GRAFANA_ADMIN_USER=' .env | cut -d= -f2- | sed 's/^$/admin/')" \
          "$(grep -E '^GRAFANA_ADMIN_PASSWORD=' .env | cut -d= -f2-)"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" 2>/dev/null; }

echo "Containers"
for s in elasticsearch logstash kibana filebeat; do
  state=$("${C[@]}" ps --format '{{.Service}} {{.State}} {{.Health}}' "$s" 2>/dev/null)
  [[ "$state" == "$s running"* && "$state" != *unhealthy* && "$state" != *starting* ]] && ok "$state" || bad "$s: ${state:-not created}"
done
for s in elk-setup kibana-setup; do
  code=$(docker inspect -f '{{.State.ExitCode}}' "$("${C[@]}" ps -aq "$s" 2>/dev/null | head -1)" 2>/dev/null)
  [[ "$code" == "0" ]] && ok "$s finished" || bad "$s exit code ${code:-?} (docker compose logs $s)"
done

echo "Elasticsearch"
health=$(es /_cluster/health | json 'd["status"]')
[[ "$health" == green || "$health" == yellow ]] && ok "cluster health $health" || bad "cluster health: ${health:-no answer}"
docs=$(es '/codeguardian-logs-*/_count' | json 'd["count"]')
[[ "${docs:-0}" -gt 0 ]] && ok "log documents: $docs" || bad "no log documents yet (Filebeat -> Logstash -> Elasticsearch)"
latest=$(es '/codeguardian-logs-*/_search?size=1&sort=@timestamp:desc&_source=@timestamp' | json 'd["hits"]["hits"][0]["_source"]["@timestamp"]')
info "newest log line: ${latest:-none}"
services=$("${C[@]}" exec -T elasticsearch bash -c 'curl -s -u "elastic:$ELASTIC_PASSWORD" -H "Content-Type: application/json" "http://localhost:9200/codeguardian-logs-*/_search?size=0" -d "{\"aggs\":{\"s\":{\"terms\":{\"field\":\"service.name\",\"size\":50}}}}"' \
           | json '" ".join(b["key"] for b in d["aggregations"]["s"]["buckets"])')
n=$(wc -w <<<"$services")
[[ "$n" -ge 18 ]] && ok "services sending logs: $n" || bad "only $n services sending logs: $services"
alerts=$(es '/codeguardian-alerts-*/_count' | json 'd["count"]')
info "alert documents: ${alerts:-0}"

echo "Kibana"
status=$(kb /api/status | json 'd["status"]["overall"]["level"]')
[[ "$status" == available ]] && ok "Kibana $status" || bad "Kibana status: ${status:-no answer}"
dash=$(kb '/api/saved_objects/_find?type=dashboard&search_fields=title&search=CodeGuardian*' | json 'd["total"]')
[[ "${dash:-0}" -ge 2 ]] && ok "dashboards: $dash" || bad "dashboards found: ${dash:-0} (docker compose logs kibana-setup)"
rules=$(kb '/api/alerting/rules/_find?search=CodeGuardian&search_fields=name' | json 'd["total"]')
[[ "${rules:-0}" -ge 2 ]] && ok "Kibana rules: $rules" || bad "Kibana rules found: ${rules:-0}"

echo "Grafana alerting"
grules=$(gf /api/v1/provisioning/alert-rules | json 'len(d)')
[[ "${grules:-0}" -ge 7 ]] && ok "alert rules: $grules" || bad "alert rules: ${grules:-0}"
firing=$(gf '/api/alertmanager/grafana/api/v2/alerts?active=true' | json '", ".join(a["labels"]["alertname"]+"/"+a["labels"].get("service",a["labels"].get("job","")) for a in d) or "none"')
info "firing now: ${firing:-unknown}"
smtp=$(grep -E '^GRAFANA_SMTP_ENABLED=' .env | cut -d= -f2-)
info "e-mail notifications: ${smtp:-false} (GRAFANA_SMTP_ENABLED)"

echo
if (( problems == 0 )); then echo "RESULT: OK"; else echo "RESULT: $problems problem(s)"; exit 1; fi
