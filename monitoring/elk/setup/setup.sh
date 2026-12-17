#!/usr/bin/env bash
# One-shot setup for the ELK stack. Safe to run again (every step is idempotent).
#   setup.sh es       (container elk-setup)    passwords, writer user, retention, index templates
#   setup.sh kibana   (container kibana-setup) data views, dashboards, saved searches and Kibana rules
# Secrets come from the environment (.env); nothing is printed except step results.
set -euo pipefail

ES=http://elasticsearch:9200
KB=http://kibana:5601/kibana
AUTH="elastic:${ELASTIC_PASSWORD:?ELASTIC_PASSWORD is not set}"
MODE="${1:-es}"
KIBANA_DIR="${KIBANA_DIR:-/kibana}"   # mounted ./monitoring/elk/kibana

say() { printf '[elk-setup] %s\n' "$*"; }

# call METHOD URL [JSON-BODY] -> prints the response body; fails on HTTP >= 400 unless the code is in $OK_CODES
call() {
  local method=$1 url=$2 body=${3:-} out code
  out=$(mktemp)
  if [[ -n "$body" ]]; then
    code=$(curl -s -o "$out" -w '%{http_code}' -u "$AUTH" -X "$method" "$url" \
           -H 'Content-Type: application/json' -H 'kbn-xsrf: true' -d "$body")
  else
    code=$(curl -s -o "$out" -w '%{http_code}' -u "$AUTH" -X "$method" "$url" -H 'kbn-xsrf: true')
  fi
  if (( code >= 400 )) && [[ " ${OK_CODES:-} " != *" $code "* ]]; then
    say "FAILED $method ${url#http://} -> HTTP $code: $(head -c 400 "$out")"
    rm -f "$out"; return 1
  fi
  cat "$out"; rm -f "$out"
}

wait_for() {  # wait_for NAME URL PATTERN
  local name=$1 url=$2 pattern=$3
  for _ in $(seq 1 90); do
    if curl -s -u "$AUTH" "$url" 2>/dev/null | grep -qE "$pattern"; then say "$name is up"; return 0; fi
    sleep 5
  done
  say "$name did not become ready in 7.5 minutes"; return 1
}

setup_elasticsearch() {
  wait_for Elasticsearch "$ES/_cluster/health" '"status" *: *"(green|yellow)"'

  say "setting the kibana_system password"
  call POST "$ES/_security/user/kibana_system/_password" \
    "{\"password\": \"${KIBANA_SYSTEM_PASSWORD:?KIBANA_SYSTEM_PASSWORD is not set}\"}" >/dev/null

  say "creating role and user logstash_writer (write-only on the CodeGuardian indices)"
  call PUT "$ES/_security/role/codeguardian_log_writer" '{
    "cluster": ["monitor"],
    "indices": [{ "names": ["codeguardian-logs-*", "codeguardian-alerts-*"],
                  "privileges": ["create_index", "index", "create_doc", "auto_configure", "view_index_metadata"] }]
  }' >/dev/null
  call PUT "$ES/_security/user/logstash_writer" "{
    \"password\": \"${LOGSTASH_WRITER_PASSWORD:?LOGSTASH_WRITER_PASSWORD is not set}\",
    \"roles\": [\"codeguardian_log_writer\"], \"full_name\": \"Logstash writer\"
  }" >/dev/null

  local days="${LOG_RETENTION_DAYS:-7}"
  say "retention: logs ${days} days, alerts 90 days"
  call PUT "$ES/_ilm/policy/codeguardian-logs" "{\"policy\": {\"phases\": {
      \"hot\": {\"actions\": {}}, \"delete\": {\"min_age\": \"${days}d\", \"actions\": {\"delete\": {}}}}}}" >/dev/null
  call PUT "$ES/_ilm/policy/codeguardian-alerts" '{"policy": {"phases": {
      "hot": {"actions": {}}, "delete": {"min_age": "90d", "actions": {"delete": {}}}}}}' >/dev/null

  say "index templates"
  call PUT "$ES/_index_template/codeguardian-logs" '{
    "index_patterns": ["codeguardian-logs-*"], "priority": 200,
    "template": {
      "settings": { "number_of_shards": 1, "number_of_replicas": 0, "index.lifecycle.name": "codeguardian-logs",
                    "index.mapping.total_fields.limit": 2000 },
      "mappings": {
        "dynamic_templates": [{ "strings_as_keyword": { "match_mapping_type": "string",
                                "mapping": { "type": "keyword", "ignore_above": 1024 } } }],
        "properties": {
          "@timestamp":     { "type": "date" },
          "message":        { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 512 } } },
          "service":        { "properties": { "name": { "type": "keyword" } } },
          "log":            { "properties": { "level": { "type": "keyword" }, "logger": { "type": "keyword" } } },
          "correlation_id": { "type": "keyword" },
          "scan_id":        { "type": "keyword" },
          "error":          { "properties": { "stack_trace": { "type": "text" } } },
          "container":      { "properties": { "name": { "type": "keyword" }, "id": { "type": "keyword" } } },
          "stream":         { "type": "keyword" },
          "app":            { "type": "flattened" }
        }
      }
    }
  }' >/dev/null
  call PUT "$ES/_index_template/codeguardian-alerts" '{
    "index_patterns": ["codeguardian-alerts-*"], "priority": 200,
    "template": {
      "settings": { "number_of_shards": 1, "number_of_replicas": 0, "index.lifecycle.name": "codeguardian-alerts" },
      "mappings": {
        "dynamic_templates": [{ "strings_as_keyword": { "match_mapping_type": "string",
                                "mapping": { "type": "keyword", "ignore_above": 1024 } } }],
        "properties": {
          "@timestamp": { "type": "date" },
          "message":    { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 512 } } },
          "service":    { "properties": { "name": { "type": "keyword" } } },
          "alert":      { "properties": {
              "name": { "type": "keyword" }, "status": { "type": "keyword" }, "severity": { "type": "keyword" },
              "job": { "type": "keyword" }, "description": { "type": "text" }, "url": { "type": "keyword" },
              "starts_at": { "type": "date", "ignore_malformed": true },
              "ends_at": { "type": "date", "ignore_malformed": true } } }
        }
      }
    }
  }' >/dev/null
  say "Elasticsearch setup complete"
}

setup_kibana() {
  wait_for Kibana "$KB/api/status" '"level" *: *"available"'

  say "importing data views, saved searches and dashboards"
  local out
  out=$(curl -s -u "$AUTH" -X POST "$KB/api/saved_objects/_import?overwrite=true" -H 'kbn-xsrf: true' \
        --form file=@"$KIBANA_DIR/codeguardian.ndjson")
  if ! grep -qE '"success" *: *true' <<<"$out"; then say "import FAILED: $(head -c 1500 <<<"$out")"; return 1; fi
  say "imported $(grep -oE '"successCount" *: *[0-9]+' <<<"$out" | cut -d: -f2 | tr -d " ") objects"

  OK_CODES="400 404" call POST "$KB/api/data_views/default" '{"data_view_id": "codeguardian-logs", "force": true}' >/dev/null \
    || say "could not set the default data view (not critical)"

  say "Kibana rules (shown under Stack Management > Rules and on the Alerts dashboard)"
  for rule in "$KIBANA_DIR"/rules/*.json; do
    local id; id=$(basename "$rule" .json)
    if curl -s -o /dev/null -w '%{http_code}' -u "$AUTH" "$KB/api/alerting/rule/$id" | grep -q 200; then
      say "  rule $id exists"
    else
      call POST "$KB/api/alerting/rule/$id" "$(cat "$rule")" >/dev/null
      say "  rule $id created"
    fi
  done
  say "Kibana setup complete"
}

case "$MODE" in
  es) setup_elasticsearch ;;
  kibana) setup_kibana ;;
  *) say "unknown mode $MODE"; exit 2 ;;
esac
