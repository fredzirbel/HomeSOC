#!/usr/bin/env bash
# Prepare Elasticsearch: set passwords, give each service its own small account,
# and create the two indices that the observer writes to. Compose runs this once
# at every start. It never deletes anything and skips indices that already exist.
set -euo pipefail

ES="${ES:-http://elasticsearch:9200}"

# Send one request. Stops the script with Elasticsearch's answer if it fails.
request() {
  local method="$1" path="$2" body="$3" answer
  answer="$(curl -sS --fail-with-body -K <(printf 'user = "elastic:%s"\n' "$ELASTIC_PASSWORD") \
    -X "$method" "$ES/$path" -H 'Content-Type: application/json' -d "$body")" || {
    echo "setup: $method $path failed: $answer" >&2
    exit 1
  }
}

create_index() {
  local name="$1" body="$2" status
  status="$(curl -sS -o /dev/null -w '%{http_code}' -I \
    -K <(printf 'user = "elastic:%s"\n' "$ELASTIC_PASSWORD") "$ES/$name")"
  if [ "$status" = 200 ]; then
    echo "setup: index $name exists, left as it is"
  else
    request PUT "$name" "$body"
    echo "setup: index $name created"
  fi
}

for value in "$ELASTIC_PASSWORD" "$KIBANA_SYSTEM_PASSWORD" "$LOGSTASH_PASSWORD" "$ELASTICSEARCH_PASSWORD"; do
  case "$value" in
    *[\"\\]*) echo 'setup: passwords must not contain " or \' >&2; exit 1 ;;
  esac
done

request POST _security/user/kibana_system/_password "{\"password\": \"$KIBANA_SYSTEM_PASSWORD\"}"

create_index homesoc-worker-status-v1 '{
  "settings": {"number_of_replicas": 0},
  "mappings": {"properties": {
    "@timestamp": {"type": "date"}, "last_seen": {"type": "date"},
    "processed": {"type": "long"}, "skipped": {"type": "long"},
    "alerts": {"type": "long"}, "suppressed": {"type": "long"},
    "indices": {"type": "long"}, "catching_up": {"type": "boolean"}
  }}
}'

create_index homesoc-alerts-observer-v1 '{
  "settings": {"number_of_replicas": 0},
  "mappings": {"properties": {
    "@timestamp": {"type": "date"}, "alert_id": {"type": "keyword"},
    "rule_id": {"type": "keyword"}, "rule_name": {"type": "keyword"},
    "severity": {"type": "keyword"}, "attack_technique": {"type": "keyword"},
    "source": {"type": "keyword"}, "host_name": {"type": "keyword"},
    "evidence": {"type": "text"}, "recommendation": {"type": "text"},
    "input_id": {"type": "keyword"}, "input_index": {"type": "keyword"},
    "input_time": {"type": "keyword"}, "dry_run": {"type": "boolean"}
  }}
}'

# Logstash may only add logs. It can't read, change or delete them.
request PUT _security/role/homesoc_logstash '{
  "cluster": ["monitor"],
  "indices": [
    {"names": ["proxmox-*", "suricata-*"], "privileges": ["auto_configure", "create_index", "create_doc"]}
  ]
}'
request PUT _security/user/homesoc_logstash \
  "{\"password\": \"$LOGSTASH_PASSWORD\", \"roles\": [\"homesoc_logstash\"]}"

# The observer may read Proxmox logs, add alerts and update its own status.
request PUT _security/role/homesoc_observer '{
  "cluster": [],
  "indices": [
    {"names": ["proxmox-*"], "privileges": ["read", "view_index_metadata"]},
    {"names": ["homesoc-alerts-observer-v1"], "privileges": ["create_doc"]},
    {"names": ["homesoc-worker-status-v1"], "privileges": ["index"]}
  ]
}'
request PUT "_security/user/$ELASTICSEARCH_USERNAME" \
  "{\"password\": \"$ELASTICSEARCH_PASSWORD\", \"roles\": [\"homesoc_observer\"]}"

echo "setup: done"
