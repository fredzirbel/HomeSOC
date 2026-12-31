#!/usr/bin/env bash
# Prepare Elasticsearch: set passwords, give each service its own small account,
# create the two indices that the observer writes to, and set how long logs are kept.
# Compose runs this once at every start. Existing indices stay as they are.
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

for value in "$ELASTIC_PASSWORD" "$KIBANA_SYSTEM_PASSWORD" "$LOGSTASH_PASSWORD" "$ELASTICSEARCH_PASSWORD" "$PAGE_PASSWORD"; do
  case "$value" in
    *[\"\\]*) echo 'setup: passwords must not contain " or \' >&2; exit 1 ;;
  esac
done

LOG_DAYS="${LOG_DAYS:-30}"
[[ "$LOG_DAYS" =~ ^[1-9][0-9]*$ ]] || { echo 'setup: LOG_DAYS must be a whole number of days' >&2; exit 1; }

request POST _security/user/kibana_system/_password "{\"password\": \"$KIBANA_SYSTEM_PASSWORD\"}"

# Daily log indices are deleted LOG_DAYS days after their last day.
# This covers indices created from now on. Older ones have no end date.
request PUT _ilm/policy/homesoc-logs "{\"policy\": {\"phases\": {
  \"hot\": {\"actions\": {}},
  \"delete\": {\"min_age\": \"$((LOG_DAYS + 1))d\", \"actions\": {\"delete\": {}}}
}}}"
request PUT _index_template/homesoc-logs '{
  "index_patterns": ["proxmox-*", "suricata-*"], "priority": 200,
  "template": {
    "settings": {"number_of_replicas": 0, "index.lifecycle.name": "homesoc-logs"},
    "mappings": {"properties": {
      "@timestamp": {"type": "date"}, "host_name": {"type": "keyword"},
      "program": {"type": "keyword"}, "message": {"type": "text"}
    }}
  }
}'

create_index homesoc-worker-status-v1 '{"settings": {"number_of_replicas": 0}}'
request PUT homesoc-worker-status-v1/_mapping '{"properties": {
  "@timestamp": {"type": "date"}, "checked_until": {"type": "date"}, "last_seen": {"type": "date"},
  "processed": {"type": "long"}, "alerts": {"type": "long"},
  "silent_sources": {"type": "keyword"}, "broken_rules": {"type": "keyword"}
}}'

create_index homesoc-alerts-observer-v1 '{"settings": {"number_of_replicas": 0}}'
request PUT homesoc-alerts-observer-v1/_mapping '{"properties": {
  "@timestamp": {"type": "date"}, "first_seen": {"type": "date"}, "last_seen": {"type": "date"},
  "alert_id": {"type": "keyword"}, "key": {"type": "keyword"},
  "rule_id": {"type": "keyword"}, "rule_name": {"type": "keyword"},
  "severity": {"type": "keyword"}, "attack_technique": {"type": "keyword"},
  "host_name": {"type": "keyword"}, "source_ip": {"type": "keyword"}, "account": {"type": "keyword"},
  "evidence": {"type": "text"}
}}'

# Logstash may only add logs. It can't read, change or delete them.
request PUT _security/role/homesoc_logstash '{
  "cluster": ["monitor"],
  "indices": [
    {"names": ["proxmox-*", "suricata-*"], "privileges": ["auto_configure", "create_index", "create_doc"]}
  ]
}'
request PUT _security/user/homesoc_logstash \
  "{\"password\": \"$LOGSTASH_PASSWORD\", \"roles\": [\"homesoc_logstash\"]}"

# The observer may read logs, add alerts and update its own status.
request PUT _security/role/homesoc_observer '{
  "cluster": [],
  "indices": [
    {"names": ["proxmox-*", "suricata-*"], "privileges": ["read", "view_index_metadata"]},
    {"names": ["homesoc-alerts-observer-v1"], "privileges": ["read", "create_doc"]},
    {"names": ["homesoc-worker-status-v1"], "privileges": ["read", "index"]}
  ]
}'
request PUT "_security/user/$ELASTICSEARCH_USERNAME" \
  "{\"password\": \"$ELASTICSEARCH_PASSWORD\", \"roles\": [\"homesoc_observer\"]}"

# The page may only read.
request PUT _security/role/homesoc_page '{
  "cluster": [],
  "indices": [
    {"names": ["proxmox-*", "suricata-*", "homesoc-alerts-observer-v1", "homesoc-worker-status-v1"],
     "privileges": ["read", "view_index_metadata"]}
  ]
}'
request PUT _security/user/homesoc_page \
  "{\"password\": \"$PAGE_PASSWORD\", \"roles\": [\"homesoc_page\"]}"

echo "setup: done"
