"""What the worker and the page both need from Elasticsearch."""
import warnings
from datetime import datetime
from typing import Any

from elasticsearch import Elasticsearch, ElasticsearchWarning

from libs.config import Settings
from libs.rules import Row, Rule

ALERTS = "homesoc-alerts-observer-v1"
STATUS = "homesoc-worker-status-v1"

# ES|QL returns 1,000 rows at most unless a query says otherwise. That is plenty here.
warnings.filterwarnings("ignore", "No limit defined", ElasticsearchWarning)


def connect(config: Settings) -> Elasticsearch:
    login = (config.elasticsearch_username, config.elasticsearch_password)
    return Elasticsearch(config.elasticsearch_url, basic_auth=login if all(login) else None,
                         verify_certs=config.elasticsearch_verify_certs,
                         request_timeout=10, max_retries=0)


def ask(client: Elasticsearch, query: str, start: datetime, end: datetime, **params: Any) -> list[Row]:
    """Run one ES|QL query. ?_tstart and ?_tend are the names that Kibana fills in too."""
    values = {"_tstart": start.isoformat(), "_tend": end.isoformat(), **params}
    answer = client.esql.query(query=query, params=[{k: v} for k, v in values.items() if f"?{k}" in query],
                               allow_partial_results=False)
    names = [column["name"] for column in answer["columns"]]
    return [dict(zip(names, row)) for row in answer["values"]]


def run_rule(client: Elasticsearch, rule: Rule, end: datetime) -> list[Row]:
    return ask(client, rule.query, end - rule.window, end)
