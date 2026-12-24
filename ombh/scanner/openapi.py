"""Turn OpenAPI 3 / Swagger 2 documents into endpoints with plausible example values."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from .base import DiscoveredEndpoint
from .insertion import example_value

SPEC_PATHS = (
    "openapi.json", "swagger.json", "v3/api-docs", "v2/api-docs", "api/openapi.json", "api/swagger.json",
    "swagger/v1/swagger.json", "api-docs", "api/v1/openapi.json", "docs/openapi.json",
)
METHODS = ("get", "post", "put", "patch", "delete")


def is_spec(doc: Any) -> bool:
    return isinstance(doc, dict) and isinstance(doc.get("paths"), dict) and bool(doc.get("openapi") or doc.get("swagger"))


def _resolve(doc: dict, node: Any, depth: int = 0) -> dict:
    while isinstance(node, dict) and "$ref" in node and depth < 8:
        target: Any = doc
        for part in str(node["$ref"]).lstrip("#/").split("/"):
            target = target.get(part.replace("~1", "/").replace("~0", "~"), {}) if isinstance(target, dict) else {}
        node, depth = target, depth + 1
    return node if isinstance(node, dict) else {}


def example_for(doc: dict, schema: Any, name: str = "", depth: int = 0) -> Any:
    schema = _resolve(doc, schema)
    for key in ("example", "default"):
        if key in schema:
            return schema[key]
    if schema.get("enum"):
        return schema["enum"][0]
    for key in ("oneOf", "anyOf"):
        if schema.get(key):
            return example_for(doc, schema[key][0], name, depth + 1)
    if schema.get("allOf") and depth < 6:
        merged: dict[str, Any] = {}
        for part in schema["allOf"]:
            value = example_for(doc, part, name, depth + 1)
            if isinstance(value, dict):
                merged.update(value)
        return merged
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        if depth >= 5:
            return {}
        return {k: example_for(doc, v, k, depth + 1) for k, v in (schema.get("properties") or {}).items() if not _resolve(doc, v).get("readOnly")}
    if kind == "array":
        return [example_for(doc, schema.get("items"), name, depth + 1)] if depth < 5 else []
    if kind == "integer":
        return int(schema.get("minimum", 1) or 1)
    if kind == "number":
        return schema.get("minimum", 1) or 1
    if kind == "boolean":
        return True
    fmt = schema.get("format", "")
    return {
        "uuid": "11111111-1111-4111-8111-111111111111", "date": "2024-01-01", "date-time": "2024-01-01T00:00:00Z",
        "email": "test@example.com", "uri": "https://www.example.com/", "password": "Ombh-Test-1!", "ipv4": "203.0.113.7",
    }.get(fmt) or example_value(name)


def endpoints_from_spec(doc: dict, spec_url: str, identity: str = "") -> list[DiscoveredEndpoint]:
    """Endpoints of one document. Operations on other hosts are left out."""
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(spec_url))
    if doc.get("swagger"):
        prefix = str(doc.get("basePath") or "")
    else:
        servers = doc.get("servers") or [{}]
        server = urljoin(spec_url, str(servers[0].get("url") or "/")) if isinstance(servers[0], dict) else origin
        prefix = urlsplit(server).path if urlsplit(server).netloc == urlsplit(origin).netloc else ""
    out = []
    for path, item in doc["paths"].items():
        item = _resolve(doc, item)
        for method in METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            query: dict[str, str] = {}
            headers: dict[str, str] = {}
            cookies: dict[str, str] = {}
            path_params: dict[str, str] = {}
            body: Any = None
            form: dict[str, str] = {}
            for raw in [*(item.get("parameters") or []), *(op.get("parameters") or [])]:
                param = _resolve(doc, raw)
                name, where = str(param.get("name", "")), param.get("in")
                if where == "body":
                    body = example_for(doc, param.get("schema"), name)
                    continue
                value = param["example"] if "example" in param else example_for(doc, param.get("schema") or param, name)
                text = str(value).lower() if isinstance(value, bool) else str(value)
                if where in ("query", "formData", "header", "cookie", "path"):
                    {"query": query, "formData": form, "header": headers, "cookie": cookies, "path": path_params}[where][name] = text
            content = _resolve(doc, op.get("requestBody")).get("content") or {}
            for ctype, media in content.items():
                sample = media.get("example", example_for(doc, media.get("schema"))) if isinstance(media, dict) else None
                if "json" in ctype:
                    body = sample
                    break
                if "form" in ctype and isinstance(sample, dict):
                    form = {k: str(v) for k, v in sample.items()}
            url_path = path
            for part in [p[1:-1] for p in path.split("/") if p.startswith("{") and p.endswith("}")]:
                value = path_params.setdefault(part, example_value(part))
                url_path = url_path.replace("{" + part + "}", quote(value, safe=""))
            security = op.get("security", doc.get("security"))
            if method in ("get", "delete"):
                body = None
            fields = {**query, **form}
            out.append(
                DiscoveredEndpoint(
                    method=method.upper(),
                    url=origin + prefix.rstrip("/") + "/" + url_path.lstrip("/"),
                    params=list(fields),
                    form_fields=fields,
                    source="openapi",
                    headers={k: v for k, v in headers.items() if k.lower() not in ("authorization", "accept", "content-type")},
                    cookies=cookies,
                    json=body,
                    path_params=path_params,
                    identity=identity if security else "",
                    secured=bool(security),
                )
            )
    return out
