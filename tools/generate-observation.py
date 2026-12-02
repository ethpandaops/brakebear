#!/usr/bin/env python3
"""Generate structural wire types; runtime schema validation enforces unions."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "internal/observation"
SCHEMA = json.loads((ROOT / "schema.json").read_text())
INITIALISMS = {
    "id": "ID", "ids": "IDs", "ns": "NS", "tc": "TC", "rx": "RX",
    "tx": "TX", "bps": "BPS", "uuid": "UUID",
}
DEFINITIONS = {}


def camel(key):
    return "".join(INITIALISMS.get(part, part.capitalize()) for part in key.split("_"))


def go_type(value, name):
    if "$ref" in value:
        ref = value["$ref"].split("/")[-1]
        return {"uint64": "string", "ns": "string", "id": "string", "uuid": "string"}.get(ref, camel(ref))
    if "oneOf" in value:
        return "any"
    kind = value.get("type")
    if kind == "array":
        return "[]" + go_type(value["items"], name + "Item")
    if kind == "object":
        fields = []
        for key, field in value.get("properties", {}).items():
            field_type = go_type(field, name + camel(key))
            fields.append(f'{camel(key)} {field_type} `json:"{key}" mapstructure:"{key}"`\n')
        DEFINITIONS[name] = f"type {name} struct {{\n{''.join(fields)}}}\n\n"
        return name
    if kind == "integer":
        return "int64"
    if kind == "boolean":
        return "bool"
    if kind == "string" or isinstance(value.get("const"), str):
        return "string"
    return "any"


for key, value in SCHEMA["$defs"].items():
    if value.get("type") == "object":
        go_type(value, camel(key))
for index, name in enumerate(("ContextData", "SamplesData")):
    go_type(SCHEMA["allOf"][1]["oneOf"][index]["properties"]["data"], name)

(ROOT / "wire_generated.go").write_text(
    "// Code generated from schema.json; DO NOT EDIT.\npackage observation\n\n"
    + "".join(DEFINITIONS.values())
)
