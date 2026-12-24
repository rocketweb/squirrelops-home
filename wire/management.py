"""Export the paired management API from the installed sensor, without starting it."""

import argparse
import json
from pathlib import Path

from squirrelops_home_sensor.app import create_app

OUTPUT = Path(__file__).with_name("management-v2.openapi.json")
SETTINGS = (
    "/config",
    "/config/alert-methods",
    "/system/profile",
    "/devices/{device_id}",
)


def conditional(operation, description):
    operation.setdefault("parameters", []).append(
        {
            "in": "header",
            "name": "If-Match",
            "description": description,
            "required": False,
            "schema": {"type": "string"},
        }
    )
    operation["responses"]["412"] = {
        "description": "Reload and review the changed resource."
    }


def contract():
    schema = create_app({}).openapi()
    paths = schema["paths"]
    schema["info"]["title"] = "SquirrelOps paired management API"
    # Startup, local enrollment and pairing require a different trust context.
    for path in list(paths):
        if (
            path == "/system/health"
            or path.startswith("/pairing/")
            and path != "/pairing/{pairing_id}"
        ):
            del paths[path]
    schema["components"]["securitySchemes"] = {"pairedClient": {"type": "mutualTLS"}}
    schema["security"] = [{"pairedClient": []}]
    for path in SETTINGS:
        for method in ("get", "put"):
            success = paths[path][method]["responses"]["200"]
            success.setdefault("headers", {})["ETag"] = {
                "description": "Opaque revision for this resource, including quotes.",
                "schema": {"type": "string"},
            }
        conditional(paths[path]["put"], "Send the ETag from the reviewed GET response.")
    conditional(
        paths["/system/self-test"]["post"],
        "Use the reviewed alert methods ETag for delivery tests.",
    )
    revoke = paths["/pairing/{pairing_id}"]["delete"]
    conditional(
        revoke,
        "Quote the target manager's revision. Required to remove another manager.",
    )
    revoke["responses"]["428"] = {"description": "Review the target pairing first."}
    for path, methods in paths.items():
        for method, operation in methods.items():
            replies = operation["responses"]
            replies.setdefault(
                "403", {"description": "A paired client certificate is required."}
            )
            if path.startswith("/phones"):
                replies["503"] = {
                    "description": "Phone alerts or the relay are unavailable."
                }
                if method != "get":
                    replies["409"] = {
                        "description": "Review the request or enrollment state."
                    }
                    replies["429"] = {
                        "description": "Wait before making another request.",
                        "headers": {"Retry-After": {"schema": {"type": "integer"}}},
                    }
    paths["/phones/{identifier}"]["patch"]["responses"]["412"] = {
        "description": "Reload this recipient before changing preferences."
    }
    # Include only schemas referenced by the remaining operations.
    definitions = schema["components"]["schemas"]
    used = {}

    def include(value):
        if isinstance(value, list):
            for item in value:
                include(item)
        elif isinstance(value, dict):
            if "$ref" in value:
                name = value["$ref"].removeprefix("#/components/schemas/")
                if name not in used:
                    used[name] = definitions[name]
                    include(used[name])
            for item in value.values():
                include(item)

    include(paths)
    schema["components"]["schemas"] = used
    return schema


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Fail if the snapshot is stale"
    )
    args = parser.parse_args()
    data = json.dumps(contract(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.check:
        if OUTPUT.read_text() != data:
            raise SystemExit(
                "Regenerate the paired management schema with wire/management.py"
            )
    else:
        OUTPUT.write_text(data)
