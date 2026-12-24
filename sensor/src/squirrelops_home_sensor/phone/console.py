"""Linux phone approval using the root-only recovery socket."""

import argparse
import os
import re
import sys
from datetime import datetime

from ..recovery import _request


async def dispatch(service, request):
    from fastapi import HTTPException

    try:
        if request == {"action": "phones", "op": "cleanup"}:
            await service.retry_cleanup()
            return {"ok": True}
        async with service.lock:
            match request:
                case {"op": "provision", "environment": env} if env in ("sandbox", "production"):
                    return {"public": await service.provision(environment=env)}
                case {"op": "identity"} if "environment" not in request:
                    if service.beat is None or not service.ready:
                        return {"error": True}
                    return {"public": service.beat.public.hex()}
                case {"op": "list"}:
                    return {
                        "environment": service.environment if service.ready else "unconfigured",
                        "pending": service.pending_list(None),
                        "phones": await service.inventory(None),
                    }
                case {"op": "inspect", "id": str(key)}:
                    return await service.inspect(key, None)
                case {"op": "approve", "id": str(key), "claim": str(claim)}:
                    return await service.approve(key, None, claim)
                case {"op": "remove", "id": str(key)}:
                    await service.remove(key)
                case {"op": "cancel", "id": str(key)}:
                    await service.cancel_request(key, None)
                case _:
                    raise ValueError()
        return {"ok": True}
    except (HTTPException, KeyError, ValueError, TypeError, OSError):
        return {"error": True}


def call(op, **params):
    result = _request(dict(action="phones", op=op, **params))
    if result.get("error"):
        raise ValueError()
    return result


def safe(value):
    if not isinstance(value, str) or not value.isprintable() or len(value) > 80:
        raise ValueError()
    return value


def display_name(value):
    if not isinstance(value, str):
        return "(unnamed)"
    text = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in value[:81])
    return text if len(text) <= 80 else text[:77] + "..."


def describe(item):
    print(safe(item["id"]), display_name(item["name"]), safe(item["state"]), safe(item.get("minimum", "")))
    if item.get("failure"):
        print("Last delivery error", safe(item["failure"]))


def main():
    parser = argparse.ArgumentParser(prog="squirrelops phones", allow_abbrev=False)
    parser.add_argument("op", choices=["identity", "list", "confirm", "remove", "cleanup"])
    parser.add_argument("identifier", nargs="?")
    parser.add_argument("--environment", choices=("sandbox", "production"))
    args = parser.parse_args()
    if args.environment and args.op != "identity":
        parser.error("Only identity can select a notification environment.")
    if os.geteuid() != 0:
        parser.error("Run sudo squirrelops phones on the Linux sensor.")
    if (args.op == "remove") != bool(args.identifier):
        parser.error("Only remove takes a phone ID.")
    try:
        if args.op == "identity":
            result = call("provision", environment=args.environment) if args.environment else call("identity")
            print(safe(result["public"]))
            return 0
        if args.op == "cleanup":
            return 0 if call("cleanup")["ok"] else 1
        state = call("list")
        if args.op == "list":
            print("Relay environment", safe(state["environment"]))
            for item in state["phones"] + state["pending"]:
                describe(item)
            print(len(state["phones"]), "recipients,", len(state["pending"]), "pending")
            return 0
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            parser.error("Use a private interactive terminal.")
        if args.op == "remove":
            item = next(p for p in state["phones"] if p["id"] == args.identifier)
            describe(item)
            if input("Type REMOVE to stop notifications for this phone. ") != "REMOVE":
                return 1
            if not call("remove", id=item["id"])["ok"]:
                raise ValueError()
            print("Delivery stopped. List phones to check pending relay cleanup.")
            return 0
        items = state["pending"]
        if not items:
            print("No pending phone. Choose Turn on phone alerts in SquirrelOps first.")
            return 1
        for index, item in enumerate(items, 1):
            print(
                index,
                display_name(item["name"]),
                "expires",
                datetime.fromtimestamp(int(item["expires_at"])).strftime("%H:%M:%S"),
            )
        index = 1 if len(items) == 1 else int(input("Select phone number. "))
        if not 1 <= index <= len(items):
            return 1
        key = items[index - 1]["id"]
        info = call("inspect", id=key)
        if info["state"] != "claimed":
            print("Wait for the phone to display six digits, then run confirm again.")
            return 1
        if not re.fullmatch("[0-9]{6}", info["comparison"]):
            raise ValueError()
        print("Compare this number with the phone", info["comparison"])
        action = input("Type APPROVE only if they match, or CANCEL to discard this request. ")
        if action == "CANCEL":
            call("cancel", id=key)
            return 0
        if action != "APPROVE":
            return 1
        if call("approve", id=key, claim=info["claim"])["state"] == "active":
            print("Phone approved. Test notification queued.")
            return 0
    except (
        AttributeError,
        KeyError,
        TypeError,
        OverflowError,
        OSError,
        EOFError,
        ValueError,
        StopIteration,
        KeyboardInterrupt,
    ):
        pass
    if args.op == "identity":
        print(
            "Could not load the signing identity. Check sudo squirrelops phones list. "
            "An existing identity cannot switch environments.",
            file=sys.stderr,
        )
        return 1
    print("Not confirmed. List phones and check the request before trying again.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
