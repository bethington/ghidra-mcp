"""Everything readable about a program, as one flat ``{key: value}`` dict.

A write test compares two of these. What a tool SAYS it did is not evidence; what differs
between the two is, and so is everything that differs and should not. Flat keys make both
readable: ``fn/10001000/signature``, ``type/CLIENT_ID``, ``global/10003004``.
"""
from __future__ import annotations

from typing import Any

FUNCTION_FIELDS = ("signature,comments,labels,tags,parameters,locals,callees,"
                   "body_start,body_end,disassembly")
BULK = 20                      # get_functions refuses more references than this
DATA_BLOCK = ("10003000", "10003fff")
COMMENT_KINDS = ("plate", "pre", "eol", "post", "repeatable")


class _Absent:
    def __repr__(self) -> str:
        return "ABSENT"


ABSENT = _Absent()


def capture(server, program: str) -> dict[str, Any]:
    def get(path: str, **params) -> dict[str, Any]:
        body = server.http("GET", path, program=program, **params)
        if "error" in body:
            raise RuntimeError(f"cannot read state: {path} {params}: {body['error']}")
        return body

    state: dict[str, Any] = {}
    listed = [f["address"] for f in get("/find_functions", limit=500)["functions"]
              if not f.get("is_external")]
    for start in range(0, len(listed), BULK):
        refs = ",".join("0x" + a for a in listed[start:start + BULK])
        for fn in get("/get_functions", functions=refs, fields=FUNCTION_FIELDS,
                      include_disasm="true")["functions"].values():
            _function(state, fn)

    in_data: set[str] = set()
    # limit=0 means "no limit" on every listing used here.
    for item in get("/list_program_items", kind="data_items", limit=0)["items"]:
        state[f"data/{item['address']}"] = f"{item['type']}[{item['size']}]"
        in_data.add(item["address"])
    for line in get("/list_globals", limit=1000)["globals"]:
        name, _, rest = line.partition(" @ ")
        address = rest.split(" ", 1)[0]
        state[f"global/{address}/{name}"] = rest.split(" ", 1)[1]
        in_data.add(address)
    for address in sorted(a for a in in_data if DATA_BLOCK[0] <= a <= DATA_BLOCK[1]):
        references = get("/get_xrefs_from", address="0x" + address)["references"]
        if references:
            state[f"references/{address}"] = sorted(references)
        comments = get("/get_comment", address="0x" + address)
        for kind in COMMENT_KINDS:
            if comments[kind] is not None:
                state[f"comment/{address}/{kind}"] = comments[kind]
    for item in get("/list_program_items", kind="segments", limit=0)["items"]:
        state[f"segment/{item['name']}"] = {k: v for k, v in item.items() if k != "name"}
    for kind in ("imports", "exports"):
        for item in get("/list_program_items", kind=kind, limit=0)["items"]:
            state[f"{kind}/{item['address']}/{item['name']}"] = True
    for item in get("/list_program_items", kind="equates", limit=0,
                    include_references="true")["items"]:
        state[f"equate/{item['name']}"] = item
    for item in get("/find_data_types", limit=0)["data_types"]:
        state[f"type/{item['path']}"] = f"{item['kind']}[{item['size']}]"
        if item["kind"] == "struct":
            layout = get("/get_struct_layout", struct_name=item["path"])
            state[f"layout/{item['path']}"] = layout["fields"]
    for item in get("/list_bookmarks")["bookmarks"]:
        state[f"bookmark/{item['address']}/{item['category']}"] = item["comment"]
    for item in get("/list_function_tags", limit=0)["tags"]:
        state[f"tag/{item['name']}"] = item.get("comment") or ""
    for item in get("/list_properties")["property_maps"]:
        state[f"propertymap/{item['name']}"] = item
    options = get("/get_program_options", group="Program Information")["options"]
    for item in options:
        if not item["is_default"]:      # a default is registered by a session, not stored
            state[f"option/Program Information/{item['name']}"] = item["value"]
    for item in get("/list_analyzers")["analyzers"]:
        state[f"analyzer/{item['name']}"] = item["enabled"]
    return state


def _function(state: dict[str, Any], fn: dict[str, Any]) -> None:
    key = f"fn/{fn['address']}"
    for name in ("name", "signature", "body_start", "body_end"):
        state[f"{key}/{name}"] = fn[name]
    state[f"{key}/tags"] = sorted(t if isinstance(t, str) else t["name"] for t in fn["tags"])
    state[f"{key}/callees"] = sorted(c["name"] for c in fn["callees"])
    state[f"{key}/disassembly"] = fn["disassembly"]
    for label in fn["labels"]:
        state[f"{key}/label/{label['address']}/{label['name']}"] = label["source"]
    for comment in fn["comments"]:
        state[f"{key}/comment/{comment['address']}/{comment['kind']}"] = comment["text"]
    for var in fn["parameters"] + fn["locals"]:
        state[f"{key}/var/{var['storage']}"] = f"{var['type']} {var['name']}"


def diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, tuple[Any, Any]]:
    """Every key whose value differs, with ABSENT standing for a key one side lacks."""
    return {k: (before.get(k, ABSENT), after.get(k, ABSENT))
            for k in sorted(before.keys() | after.keys())
            if before.get(k, ABSENT) != after.get(k, ABSENT)}
