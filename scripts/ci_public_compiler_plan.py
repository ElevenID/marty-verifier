#!/usr/bin/env python3
"""List registry-only compiler unit candidates for an isolated cache producer.

The full Cargo unit graph may reference private dependencies. Only public crates
whose complete dependency closure is registry-only are reported; paths and
private graph topology are never emitted. This is a plan, not a cache export.
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
PUBLIC_ID = re.compile(re.escape(REGISTRY) + r"#([A-Za-z0-9_-]+)@([0-9][A-Za-z0-9.+-]*)\Z")
FEATURE = re.compile(r"[A-Za-z0-9_+./:-]+\Z")
CANONICAL_REGISTRY = "/usr/local/cargo/registry/"


def public_plan(graph: dict, cargo_home: str, limit: int = 24) -> dict:
    units = graph["units"]
    registry = cargo_home.rstrip("/") + "/registry/"
    source_root = registry + "src/"
    visiting = set()

    @functools.cache
    def candidate(index: int):
        if type(index) is not int or not 0 <= index < len(units) or index in visiting:
            return None
        unit = units[index]
        match = PUBLIC_ID.fullmatch(unit.get("pkg_id", ""))
        if not match:
            return None
        target = unit["target"]
        path = target.get("src_path", "")
        if not path.startswith(source_root) or ".." in PurePosixPath(path).parts:
            return None
        features = unit.get("features", [])
        if not isinstance(features, list) or any(not isinstance(f, str) or not FEATURE.fullmatch(f) for f in features):
            return None
        # Match Application's existing seed unit-key calculation.
        value = {name: item for name, item in unit.items() if name != "dependencies"}
        value["target"] = dict(target, src_path=path.replace(registry, CANONICAL_REGISTRY, 1))
        edges = []
        closure = set()
        visiting.add(index)
        try:
            for edge in unit["dependencies"]:
                child = candidate(edge["index"])
                if child is None:
                    return None
                key, members, _ = child
                closure.update(members)
                edges.append(json.dumps({**{k: v for k, v in edge.items() if k != "index"}, "unitKey": key},
                                        sort_keys=True))
            value["dependencies"] = sorted(edges)
            key = hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
            closure.add(key)
            record = {"name": match[1], "version": match[2], "features": sorted(features),
                      "unit_key": key, "closure_units": len(closure)}
            return key, frozenset(closure), record
        finally:
            visiting.remove(index)

    eligible = {}
    for index in range(len(units)):
        result = candidate(index)
        if result is not None:
            key, _, record = result
            eligible[key] = record
    # Larger pure-public closures first; a recipe producer can use these as
    # roots while validating exact unit keys under the real compiler profile.
    roots = sorted(eligible.values(), key=lambda item: (-item["closure_units"], item["name"],
                                                       item["version"], item["unit_key"]))
    return {"schema": 1, "registry_only_units": len(eligible), "candidate_roots": roots[:limit]}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("graph", type=Path)
    parser.add_argument("--cargo-home", default=str(Path.home() / ".cargo"))
    args = parser.parse_args()
    print(json.dumps(public_plan(json.loads(args.graph.read_text()), args.cargo_home), sort_keys=True))


if __name__ == "__main__":
    main()
