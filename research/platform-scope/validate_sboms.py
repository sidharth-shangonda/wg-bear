"""Validate exported documents against the pinned CycloneDX 1.6 schemas."""

import argparse
import hashlib
import json
from pathlib import Path
from urllib.request import urlopen

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from study import HERE, TARGETS, cyclonedx, read

SCHEMAS = {
    "bom-1.6": "3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93",
    "jsf-0.82": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx": "baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e",
}


def validator():
    cache = HERE / ".scratch"
    cache.mkdir(exist_ok=True)
    registry = Registry()
    schemas = {}
    for name, digest in SCHEMAS.items():
        path = cache / f"{name}.schema.json"
        if path.exists():
            content = path.read_bytes()
        else:
            url = (
                "https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/" + path.name
            )
            with urlopen(url, timeout=30) as response:
                content = response.read()
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError(f"Checksum mismatch for {path.name}")
        if not path.exists():
            path.write_bytes(content)
        schemas[name] = doc = json.loads(content)
        registry = registry.with_resource(
            doc["$id"], Resource.from_contents(doc, default_specification=DRAFT7)
        )
    return Draft7Validator(schemas["bom-1.6"], registry=registry)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--extension", action="store_true")
    args = parser.parse_args()
    graphs = read("graphs.json", HERE / "extension" if args.extension else HERE)
    schema = validator()
    checked = 0
    for name, case in graphs["cases"].items():
        for target in TARGETS:
            path = args.directory / f"{name}-{target}.cdx.json"
            doc = json.loads(path.read_bytes())
            schema.validate(doc)
            if doc != cyclonedx(case, target, graphs):
                raise ValueError(f"Stale or modified export: {path.name}")
            checked += 1
    print(f"Validated {checked} CycloneDX 1.6 documents against schema and saved graphs")


if __name__ == "__main__":
    main()
