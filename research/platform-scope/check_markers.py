"""Rebuild the target graphs from uv.lock with PyPA packaging, without invoking uv."""

import tomllib

from packaging.markers import Marker

from study import HERE, read

PLATFORMS = {
    "linux": ("linux", "posix", "x86_64", "Linux"),
    "windows": ("win32", "nt", "AMD64", "Windows"),
    "macos": ("darwin", "posix", "arm64", "Darwin"),
}


def environment(target):
    system, os_name, machine, platform = PLATFORMS[target]
    return {
        "implementation_name": "cpython",
        "implementation_version": "3.13.5",
        "platform_python_implementation": "CPython",
        "python_version": "3.13",
        "python_full_version": "3.13.5",
        "sys_platform": system,
        "platform_machine": machine,
        "platform_system": platform,
        "os_name": os_name,
    }


def project(lock, target):
    env = environment(target)
    data = tomllib.loads(lock.read_text(encoding="utf-8"))
    pkgs = {p["name"]: p for p in data["package"]}
    if len(pkgs) != len(data["package"]) or data["requires-python"] != "==3.13.5":
        raise ValueError(f"Unsupported lock format for {lock}")

    def key(name):
        return name + "@" + pkgs[name]["version"]

    edges = set()
    todo = [(lock.parent.name, None)]
    visited = set()
    while todo:
        name, extra = todo.pop()
        if (name, extra) in visited:
            continue
        visited.add((name, extra))
        pkg = pkgs[name]
        deps = pkg.get("dependencies", []) if extra is None else pkg["optional-dependencies"][extra]
        for dep in deps:
            if "marker" in dep and not Marker(dep["marker"]).evaluate(environment=env):
                continue
            child = dep["name"]
            edges.add(key(name) + " -> " + key(child))
            todo.append((child, None))
            todo.extend((child, x) for x in dep.get("extra", []))
    return sorted(edges)


def main():
    count = 0
    for base in (HERE, HERE / "extension"):
        for name, case in read("graphs.json", base)["cases"].items():
            for target in PLATFORMS:
                edges = project(base / "locks" / name / "uv.lock", target)
                if edges != case["targets"][target]:
                    raise ValueError(f"Independent marker mismatch for {name} on {target}")
                count += 1
    print(f"Matched {count} projected graphs using packaging markers and locked extras")


if __name__ == "__main__":
    main()
