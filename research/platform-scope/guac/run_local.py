"""Run the live checks on a Unix host with a private database and loopback GUAC build."""

import argparse
import os
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.request import urlopen

STUDY = Path(__file__).resolve().parents[1]


@contextmanager
def server(args, env, root):
    with subprocess.Popen(args, env=env, cwd=root) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()


def ready(process, probe):
    for _ in range(200):
        if process.poll() is not None:
            raise RuntimeError(f"{process.args[0]} stopped during startup")
        try:
            if probe():
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"{process.args[0]} did not become ready")


def run(tools, order, root):
    pg = tools / "pgserver/pginstall/bin"
    env = dict(
        os.environ,
        HOME=str(root),
        XDG_CONFIG_HOME=str(root),
        GOMAXPROCS="3",
        NO_PROXY="localhost,127.0.0.1",
        no_proxy="localhost,127.0.0.1",
    )
    data = root / "db"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    subprocess.run(
        [
            pg / "initdb",
            "--no-sync",
            "--locale=C",
            "--encoding=UTF8",
            "-D",
            data,
            "-U",
            "local_probe",
            "--auth-local=trust",
            "--auth-host=reject",
        ],
        cwd=root,
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
    )

    def pg_ready():
        return (root / ".s.PGSQL.5432").exists() and subprocess.run(
            [pg / "pg_isready", "-h", root, "-U", "local_probe", "-d", "postgres"],
            cwd=root,
            env=env,
            stdout=subprocess.DEVNULL,
        ).returncode == 0

    def guac_ready():
        with urlopen(f"http://127.0.0.1:{port}/version", timeout=1) as r:
            return r.read().strip() == b"v1.1.0-local"

    with server([pg / "postgres", "-D", data, "-k", root, "-h", "", "-F"], env, root) as db:
        ready(db, pg_ready)
        with server(
            [
                tools / "local-guacgql",
                "--gql-backend",
                "ent",
                "--gql-listen-port",
                str(port),
                "--db-address",
                f"host={root} user=local_probe dbname=postgres sslmode=disable",
            ],
            env,
            root,
        ) as gql:
            ready(gql, guac_ready)
            subprocess.run(
                [
                    sys.executable,
                    STUDY / "check_guac.py",
                    "--port",
                    str(port),
                    "--guacone",
                    tools / "guacone",
                    "--order",
                    order,
                ],
                cwd=root,
                env=env,
                check=True,
                timeout=300,
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, default=STUDY / ".scratch/guac")
    args = parser.parse_args()
    for order in ("alphabetical", "depth"):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="bear-") as tmp:
            run(args.tools.resolve(), order, Path(tmp))


if __name__ == "__main__":
    main()
