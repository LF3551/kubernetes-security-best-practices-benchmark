"""Shared helpers: every kubectl call goes to the throwaway cluster's own kubeconfig."""
import json
import os
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent
WORK = ROOT / "work"
WORK.mkdir(exist_ok=True)
os.environ["KUBECONFIG"] = str(WORK / "kubeconfig")

CLUSTER = "sec-bench"
CLUSTER_B = "sec-bench-nopolicy"
REGISTRY = "sec-bench-registry"
OUTSIDE = "sec-bench-outside"
PORT = "5055"
NODE = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"


def run(*cmd, stdin=None, check=True, timeout=300):
    p = subprocess.run([str(c) for c in cmd], input=stdin, text=True, errors="replace", capture_output=True, timeout=timeout)
    if check and p.returncode:
        raise SystemExit(f"FAILED: {' '.join(map(str, cmd))}\n{p.stdout}{p.stderr}")
    return p


def k(*args, **kw):
    return run("kubectl", *args, **kw)


def apply(obj, check=True):
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return k("apply", "-f", "-", stdin=text, check=check)
