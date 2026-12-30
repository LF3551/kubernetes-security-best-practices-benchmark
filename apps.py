"""Do ordinary images run under the restricted standard? Four steps per image, each with a TCP readiness probe.

1 as-is          no securityContext, namespace enforces restricted
2 restricted     the fields the standard asks for, no runAsUser
3 + runAsUser    a numeric user, taken from the image's own documentation or passwd file
4 + read-only    readOnlyRootFilesystem with emptyDir only where the image writes
"""
import json
import sys
import time

from common import *

NS = "apps"
# image, port, uid for step 3, env, writable paths for step 4
APPS = [
    ("nginx:1.29", 80, 101, {}, ["/var/cache/nginx", "/run"]),
    ("nginxinc/nginx-unprivileged:1.29", 8080, 101, {}, ["/tmp"]),
    ("httpd:2.4", 80, 33, {}, ["/usr/local/apache2/logs"]),
    ("redis:8", 6379, 999, {}, ["/data"]),
    ("memcached:1.6", 11211, 11211, {}, []),
    ("postgres:18", 5432, 999, {"POSTGRES_PASSWORD": "dummy"}, ["/var/lib/postgresql", "/var/run/postgresql", "/tmp"]),
    ("mariadb:12", 3306, 999, {"MARIADB_ROOT_PASSWORD": "dummy"}, ["/var/lib/mysql", "/run/mysqld", "/tmp"]),
    ("rabbitmq:4", 5672, 999, {}, ["/var/lib/rabbitmq"]),
    ("grafana/grafana:12.3.0", 3000, 472, {}, ["/var/lib/grafana", "/tmp"]),
    ("prom/prometheus:v3.8.0", 9090, 65534, {}, ["/prometheus"]),
]
BASE = {"allowPrivilegeEscalation": False, "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}}


def attempt(image, port, env, sc, uid=None, paths=()):
    name = "t"
    k("delete", "pod", name, "-n", NS, "--ignore-not-found", "--grace-period=0", "--force", check=False)
    c = {"name": "app", "image": image, "readinessProbe": {"tcpSocket": {"port": port}, "periodSeconds": 1},
         "env": [{"name": a, "value": b} for a, b in env.items()]}
    if sc:
        c["securityContext"] = dict(sc)
    spec = {"containers": [c], "terminationGracePeriodSeconds": 0, "restartPolicy": "Never", "automountServiceAccountToken": False}
    if uid:
        spec["securityContext"] = {"runAsUser": uid, "runAsGroup": uid, "fsGroup": uid}
    if paths:
        spec["volumes"] = [{"name": f"v{i}", "emptyDir": {}} for i, _ in enumerate(paths)]
        c["volumeMounts"] = [{"name": f"v{i}", "mountPath": p} for i, p in enumerate(paths)]
    r = apply({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": NS}, "spec": spec}, check=False)
    if r.returncode:
        return "rejected", r.stderr.strip()[:160]
    end = time.time() + 240
    ready_since = None
    while time.time() < end:
        p = json.loads(k("get", "pod", name, "-n", NS, "-o", "json").stdout)
        cs = (p["status"].get("containerStatuses") or [{}])[0]
        if cs.get("ready"):
            ready_since = ready_since or time.time()
            if time.time() - ready_since > 5:
                return "runs", ""
        w = cs.get("state", {}).get("waiting", {})
        if w.get("reason") == "CreateContainerConfigError":
            return "config error", w.get("message", "")[:200]
        if p["status"].get("phase") in ("Failed", "Succeeded"):
            log = k("logs", name, "-n", NS, check=False)
            return "exits", " / ".join((log.stdout + log.stderr).strip().splitlines()[-3:])[:400]
        time.sleep(1)
    return "timeout", k("logs", name, "-n", NS, check=False).stdout[-300:]


k("delete", "ns", NS, "--ignore-not-found", "--wait=true")
apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS, "labels": {"pod-security.kubernetes.io/enforce": "restricted"}}})
time.sleep(2)
wanted = sys.argv[1:]
rows = []
for image, port, uid, env, paths in APPS:
    if wanted and not any(w in image for w in wanted):
        continue
    steps = [attempt(image, port, env, None), attempt(image, port, env, BASE), attempt(image, port, env, BASE, uid),
             attempt(image, port, env, {**BASE, "readOnlyRootFilesystem": True}, uid),
             attempt(image, port, env, {**BASE, "readOnlyRootFilesystem": True}, uid, paths)]
    rows.append((image, uid, steps))
    print(f"| {image} | " + " | ".join(s[0] for s in steps) + " |", flush=True)
    for s in steps[1:]:
        if s[1]:
            print("     ", s[0], ":", s[1].replace("\n", " / "), flush=True)
print("totals:", [sum(r[2][i][0] == "runs" for r in rows) for i in range(5)], "of", len(rows))
k("delete", "ns", NS, "--wait=false")
