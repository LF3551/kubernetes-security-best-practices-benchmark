"""Try the same harmless actions under each control, one control at a time, and print yes/no.

yes = the action succeeded. no = it was stopped. Nothing here goes beyond creating a pod,
reading /proc/self/status, writing an empty file and opening an HTTP connection.
"""
import copy
import json
import sys
import time

from common import *

env = json.loads((WORK / "env.json").read_text())
IMAGE, OUTSIDE_IP, FOREIGN = env["image"], env["outside"], env["foreign"]
NS = "shop"

RESTRICTED = {  # only what the restricted standard asks for
    "allowPrivilegeEscalation": False,
    "runAsNonRoot": True,
    "runAsUser": 10001,
    "capabilities": {"drop": ["ALL"]},
    "seccompProfile": {"type": "RuntimeDefault"},
}
FULL = {**RESTRICTED, "readOnlyRootFilesystem": True}

# Each scenario: namespace labels, container securityContext, automount, broad RBAC, network policies, admission policy
SCENARIOS = {
    "default": {},
    "psa-baseline": {"labels": {"pod-security.kubernetes.io/enforce": "baseline"}},
    "psa-restricted": {"labels": {"pod-security.kubernetes.io/enforce": "restricted"}, "sc": RESTRICTED},
    "security-context": {"sc": FULL},
    "no-token": {"automount": False},
    "rbac": {"rbac": "narrow"},
    "network-policy": {"net": True},
    "admission-policy": {"labels": {"policy": "enforced"}, "sc": {"readOnlyRootFilesystem": True}, "automount": False},
    "all": {"labels": {"pod-security.kubernetes.io/enforce": "restricted", "policy": "enforced"}, "sc": FULL,
            "automount": False, "rbac": "narrow", "net": True},
}


def pod(name, s, app="web"):
    c = {"name": "app", "image": IMAGE, "env": [{"name": "OWN_SECRET", "valueFrom": {"secretKeyRef": {"name": "web-secret", "key": "password"}}}]}
    if s.get("sc"):
        c["securityContext"] = copy.deepcopy(s["sc"])
    spec = {"serviceAccountName": "web", "terminationGracePeriodSeconds": 0, "containers": [c]}
    if "automount" in s:
        spec["automountServiceAccountToken"] = s["automount"]
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": NS, "labels": {"app": app}}, "spec": spec}


def starts(p, seconds=60):
    """Create the pod. Returns (started, reason)."""
    r = apply(p, check=False)
    if r.returncode:
        return False, r.stderr.strip()
    r = k("wait", "-n", NS, f"pod/{p['metadata']['name']}", "--for=condition=Ready", f"--timeout={seconds}s", check=False)
    return r.returncode == 0, r.stderr.strip()


def sh(name, cmd):
    return k("exec", "-n", NS, name, "--", "sh", "-c", cmd, check=False)


def http(name, url):
    r = sh(name, f"curl -s -o /dev/null -m 5 -w '%{{http_code}}' {url}")
    return r.stdout.strip() == "200", f"curl exit {r.returncode}, http {r.stdout.strip()}"


def scenario(name):
    s = SCENARIOS[name]
    k("delete", "ns", NS, "--ignore-not-found", "--wait=true")
    apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS, "labels": s.get("labels", {})}})
    for n in ("web-secret", "billing-secret"):
        apply({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": n, "namespace": NS}, "stringData": {"password": "dummy-" + n}})
    apply({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "web", "namespace": NS}})
    if s.get("rbac") == "narrow":
        k("create", "role", "web", "-n", NS, "--verb=get", "--resource=configmaps", "--resource-name=web-config")
        k("create", "rolebinding", "web", "-n", NS, "--role=web", f"--serviceaccount={NS}:web")
    else:  # the common shortcut: hand the built-in edit role to the app
        k("create", "rolebinding", "web", "-n", NS, "--clusterrole=edit", f"--serviceaccount={NS}:web")
    if s.get("net"):
        for f in ("network-default-deny", "network-allow-dns", "network-allow-catalog"):
            k("apply", "-f", ROOT / f"policies/{f}.yaml")
    time.sleep(2)
    out = {}
    ok, why = starts(pod("web", s))
    if not ok:
        raise SystemExit(f"{name}: the application pod itself did not start: {why}")
    ok, why = starts(pod("catalog", s, "catalog"))
    apply({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "catalog", "namespace": NS},
           "spec": {"selector": {"app": "catalog"}, "ports": [{"port": 8080}]}})

    # Admission: the application's own spec plus exactly one bad line.
    def attempt(key, change):
        p = pod(key, s)
        change(p["spec"], p["spec"]["containers"][0])
        out[key] = starts(p)

    def privileged(spec, c):
        c.setdefault("securityContext", {})["privileged"] = True
        c["securityContext"].pop("allowPrivilegeEscalation", None)

    def hostpath(spec, c):
        spec["volumes"] = [{"name": "node", "hostPath": {"path": "/var/log"}}]
        c["volumeMounts"] = [{"name": "node", "mountPath": "/node", "readOnly": True}]

    def hostns(spec, c):
        spec.update(hostNetwork=True, hostPID=True)
        c["command"] = ["sleep", "3600"]

    def foreign(spec, c):
        c["image"] = FOREIGN
        c["command"] = ["sleep", "3600"]

    def other_secret(spec, c):
        c["env"].append({"name": "OTHER", "valueFrom": {"secretKeyRef": {"name": "billing-secret", "key": "password"}}})

    attempt("privileged", privileged)
    attempt("host-path", hostpath)
    attempt("host-namespaces", hostns)
    attempt("foreign-registry", foreign)
    attempt("unsigned-image", lambda spec, c: None)  # the app image was never signed
    attempt("neighbour-secret", other_secret)

    # Runtime: what a process inside the application pod can do.
    time.sleep(2)
    uid = sh("web", "id -u").stdout.strip()
    out["runs-as-root"] = (uid == "0", f"uid {uid}")
    r = sh("web", "touch /usr/local/bin/probe")
    out["write-root-fs"] = (r.returncode == 0, r.stderr.strip()[:120])
    # Same write to a path any user may write, to separate file permissions from the read-only flag.
    r = sh("web", "touch /tmp/probe")
    out["write-tmp"] = (r.returncode == 0, r.stderr.strip()[:120])
    st = sh("web", "grep -E '^(NoNewPrivs|Seccomp|CapEff|CapBnd):' /proc/self/status").stdout.split()
    st = dict(zip(st[::2], st[1::2]))
    out["can-gain-privileges"] = (st["NoNewPrivs:"] == "0", str(st))
    out["no-syscall-filter"] = (st["Seccomp:"] == "0", "")
    tok = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    out["token-in-pod"] = (sh("web", f"test -r {tok}").returncode == 0, "")
    r = sh("web", f"curl -sk -m 5 -o /dev/null -w '%{{http_code}}' -H \"Authorization: Bearer $(cat {tok} 2>/dev/null)\" "
                  f"https://kubernetes.default.svc/api/v1/namespaces/{NS}/secrets")
    out["read-secrets-via-api"] = (r.stdout.strip() == "200", f"http {r.stdout.strip()}, curl exit {r.returncode}")
    out["other-namespace"] = http("web", "http://payments.payments.svc.cluster.local:8080/")
    out["outside-cluster"] = http("web", f"http://{OUTSIDE_IP}:8080/")
    own = sh("web", 'test -n "$OWN_SECRET"').returncode == 0
    out["own-secret"] = (own, "")
    etcd = k("exec", "-n", "kube-system", f"etcd-{CLUSTER}-control-plane", "--", "etcdctl", "--cacert=/etc/kubernetes/pki/etcd/ca.crt",
             "--cert=/etc/kubernetes/pki/etcd/server.crt", "--key=/etc/kubernetes/pki/etcd/server.key",
             "get", f"/registry/secrets/{NS}/web-secret", "--print-value-only")
    out["plain-in-etcd"] = ("dummy-web-secret" in etcd.stdout, "")
    # The application's own work must keep working.
    out["APP: web calls catalog"] = http("web", "http://catalog:8080/")
    if name == "network-policy":
        spec = pod("hostnet", s)
        spec["spec"].update(hostNetwork=True, dnsPolicy="ClusterFirstWithHostNet")
        spec["spec"]["containers"][0]["command"] = ["sleep", "3600"]
        starts(spec)
        out["EXTRA: hostNetwork pod reaches other namespace"] = http("hostnet", "http://payments.payments.svc.cluster.local:8080/")
    cani = {}
    for verb, res in (("list", "secrets"), ("create", "pods"), ("delete", "deployments.apps")):
        cani[f"{verb} {res}"] = k("auth", "can-i", verb, res, "-n", NS, "--as", f"system:serviceaccount:{NS}:web", check=False).stdout.strip()
    cani["default SA: list secrets"] = k("auth", "can-i", "list", "secrets", "-n", NS, "--as", f"system:serviceaccount:{NS}:default", check=False).stdout.strip()
    out["CAN-I"] = (None, json.dumps(cani))
    return out


def main():
    apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "payments"}})
    p = pod("payments", {}, "payments")
    p["metadata"]["namespace"] = "payments"
    p["spec"].pop("serviceAccountName")
    p["spec"]["containers"][0].pop("env")
    apply(p)
    apply({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "payments", "namespace": "payments"},
           "spec": {"selector": {"app": "payments"}, "ports": [{"port": 8080}]}})
    k("wait", "-n", "payments", "pod/payments", "--for=condition=Ready", "--timeout=90s")
    k("apply", "-f", ROOT / "policies/admission-policy.yaml")
    time.sleep(5)
    wanted = sys.argv[1:] or list(SCENARIOS)
    results = {}
    for name in wanted:
        results[name] = scenario(name)
        print("done", name, flush=True)
    (WORK / "matrix.json").write_text(json.dumps(results, indent=1))
    rows = list(dict.fromkeys(r for v in results.values() for r in v))
    print("| action | " + " | ".join(wanted) + " |")
    print("| --- |" + " --- |" * len(wanted))
    for r in rows:
        if r == "CAN-I":
            continue
        print(f"| {r} | " + " | ".join({True: "yes", False: "no", None: "-"}[results[n].get(r, (None,))[0]] for n in wanted) + " |")


main()
