"""Rollout traps: Deployments under enforce, running pods, dry-run labels, the DNS trap, token override, debug containers."""
import json
import time

from common import *

env = json.loads((WORK / "env.json").read_text())
NS = "rollout"


def show(title, p):
    print(f"\n### {title}\nexit {p.returncode}\n{(p.stdout + p.stderr).strip()}")


def deploy(name, sc=None, **spec):
    c = {"name": "app", "image": env["image"]}
    if sc:
        c["securityContext"] = sc
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": NS},
            "spec": {"selector": {"matchLabels": {"app": name}}, "template": {"metadata": {"labels": {"app": name}},
                     "spec": {"terminationGracePeriodSeconds": 0, "containers": [c], **spec}}}}


def pod_sh(target, cmd):
    t = time.time()
    r = k("exec", "-n", NS, target, "--", "sh", "-c", cmd, check=False)
    r.stdout += f"[{time.time() - t:.1f} s]"
    return r


k("delete", "ns", NS, "--ignore-not-found", "--wait=true")
k("create", "ns", NS)
show("server-side dry run on an empty namespace", k("label", "--dry-run=server", "--overwrite", "ns", NS, "pod-security.kubernetes.io/enforce=restricted"))
apply(deploy("web"))
k("rollout", "status", "-n", NS, "deploy/web", "--timeout=60s")
show("server-side dry run with a running pod", k("label", "--dry-run=server", "--overwrite", "ns", NS, "pod-security.kubernetes.io/enforce=restricted"))
k("label", "ns", NS, "pod-security.kubernetes.io/warn=restricted", "pod-security.kubernetes.io/audit=restricted")
show("warn mode: apply a second Deployment", apply(deploy("web2")))
time.sleep(3)
show("warn mode: pods", k("get", "pods", "-n", NS))
k("label", "ns", NS, "pod-security.kubernetes.io/warn-", "pod-security.kubernetes.io/audit-")
show("enforce: label a namespace with running pods", k("label", "ns", NS, "pod-security.kubernetes.io/enforce=restricted"))
show("enforce: create a Deployment", apply(deploy("late")))
show("enforce: restart the old Deployment", k("rollout", "restart", "-n", NS, "deploy/web"))
time.sleep(6)
show("enforce: what is running", k("get", "deploy,pods", "-n", NS))
show("enforce: where the reason is", k("get", "events", "-n", NS, "--field-selector", "reason=FailedCreate", "-o", "custom-columns=OBJ:.involvedObject.name,MSG:.message"))

k("label", "ns", NS, "pod-security.kubernetes.io/enforce-")
k("delete", "deploy", "--all", "-n", NS)
k("wait", "-n", NS, "--for=delete", "pod", "--all", "--timeout=60s", check=False)

# Token override: ServiceAccount says no, pod spec says yes.
k("patch", "sa", "default", "-n", NS, "-p", '{"automountServiceAccountToken": false}')
for name, extra in (("sa-false", {}), ("pod-true", {"automountServiceAccountToken": True})):
    apply(deploy(name, **extra))
    k("rollout", "status", "-n", NS, f"deploy/{name}", "--timeout=60s")
    show(f"token file, {name}", pod_sh(f"deploy/{name}", "ls /var/run/secrets/kubernetes.io/serviceaccount/ 2>&1"))

# DNS trap.
apply(deploy("client"))
k("rollout", "status", "-n", NS, "deploy/client", "--timeout=60s")
ip = k("get", "svc", "-n", "payments", "payments", "-o", "jsonpath={.spec.clusterIP}").stdout
curl = "curl -sS -o /dev/null -m 8 -w '%{http_code} ' "
byname, byip = curl + "http://payments.payments:8080/", curl + f"http://{ip}:8080/"
show("no policy, by name", pod_sh("deploy/client", byname))
deny = (ROOT / "policies/network-default-deny.yaml").read_text().replace("namespace: shop", f"namespace: {NS}")
apply(deny)
apply({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "to-payments", "namespace": NS},
       "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "payments"}}}],
                                                                       "ports": [{"protocol": "TCP", "port": 8080}]}]}})
time.sleep(3)
show("deny + allow payments:8080, by name", pod_sh("deploy/client", byname))
show("deny + allow payments:8080, by service IP", pod_sh("deploy/client", byip))
apply((ROOT / "policies/network-allow-dns.yaml").read_text().replace("namespace: shop", f"namespace: {NS}"))
time.sleep(3)
show("plus allow DNS, by name", pod_sh("deploy/client", byname))

# Debug containers must not be a way around the image rule.
k("label", "ns", NS, "policy=enforced")
pod = k("get", "pod", "-n", NS, "-l", "app=client", "-o", "jsonpath={.items[0].metadata.name}").stdout
show("kubectl debug with a foreign image", k("debug", "-n", NS, pod, f"--image={env['foreign']}", "--", "true", check=False))
k("label", "ns", NS, "policy-")
show("what the default service account may do", k("auth", "can-i", "--list", "-n", "default", "--as", "system:serviceaccount:default:default"))

# User namespaces: root inside, somebody else outside.
apply(deploy("userns", hostUsers=False))
r = k("rollout", "status", "-n", NS, "deploy/userns", "--timeout=60s", check=False)
show("hostUsers: false starts", r)
show("uid and uid map", pod_sh("deploy/userns", "id -u; cat /proc/self/uid_map"))
k("label", "ns", NS, "pod-security.kubernetes.io/enforce=restricted")
sc = {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}}
show("restricted + root + hostUsers: false", k("create", "--dry-run=server", "-f", "-", check=False, stdin=json.dumps(
    {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "u", "namespace": NS}, "spec": {"hostUsers": False, "containers": [{"name": "a", "image": env["image"], "securityContext": sc}]}})))
k("delete", "ns", NS, "--wait=false")

# The delayed outage: enforce first, drain a node later.
NS = "drain"
k("delete", "ns", NS, "--ignore-not-found", "--wait=true")
k("create", "ns", NS)
apply(deploy("web"))
k("rollout", "status", "-n", NS, "deploy/web", "--timeout=60s")
k("label", "ns", NS, "pod-security.kubernetes.io/enforce=restricted")
show("after the label", k("get", "deploy", "-n", NS))
node = f"{CLUSTER}-worker"
k("drain", node, "--ignore-daemonsets", "--delete-emptydir-data", "--force", "--timeout=120s")
k("uncordon", node)
time.sleep(20)
show("after a node drain", k("get", "deploy,pods", "-n", NS))
k("delete", "ns", NS, "--wait=false")
