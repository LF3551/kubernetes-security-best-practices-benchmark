"""Second cluster: does NetworkPolicy do anything without a CNI that enforces it, and is a Secret readable in etcd with encryption on?"""
import base64
import os
import time

from common import *

os.environ["KUBECONFIG"] = str(WORK / "kubeconfig-b")
FLANNEL = "https://github.com/flannel-io/flannel/releases/download/v0.27.4/kube-flannel.yml"
enc = WORK / "encryption.yaml"
key = base64.b64encode(os.urandom(32)).decode()  # throwaway key, deleted with the cluster
enc.write_text(f"""apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: [secrets]
    providers:
      - secretbox:
          keys:
            - name: key1
              secret: {key}
      - identity: {{}}
""")
cfg = WORK / "kind-b.yaml"
cfg.write_text((ROOT / "config/kind-no-policy-cni.yaml").read_text().replace("__ENCRYPTION_CONFIG__", str(enc)))
run("kind", "create", "cluster", "--name", CLUSTER_B, "--image", NODE, "--config", cfg, "--kubeconfig", WORK / "kubeconfig-b", timeout=600)
# kind's node image does not ship the bridge plugin that flannel delegates to.
arch = run("docker", "exec", f"{CLUSTER_B}-control-plane", "uname", "-m").stdout.strip().replace("aarch64", "arm64").replace("x86_64", "amd64")
url = f"https://github.com/containernetworking/plugins/releases/download/v1.8.0/cni-plugins-linux-{arch}-v1.8.0.tgz"
run("docker", "exec", f"{CLUSTER_B}-control-plane", "sh", "-c", f"curl -sL {url} | tar xz -C /opt/cni/bin ./bridge", timeout=300)
k("apply", "-f", FLANNEL)
k("wait", "node", "--all", "--for=condition=Ready", "--timeout=180s")
IMG = "nginxinc/nginx-unprivileged:1.29"
for ns in ("shop", "payments"):
    k("create", "ns", ns)
    k("run", "web", "-n", ns, f"--image={IMG}", "--port=8080")
    k("expose", "pod", "web", "-n", ns, "--port=8080")
for ns in ("shop", "payments"):
    k("wait", "-n", ns, "pod/web", "--for=condition=Ready", "--timeout=180s")
r = k("apply", "-f", ROOT / "policies/network-default-deny.yaml")
print("policy:", (r.stdout + r.stderr).strip())
time.sleep(5)
r = k("exec", "-n", "shop", "web", "--", "curl", "-s", "-o", "/dev/null", "-m", "5", "-w", "%{http_code}", "http://web.payments:8080/", check=False)
print("shop -> payments under default deny:", r.stdout, "exit", r.returncode)
k("create", "secret", "generic", "demo", "-n", "shop", "--from-literal=password=dummy-value")
r = k("exec", "-n", "kube-system", f"etcd-{CLUSTER_B}-control-plane", "--", "etcdctl", "--cacert=/etc/kubernetes/pki/etcd/ca.crt",
      "--cert=/etc/kubernetes/pki/etcd/server.crt", "--key=/etc/kubernetes/pki/etcd/server.key", "get", "/registry/secrets/shop/demo", "--print-value-only")
print("etcd value readable:", "dummy-value" in r.stdout, "| prefix:", r.stdout[:32])
print("API still returns it:", base64.b64decode(k("get", "secret", "demo", "-n", "shop", "-o", "jsonpath={.data.password}").stdout).decode())
run("kind", "delete", "cluster", "--name", CLUSTER_B, "--kubeconfig", WORK / "kubeconfig-b")
enc.unlink()
