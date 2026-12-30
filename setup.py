"""Create the kind cluster, a local registry, a neighbour namespace and one host outside the cluster."""
import json

from common import *

names = run("docker", "ps", "-a", "--format", "{{.Names}}").stdout.split()
if REGISTRY not in names:
    run("docker", "run", "-d", "--name", REGISTRY, "-p", f"127.0.0.1:{PORT}:5000", "registry:3")
if CLUSTER not in run("kind", "get", "clusters").stdout.split():
    run("kind", "create", "cluster", "--name", CLUSTER, "--image", NODE, "--config", ROOT / "config/kind.yaml",
        "--kubeconfig", WORK / "kubeconfig", "--wait", "180s", timeout=600)
nets = run("docker", "inspect", REGISTRY, "--format", "{{json .NetworkSettings.Networks}}").stdout
if '"kind"' not in nets:
    run("docker", "network", "connect", "kind", REGISTRY)
hosts = f'[host."http://{REGISTRY}:5000"]\n'
for node in run("kind", "get", "nodes", "--name", CLUSTER).stdout.split():
    d = f"/etc/containerd/certs.d/localhost:{PORT}"
    run("docker", "exec", "-i", node, "sh", "-c", f"mkdir -p {d} && cat > {d}/hosts.toml", stdin=hosts)

tag = f"localhost:{PORT}/shop/web:1"
run("docker", "build", "-q", "-t", tag, ROOT / "app", timeout=600)
out = run("docker", "push", tag).stdout
digest = [w for w in out.split() if w.startswith("sha256:")][-1]
image = f"localhost:{PORT}/shop/web@{digest}"
if OUTSIDE not in names:
    run("docker", "run", "-d", "--name", OUTSIDE, "--network", "kind", tag)
ip = json.loads(run("docker", "inspect", OUTSIDE).stdout)[0]["NetworkSettings"]["Networks"]["kind"]["IPAddress"]
# A second image name that is not from the approved registry.
run("docker", "pull", "-q", "busybox:1.37")
foreign = run("docker", "inspect", "busybox:1.37", "--format", "{{index .RepoDigests 0}}").stdout.strip()
(WORK / "env.json").write_text(json.dumps({"image": image, "outside": ip, "foreign": "docker.io/library/" + foreign}))
print("ready", k("version").stdout)
