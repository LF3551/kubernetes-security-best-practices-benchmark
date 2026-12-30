# Kubernetes security best practices: what each control stops

Test code for the article [Kubernetes Security Best Practices: What Each Control Actually Stops](https://www.alekseialeinikov.com/en/blog/topics/architecture/secure-by-default-gke-reference-architecture-2026).

A throwaway kind cluster, one deliberately careless pod and 16 harmless actions. Each security control is switched on alone, then all together, and the script prints which actions still succeed. This is a defensive test for a cluster you own: it creates pods, reads `/proc/self/status`, writes empty files and opens HTTP connections. It contains no exploit code and does not leave the cluster.

## Requirements

Docker, kind 0.33, kubectl, Python 3.10 or newer. The node image is Kubernetes 1.37.0, pinned by digest. Ports: `127.0.0.1:5055` for the local registry.

## Run

```bash
python3 setup.py            # cluster, registry, neighbour service, one host outside the cluster
python3 matrix.py           # 16 actions x 9 configurations, about 3 minutes
python3 rollout.py          # Pod Security rollout traps, DNS trap, token override, node drain
python3 apps.py             # ten ordinary images under the restricted standard, about 6 minutes
python3 second_cluster.py   # NetworkPolicy without an enforcing CNI, Secrets encrypted in etcd
./teardown.sh
```

Every script uses its own kubeconfig in `work/`, so your current context is never touched.

## Files

- `policies/`: the NetworkPolicies, the ValidatingAdmissionPolicy and the hardened Deployment printed in the article. `__IMAGE__` in the Deployment is a placeholder for an image with a digest.
- `config/`: the two kind cluster definitions.
- `app/`: the test image, an ordinary Alpine image without a `USER` line.

## Reading the table

`yes` means the action succeeded, `no` means it was stopped. For the columns that reject the original pod (`psa-restricted`, `admission-policy`, `all`) the pod is first changed by exactly what the control demands, then every action adds one bad line to it. `own-secret` and `APP` are control rows: they have to stay `yes`.

## License

MIT
