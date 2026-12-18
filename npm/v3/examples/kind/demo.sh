#!/usr/bin/env bash
set -euo pipefail

example_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd -- "$example_dir/../.."
for tool in docker kind kubectl go; do
    command -v "$tool" >/dev/null || { printf 'Missing tool: %s\n' "$tool" >&2; exit 1; }
done
docker info >/dev/null
cluster=${CLUSTER_NAME:-npm-v3-demo}
if kind get clusters | grep -Fxq "$cluster"; then
    printf 'Cluster %s already exists; choose a different CLUSTER_NAME or delete that experiment first.\n' "$cluster" >&2
    exit 1
fi

mkdir -p bin .kind
kubeconfig="$PWD/.kind/$cluster.kubeconfig"
work=$(mktemp -d)
trap 'rm -f -- "$work/pod.json" "$work/policy.json" "$work/allow.yaml"; rmdir -- "$work"' EXIT

go test ./...
CGO_ENABLED=0 GOOS=linux go build -o bin/npm-v3 ./cmd/npm-v3
CGO_ENABLED=0 GOOS=linux go test -c -o bin/npm-v3.test .
kind create cluster --name "$cluster" --config "$example_dir/kind.yaml" --kubeconfig "$kubeconfig" --wait 120s
k() { kubectl --kubeconfig "$kubeconfig" "$@"; }
k -n kube-system rollout status daemonset/kindnet --timeout=120s
# Newer kindnet builds enforce policies themselves; isolate our datapath.
k -n kube-system set image daemonset/kindnet kindnet-cni=docker.io/kindest/kindnetd:v20230511-dc714da8
k -n kube-system rollout status daemonset/kindnet --timeout=180s
if k get crd -o name | grep -qi cilium; then
    printf 'Unexpected Cilium CRDs in the fresh cluster.\n' >&2
    exit 1
fi
k apply -f "$example_dir/workloads.yaml"
k -n npm-v3-demo wait pod --all --for=condition=Ready --timeout=180s
server_ip=$(k -n npm-v3-demo get pod server -o jsonpath='{.status.podIP}')
allowed_ip=$(k -n npm-v3-demo get pod allowed -o jsonpath='{.status.podIP}')
node=$(k -n npm-v3-demo get pod server -o jsonpath='{.spec.nodeName}')
ifindex=$(k -n npm-v3-demo exec server -- cat /sys/class/net/eth0/iflink)
k -n npm-v3-demo get pod server -o json > "$work/pod.json"
docker exec "$node" mkdir -p /opt/npm-v3
docker cp bin/npm-v3 "$node:/usr/local/bin/npm-v3"
docker cp bin/npm-v3.test "$node:/usr/local/bin/npm-v3-test"
docker cp "$work/pod.json" "$node:/opt/npm-v3/pod.json"
docker exec "$node" env NPM_V3_KERNEL_TEST=1 /usr/local/bin/npm-v3-test -test.v
docker exec "$node" sh -ec 'mkdir -p /opt/npm-v3/bpf; mount -t bpf bpf /opt/npm-v3/bpf'
pin=/opt/npm-v3/bpf/server

expect_allowed() {
    local response
    response=$(k -n npm-v3-demo exec "$1" -- wget -T 2 -qO- "http://$server_ip:8080")
    [[ "$response" == npm-v3 ]] || { printf 'Unexpected HTTP response: %s\n' "$response" >&2; exit 1; }
    printf 'PASS: %s -> server allowed\n' "$1"
}
expect_denied() {
    local output
    if output=$(k -n npm-v3-demo exec "$1" -- wget -T 2 -O- "http://$server_ip:8080" 2>&1); then
        printf 'FAIL: %s unexpectedly reached server\n' "$1" >&2
        exit 1
    fi
    if ! grep -qi 'timed out' <<< "$output"; then
        printf 'Unexpected failure (not a policy timeout): %s\n' "$output" >&2
        exit 1
    fi
    printf 'PASS: %s -> server blocked\n' "$1"
}
apply_policy() {
    k -n npm-v3-demo get networkpolicy server-ingress -o json > "$work/policy.json"
    docker cp "$work/policy.json" "$node:/opt/npm-v3/policy.json"
    docker exec "$node" npm-v3 apply --policy /opt/npm-v3/policy.json \
        --pod /opt/npm-v3/pod.json --ifindex "$ifindex" --pin "$pin"
}

printf '\nBaseline: the pinned kindnet build has no policy engine.\n'
expect_allowed allowed
expect_allowed denied
apply_policy
printf '\nDefault-deny ingress:\n'
expect_denied allowed
expect_denied denied

cat > "$work/allow.yaml" <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: server-ingress
  namespace: npm-v3-demo
spec:
  podSelector:
    matchLabels:
      app: server
  policyTypes: [Ingress]
  ingress:
    - from:
        - ipBlock:
            cidr: $allowed_ip/32
      ports:
        - protocol: TCP
          port: 8080
EOF
k apply -f "$work/allow.yaml"
apply_policy
printf '\nAllow only the allowed pod on TCP/8080:\n'
expect_allowed allowed
expect_denied denied

docker exec "$node" npm-v3 detach --pin "$pin"
printf '\nDetach restores connectivity:\n'
expect_allowed allowed
expect_allowed denied
apply_policy
expect_allowed allowed
expect_denied denied
printf '\nCluster retained with enforcement active. Kubeconfig: %s\n' "$kubeconfig"
printf 'Cleanup: kind delete cluster --name %s\n' "$cluster"
