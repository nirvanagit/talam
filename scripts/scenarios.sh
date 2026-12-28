#!/usr/bin/env bash
# Applies the real-world misconfiguration lab in deploy/scenarios/ to the
# kind cluster, then shows each failure as a client sees it. Use with
# `make scenarios` after `make deploy`.
set -euo pipefail
KUBECTL="kubectl --context kind-${KIND_CLUSTER:-talam-demo}"
cd "$(dirname "$0")/../deploy/scenarios"

$KUBECTL apply -f 00-healthy.yaml -f 10-missing-subset.yaml -f 15-host-conflict.yaml -f 20-mtls-mismatch.yaml -f 25-mtls-target-port.yaml -f 30-deny-all-shadow.yaml -f 40-injection-skew.yaml
for ns in shop payments billing ledger legacy; do
  $KUBECTL -n "$ns" wait --for=condition=Available --timeout=180s deploy --all
done
# Label after the pods exist: that's what leaves them without a sidecar.
$KUBECTL label namespace legacy istio-injection=enabled --overwrite

client() { $KUBECTL -n shop exec deploy/client -c curl -- curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@" || true; }
echo
echo "What a client in shop sees:"
echo "  healthy  api (v1 route)                 -> $(client http://api.shop:8000/get)"
echo "  missing  api with x-canary (subset v2)  -> $(client -H 'x-canary: true' http://api.shop:8000/get)"
echo "  conflict api with x-chaos (ignored 418)  -> $(client -H 'x-chaos: true' http://api.shop:8000/get)"
echo "  mtls     payments (DISABLE vs STRICT)   -> $(client http://payments.payments:8000/get)"
echo "  port     billing (DISABLE, pod port PERMISSIVE) -> $(client http://billing.billing/get)"
echo "  authz    ledger (empty DENY rule)       -> $(client http://ledger.ledger:8000/get)"
echo "  skew     legacy pods without a sidecar: $($KUBECTL -n legacy get pods -o jsonpath='{range .items[*]}{.metadata.name}={.spec.containers[*].name} {end}')"
