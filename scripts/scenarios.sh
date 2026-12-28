#!/usr/bin/env bash
# Applies the real-world misconfiguration lab in deploy/scenarios/ to the
# kind cluster, then shows each failure as a client sees it. Use with
# `make scenarios` after `make deploy`.
set -euo pipefail
KUBECTL="kubectl --context kind-${KIND_CLUSTER:-talam-demo}"
cd "$(dirname "$0")/../deploy/scenarios"

$KUBECTL apply -f 00-healthy.yaml -f 10-missing-subset.yaml -f 12-missing-subset-exportto.yaml -f 13-missing-subset-selector.yaml -f 14-missing-subset-gateway.yaml -f 15-host-conflict.yaml \
  -f 20-mtls-mismatch.yaml -f 22-mtls-wildcard-trap.yaml -f 25-mtls-target-port.yaml -f 30-deny-all-shadow.yaml \
  -f 40-injection-skew.yaml -f 50-authz-http-deny-on-tcp.yaml -f 51-authz-http-allow-on-tcp.yaml -f 60-no-ready-subset.yaml
for ns in shop payments billing ledger legacy reviews ratings profiles fulfil inventory warehouse; do
  $KUBECTL -n "$ns" wait --for=condition=Available --timeout=180s deploy --all
done
# catalog-v2 never becomes ready: that's the scenario.
$KUBECTL -n catalog wait --for=condition=Available --timeout=180s deploy/catalog-v1
# Label after the pods exist: that's what leaves them without a sidecar.
$KUBECTL label namespace legacy istio-injection=enabled --overwrite

client() { $KUBECTL -n shop exec deploy/client -c curl -- curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@" || true; }
# For TCP ports: the status code, or curl's error when the connection dies.
tcp() { $KUBECTL -n shop exec deploy/client -c curl -- sh -c "curl -sS -o /dev/null -w '%{http_code}' --max-time 5 $1 2>&1 | tr '\n' ' '" || true; }
echo
echo "What a client in shop sees:"
echo "  healthy  api (v1 route)                 -> $(client http://api.shop:8000/get)"
echo "  missing  api with x-canary (subset v2)  -> $(client -H 'x-canary: true' http://api.shop:8000/get)"
echo "  conflict api with x-chaos (ignored 418)  -> $(client -H 'x-chaos: true' http://api.shop:8000/get)"
echo "  mtls     payments (DISABLE vs STRICT)   -> $(client http://payments.payments:8000/get)"
echo "  export   reviews (rule private to reviews) -> $(client http://reviews.reviews:8000/get)"
echo "  selector ratings (shop rule for app=report only) -> $(client http://ratings.ratings:8000/get)"
echo "  gateway  profiles via ingress (rule private to profiles) -> $(client -H 'Host: profiles.example.com' http://istio-ingressgateway.istio-system/get)"
echo "  wildcard fulfil (specific wildcard wins)  -> $(client http://fulfil.fulfil:8000/get)"
echo "  port     billing (DISABLE, pod port PERMISSIVE) -> $(client http://billing.billing/get)"
echo "  port     billing-named (named targetPort)   -> $(client http://billing-named.billing/get)"
echo "  authz    ledger (empty DENY rule)       -> $(client http://ledger.ledger:8000/get)"
echo "  tcp-deny inventory http /get, /admin, tcp 9000 -> $(client http://inventory.inventory:8000/get) $(client http://inventory.inventory:8000/admin) $(tcp http://inventory.inventory:9000/get)"
echo "  tcp-allw warehouse http GET, tcp 9000   -> $(client http://warehouse.warehouse:8000/get) $(tcp http://warehouse.warehouse:9000/get)"
echo "  ready    catalog v1, v2 (never ready)   -> $(client http://catalog.catalog:8000/get) $(client -H 'x-v2: true' http://catalog.catalog:8000/get)"
echo "  skew     legacy pods without a sidecar: $($KUBECTL -n legacy get pods -o jsonpath='{range .items[*]}{.metadata.name}={.spec.containers[*].name} {end}')"
