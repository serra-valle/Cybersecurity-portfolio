#!/usr/bin/env bash
set -u
set -o pipefail

NAMESPACE="aegis-policy-test"
TARGET_SELECTOR="app=aegis-isolation-target"
PEER_SELECTOR="app=aegis-isolation-peer"
EVIDENCE_ROOT="evidence/phase4"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
EVIDENCE_DIR="${EVIDENCE_ROOT}/${STAMP}"

mkdir -p "$EVIDENCE_DIR"
LOG="${EVIDENCE_DIR}/calico-isolation-acceptance.txt"
exec > >(tee "$LOG") 2>&1

fail() {
    echo "FAIL: $*"
    exit 1
}

echo "UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "Namespace: ${NAMESPACE}"
echo "Evidence: ${EVIDENCE_DIR}"

kubectl rollout status deployment/aegis-isolation-target \
    -n "$NAMESPACE" --timeout=120s || fail "Target rollout failed"

kubectl rollout status deployment/aegis-isolation-peer \
    -n "$NAMESPACE" --timeout=120s || fail "Peer rollout failed"

TARGET="$(kubectl get pod -n "$NAMESPACE" -l "$TARGET_SELECTOR" \
    -o jsonpath='{.items[0].metadata.name}')"
PEER="$(kubectl get pod -n "$NAMESPACE" -l "$PEER_SELECTOR" \
    -o jsonpath='{.items[0].metadata.name}')"

[ -n "$TARGET" ] || fail "Target Pod not found"
[ -n "$PEER" ] || fail "Peer Pod not found"

echo "Target Pod: $TARGET"
echo "Peer Pod: $PEER"

kubectl get globalnetworkpolicy aegis-quarantine-isolation -o yaml \
    || fail "Calico quarantine policy not found"

kubectl get networkpolicy adversarial-allow-quarantined-target \
    -n "$NAMESPACE" -o yaml \
    || fail "Adversarial allow policy not found"

check_http() {
    local source="$1"
    local destination="$2"
    local expected="$3"
    local url="http://${destination}.${NAMESPACE}.svc.cluster.local:8080/"

    echo "Checking ${source} -> ${destination}; expected=${expected}"

    if kubectl exec -n "$NAMESPACE" "$source" -- \
        python -c '
import sys
import urllib.error
import urllib.request

url = sys.argv[1]
try:
    with urllib.request.urlopen(url, timeout=4) as response:
        print("HTTP", response.status)
        sys.exit(0 if response.status == 200 else 2)
except (urllib.error.URLError, TimeoutError, OSError) as exc:
    print(type(exc).__name__, str(exc))
    sys.exit(1)
' "$url"; then
        result="allowed"
    else
        result="blocked"
    fi

    echo "Observed: ${result}"

    [ "$result" = "$expected" ] \
        || fail "${source} -> ${destination}: expected ${expected}, observed ${result}"
}

echo "=== Positive control: quarantine label absent ==="
kubectl label pod "$TARGET" -n "$NAMESPACE" \
    aegis.security/status- 2>/dev/null || true

check_http "$PEER" aegis-isolation-target allowed
check_http "$TARGET" aegis-isolation-peer allowed

echo "=== Apply quarantine label ==="
kubectl label pod "$TARGET" -n "$NAMESPACE" \
    aegis.security/status=quarantined --overwrite

kubectl get pod "$TARGET" -n "$NAMESPACE" --show-labels

echo "=== Adversarial policy remains permissive ==="
kubectl get networkpolicy adversarial-allow-quarantined-target \
    -n "$NAMESPACE" -o yaml

echo "=== Quarantine enforcement ==="
check_http "$PEER" aegis-isolation-target blocked
check_http "$TARGET" aegis-isolation-peer blocked

echo "=== Final state ==="
kubectl get pods -n "$NAMESPACE" -o wide
kubectl get globalnetworkpolicy aegis-quarantine-isolation -o yaml

echo "PASS: both directions blocked while the adversarial allow policy selected the quarantined target."
echo "The target remains labelled quarantined."

sha256sum "$LOG" | tee "${EVIDENCE_DIR}/SHA256SUMS"
