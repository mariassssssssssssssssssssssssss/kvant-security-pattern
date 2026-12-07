#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mode=${1:?baseline or protected}; [[ "$mode" == baseline || "$mode" == protected ]]
k(){ sudo k3s kubectl "$@"; }
for name in auth-service admission-guard; do
 k -n security-pattern set env deployment/"$name" MODE="$mode"
 k -n security-pattern rollout status deployment/"$name" --timeout=180s
done
if [[ "$mode" == protected ]]; then k apply -f network-policy.yaml; else k -n customer-core delete networkpolicy default-deny-customer-core --ignore-not-found; fi
mkdir -p evidence
printf '%s %s\n' "$(date -Iseconds)" "$mode" | tee -a evidence/modes.txt
