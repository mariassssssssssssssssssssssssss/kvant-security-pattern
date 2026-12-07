#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mode=${1:?baseline or protected}
mkdir -p evidence
sudo k3s kubectl -n security-pattern exec deployment/probe -- python -c 'import urllib.request,socket
url="http://customer-profile.customer-core.svc:8000/api/customer-profile/u1"
try:
 with urllib.request.urlopen(url,timeout=5) as r: print("HTTP",r.status,r.read().decode())
except (TimeoutError,socket.timeout): print("TIMEOUT: direct connection did not complete")
except Exception as e: print("ERROR (inspect, do not count as blocked):",repr(e))' | tee "evidence/probe-$mode.txt"
