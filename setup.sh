#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
IP=${1:?Usage: bash setup.sh SERVER_HOST_ONLY_IP}
mkdir -p evidence private
chmod 700 private
sudo apt-get update
sudo apt-get install -y curl ca-certificates openssl docker.io python3 python3-pytest python3-requests
sudo systemctl enable --now docker
if ! command -v k3s >/dev/null; then
  curl -sfL https://get.k3s.io -o private/install-k3s.sh
  sudo env INSTALL_K3S_EXEC="server --node-ip=$IP --tls-san=$IP --disable=traefik --disable=servicelb" sh private/install-k3s.sh
fi
k(){ sudo k3s kubectl "$@"; }
k wait --for=condition=Ready node --all --timeout=180s
k get nodes -o wide | tee evidence/nodes.txt
k version | tee evidence/kubernetes-version.txt
sudo docker build -t kvant-lab:1.0 .
sudo docker save kvant-lab:1.0 | sudo k3s ctr images import -
python3 generate.py
# Namespace and secrets must precede workload deployment.
for ns in security-pattern customer-core monitoring; do k create ns "$ns" --dry-run=client -o yaml | k apply -f -; done
# Reuse existing credentials on rerun; no production keys or real customer data.
if [[ ! -f private/ca.key ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -keyout private/ca.key -out private/ca.crt -days 30 -subj '/CN=KVANT-Lab-CA' -addext 'basicConstraints=critical,CA:TRUE'
fi
cert(){
  local name=$1 san=$2
  openssl req -newkey rsa:2048 -nodes -keyout "private/$name.key" -out "private/$name.csr" -subj "/CN=$name"
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$san" > "private/$name.ext"
  openssl x509 -req -in "private/$name.csr" -CA private/ca.crt -CAkey private/ca.key -CAcreateserial -out "private/$name.crt" -days 30 -extfile "private/$name.ext"
  k -n security-pattern create secret tls "$name-tls" --cert="private/$name.crt" --key="private/$name.key" --dry-run=client -o yaml | k apply -f -
}
cert edge "IP:$IP"
cert admission 'DNS:admission-guard.security-pattern.svc'
if [[ ! -f private/jwt.key ]]; then openssl rand -hex 32 > private/jwt.key; fi
k -n security-pattern create secret generic jwt --from-literal=secret="$(cat private/jwt.key)" --dry-run=client -o yaml | k apply -f -
# Generate a unique local Grafana password; never store it in the repository.
if [[ ! -s private/grafana-password ]]; then
  (umask 077; openssl rand -hex 24 > private/grafana-password)
fi
k -n monitoring create secret generic grafana-admin --from-file=password=private/grafana-password --dry-run=client -o yaml | k apply -f -
k apply -f cluster.json
for ns in security-pattern customer-core monitoring; do
  for dep in $(k -n "$ns" get deployment -o name); do k -n "$ns" rollout status "$dep" --timeout=300s; done
done
# The webhook must use HTTPS, a trusted CA, and CONNECT / pods/exec.
python3 - <<'PY' > private/webhook.json
import base64,json
ca=base64.b64encode(open('private/ca.crt','rb').read()).decode()
print(json.dumps({'apiVersion':'admissionregistration.k8s.io/v1','kind':'ValidatingWebhookConfiguration','metadata':{'name':'admission-guard'},'webhooks':[{'name':'admission-guard.security-pattern.svc','admissionReviewVersions':['v1'],'sideEffects':'None','failurePolicy':'Fail','timeoutSeconds':10,'clientConfig':{'service':{'name':'admission-guard','namespace':'security-pattern','path':'/validate','port':443},'caBundle':ca},'rules':[{'apiGroups':[''],'apiVersions':['v1'],'operations':['CONNECT'],'resources':['pods/exec','pods/attach'],'scope':'Namespaced'},{'apiGroups':[''],'apiVersions':['v1'],'operations':['UPDATE'],'resources':['pods'],'scope':'Namespaced'}],'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'customer-core'}}}]}))
PY
k apply -f private/webhook.json
bash mode.sh protected
# Prepare credentials for two isolated clients. SA tokens are valid for a limited time.
for who in attacker operator; do
  dir="private/$who"; mkdir -p "$dir"; chmod 700 "$dir"
  cp private/ca.crt "$dir/ca.crt"
  sudo cat /var/lib/rancher/k3s/server/tls/server-ca.crt > "$dir/kube-ca.crt"
  token=$(k -n customer-core create token "lab-$who" --duration=8h)
  k config --kubeconfig="$PWD/$dir/kubeconfig" set-cluster kvant --server="https://$IP:6443" --certificate-authority="$PWD/$dir/kube-ca.crt" --embed-certs=true >/dev/null
  k config --kubeconfig="$PWD/$dir/kubeconfig" set-credentials "lab-$who" --token="$token" >/dev/null
  k config --kubeconfig="$PWD/$dir/kubeconfig" set-context lab --cluster=kvant --user="lab-$who" --namespace=customer-core >/dev/null
  k config --kubeconfig="$PWD/$dir/kubeconfig" use-context lab >/dev/null
  sudo chown "$(id -u):$(id -g)" "$dir/kubeconfig"
  chmod 600 "$dir/kubeconfig"
  # Token generation uses Python standard library; no JWT key leaves the server.
  python3 - "$who" "$IP" "$dir" <<'PY'
import sys,json,time,base64,hmac,hashlib,pathlib
who,ip,d=sys.argv[1:]; d=pathlib.Path(d)
def b64(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
def token(sub,role):
    text=b64(b'{"alg":"HS256","typ":"JWT"}')+'.'+b64(json.dumps({'sub':sub,'role':role,'exp':int(time.time())+28800}).encode())
    return text+'.'+b64(hmac.new(pathlib.Path('private/jwt.key').read_text().strip().encode(),text.encode(),hashlib.sha256).digest())
(d/'client.json').write_text(json.dumps({'server':ip,'role':who,'token':token('u1' if who=='attacker' else 'op1','customer' if who=='attacker' else 'support-operator'),'customer_token':token('u1','customer') if who=='operator' else ''}))
PY
  chmod 600 "$dir/client.json"
done
# Copy matching k3s executable for kubectl on clients (multicall binary).
sudo cp "$(command -v k3s)" private/k3s-client
sudo chmod 755 private/k3s-client
sudo chown "$(id -u):$(id -g)" private/k3s-client
k get pods -A -o wide | tee evidence/pods.txt
k get svc -A | tee evidence/services.txt
printf '\nSetup complete. URLs: https://%s:30443, http://%s:30900, http://%s:30300\n' "$IP" "$IP" "$IP"
