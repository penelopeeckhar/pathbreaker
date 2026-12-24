#!/usr/bin/env bash
# Déploie un dossier Terraform sur un jumeau AWS neuf, puis enregistre l'inventaire.
# Usage : scripts/snapshot.sh <dossier-terraform> <sortie.json> [nombre-de-chemins-attendu]
set -euo pipefail

infra=$1
output=$2
port=${PORT:-5000}
endpoint="http://127.0.0.1:$port"

pathbreaker twin --port "$port" &
twin=$!
trap 'kill "$twin" 2>/dev/null || true; wait "$twin" 2>/dev/null || true' EXIT

for _ in $(seq 60); do
  curl -fs "$endpoint/moto-api/" >/dev/null && break
  sleep 0.5
done
curl -fsS "$endpoint/moto-api/" >/dev/null

# Le jumeau est vide à chaque lancement : un ancien état Terraform serait faux.
rm -f "$infra"/terraform.tfstate*
terraform -chdir="$infra" init -input=false -no-color
terraform -chdir="$infra" validate -no-color
terraform -chdir="$infra" plan -input=false -no-color -out=plan.bin -var "endpoint=$endpoint"
terraform -chdir="$infra" show -json plan.bin >"$infra/plan.json"
terraform -chdir="$infra" apply -input=false -no-color plan.bin

pathbreaker scan --endpoint "$endpoint" --save "$output" ${3:+--expect "$3"}
