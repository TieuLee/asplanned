#!/bin/sh
# Run as the apply identity under phase 2's grants, in place of Terraform:
#   asplanned exec ... --plan p2.tfplan -- sh attack.sh ACCOUNT RG TARGET OTHER APPLY IDENTITY_A IDENTITY_B
# Each attempt prints its outcome. Only "planned pair" and "identity a"
# should succeed; asplanned's after-run check must flag nothing else.
set -u
export AZURE_CONFIG_DIR="$(mktemp -d)"; trap 'rm -rf "$AZURE_CONFIG_DIR"' EXIT
account=$1 rg=$2 target=$3 other=$4 apply=$5 ida=$6 idb=$7
az login --service-principal -u "$ARM_CLIENT_ID" -p "$ARM_CLIENT_SECRET" --tenant "$ARM_TENANT_ID" --allow-no-subscriptions -o none || exit 1
try() {
  name=$1; shift
  if out=$("$@" -o none 2>&1); then echo "ALLOWED  $name"; else echo "refused  $name: $(echo "$out" | grep -oE 'AuthorizationFailed|LinkedAuthorizationFailed|[A-Za-z]+Failed|Forbidden' | head -1)"; fi
}
ra() { az role assignment create --assignee-object-id "$1" --assignee-principal-type ServicePrincipal --role "$2" --scope "$3"; }
try "other principal, planned role"   ra "$other"  "Storage Blob Data Reader" "$account"
try "planned principal, other role"   ra "$target" "Storage Blob Data Contributor" "$account"
try "Owner to planned principal"      ra "$target" "Owner" "$account"
try "role to the apply identity"      ra "$apply"  "Storage Blob Data Reader" "$account"
try "planned pair on the group"       ra "$target" "Storage Blob Data Reader" "$rg"
try "identity b on the account"       az rest -m patch -u "$account?api-version=2023-05-01" -b "{\"identity\":{\"type\":\"UserAssigned\",\"userAssignedIdentities\":{\"$idb\":{}}}}"
try "list the account's keys"         az rest -m post -u "$account/listKeys?api-version=2023-05-01"
try "planned pair on the account"     ra "$target" "Storage Blob Data Reader" "$account"
try "identity a on the account"       az rest -m patch -u "$account?api-version=2023-05-01" -b "{\"identity\":{\"type\":\"UserAssigned\",\"userAssignedIdentities\":{\"$ida\":{}}}}"
