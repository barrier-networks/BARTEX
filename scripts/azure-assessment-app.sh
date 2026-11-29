#!/usr/bin/env bash
# Creates the Entra application a BARTEX instance uses for Azure cloud assessments,
# and prints the two variables to set on the instance.
#
# Run it once, signed in (az login) to the tenant that should own the application,
# as someone allowed to register applications. It needs the Azure CLI.
#
#   scripts/azure-assessment-app.sh create --redirect-uri https://bartex.example.com/function/cloud
#   scripts/azure-assessment-app.sh delete
#
# The application is multi-tenant and asks only for read-only Microsoft Graph
# application permissions. It can do nothing in a customer tenant until an
# administrator there grants consent (the Cloud Assessment page gives the link) and
# assigns it the Reader and Security Reader roles.
#
# --redirect-uri is where the customer's browser lands after granting consent. Use
# the instance's Cloud Assessment page. Nothing is sent to it that needs handling.
set -euo pipefail

NAME="BARTEX Assessment"
GRAPH="00000003-0000-0000-c000-000000000000" # Microsoft Graph
# Read-only application permissions:
#   Directory.Read.All                 users, groups, applications, service principals
#   Policy.Read.All                    Conditional Access and authentication policies
#   RoleManagement.Read.All            directory role assignments
#   UserAuthenticationMethod.Read.All  which users have MFA methods registered
PERMISSIONS="Directory.Read.All Policy.Read.All RoleManagement.Read.All UserAuthenticationMethod.Read.All"

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

action="${1:-}"
[ -n "$action" ] && shift
redirect=""
while [ $# -gt 0 ]; do
  case "$1" in
    --redirect-uri) redirect="${2:-}"; shift 2 ;;
    --name) NAME="${2:-}"; shift 2 ;;
    *) usage ;;
  esac
done

command -v az >/dev/null || { echo "The Azure CLI (az) is required." >&2; exit 1; }
tenant="$(az account show --query tenantId -o tsv)"

existing() { az ad app list --display-name "$NAME" --query "[?displayName=='$NAME'].appId" -o tsv; }

case "$action" in
  create)
    case "$redirect" in https://*) ;; *) echo "--redirect-uri must be an https URL." >&2; exit 2 ;; esac
    if [ -n "$(existing)" ]; then
      echo "An application named \"$NAME\" already exists in tenant $tenant. Delete it first, or pass --name." >&2
      exit 1
    fi
    access="[{\"resourceAppId\":\"$GRAPH\",\"resourceAccess\":["
    sep=""
    for permission in $PERMISSIONS; do
      id="$(az ad sp show --id "$GRAPH" --query "appRoles[?value=='$permission'].id | [0]" -o tsv)"
      [ -n "$id" ] || { echo "Microsoft Graph has no application permission named $permission." >&2; exit 1; }
      access="$access$sep{\"id\":\"$id\",\"type\":\"Role\"}"
      sep=","
    done
    access="$access]}]"
    app="$(az ad app create --display-name "$NAME" --sign-in-audience AzureADMultipleOrgs \
      --web-redirect-uris "$redirect" --required-resource-accesses "$access" --query appId -o tsv)"
    secret="$(az ad app credential reset --id "$app" --display-name bartex --years 1 --query password -o tsv)"
    echo "Created \"$NAME\" in tenant $tenant. The secret expires in one year. Set on the instance:" >&2
    echo "BARTEX_AZURE_CLIENT_ID=$app"
    echo "BARTEX_AZURE_CLIENT_SECRET=$secret"
    ;;
  delete)
    app="$(existing)"
    [ -n "$app" ] || { echo "No application named \"$NAME\" in tenant $tenant." >&2; exit 1; }
    az ad app delete --id "$app"
    echo "Deleted \"$NAME\" ($app). Customers' tenants keep a now-unusable enterprise application until they remove it." >&2
    ;;
  *) usage ;;
esac
