#!/usr/bin/env bash
# Create or remove the read-only AWS access that the BARTEX Cloud Assessment uses.
# Run it with credentials for the account to assess; AWS CloudShell works.
# The Cloud Assessment page copies this file as one command to paste there.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage:
  aws-assessment-access.sh create [--account ID] [--name NAME] [--days N]
  aws-assessment-access.sh delete [--account ID] [--name NAME]

  create     make IAM user NAME with the AWS managed SecurityAudit and
             ViewOnlyAccess policies, and print one access key. An inline
             policy denies sts:AssumeRole, and denies everything after N days.
  delete     remove the user, its access keys and its policies.

  --account  stop unless the credentials belong to this account ID
  --name     IAM user name (default bartex-assessment)
  --days     days until the access stops working (default 7)

The caller needs IAM permissions to manage users, policies and access keys.
USAGE
}

die() { echo "error: $*" >&2; exit 1; }

USER_PATH="/bartex/"
MANAGED_POLICIES="arn:aws:iam::aws:policy/SecurityAudit arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"
INLINE_POLICY="bartex-assessment-limits"

ACTION="${1:-}"
[ $# -gt 0 ] && shift
NAME="bartex-assessment"
ACCOUNT=""
DAYS=7
while [ $# -gt 0 ]; do
  case "$1" in
    --account) ACCOUNT="${2:?}"; shift 2 ;;
    --name) NAME="${2:?}"; shift 2 ;;
    --days) DAYS="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
case "$ACTION" in
  create|delete) ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac
case "$NAME" in (*[!A-Za-z0-9+=,.@_-]*|'') die "--name has characters IAM does not allow" ;; esac
case "$DAYS" in (*[!0-9]*|''|0*) die "--days must be a positive integer" ;; esac

command -v aws >/dev/null || die "the aws CLI is not installed"
CALLER_ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
if [ -n "$ACCOUNT" ] && [ "$ACCOUNT" != "$CALLER_ACCOUNT" ]; then
  die "these credentials are for account $CALLER_ACCOUNT, not $ACCOUNT"
fi

# Prints the user's path, or nothing when the user does not exist.
user_path() {
  aws iam get-user --user-name "$NAME" --query User.Path --output text 2>/dev/null || true
}

expiry() {
  # GNU date (Linux, CloudShell) first, then BSD date (macOS).
  date -u -d "+${DAYS} days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null ||
    date -u -v "+${DAYS}d" +%Y-%m-%dT%H:%M:%SZ
}

create() {
  [ -z "$(user_path)" ] || die "IAM user $NAME already exists in $CALLER_ACCOUNT; run delete first"
  local expires key_id secret
  expires="$(expiry)"

  aws iam create-user --user-name "$NAME" --path "$USER_PATH" >/dev/null
  for arn in $MANAGED_POLICIES; do
    aws iam attach-user-policy --user-name "$NAME" --policy-arn "$arn"
  done
  aws iam put-user-policy --user-name "$NAME" --policy-name "$INLINE_POLICY" --policy-document "{
    \"Version\": \"2012-10-17\",
    \"Statement\": [
      {\"Sid\": \"NoRoleAssumption\", \"Effect\": \"Deny\", \"Action\": \"sts:AssumeRole\", \"Resource\": \"*\"},
      {\"Sid\": \"Expired\", \"Effect\": \"Deny\", \"Action\": \"*\", \"Resource\": \"*\",
       \"Condition\": {\"DateGreaterThan\": {\"aws:CurrentTime\": \"$expires\"}}}
    ]
  }"
  read -r key_id secret <<EOF
$(aws iam create-access-key --user-name "$NAME" --query '[AccessKey.AccessKeyId,AccessKey.SecretAccessKey]' --output text)
EOF

  cat <<EOF

Read-only access created in account $CALLER_ACCOUNT (IAM user $NAME).
It stops working at $expires. New keys can take about 10 seconds to become valid.

  Account ID:        $CALLER_ACCOUNT
  Access key ID:     $key_id
  Secret access key: $secret

Paste these into the BARTEX Cloud Assessment page. The secret is not shown again.
Remove the access afterwards with: aws-assessment-access.sh delete
EOF
}

delete() {
  local path
  path="$(user_path)"
  [ -n "$path" ] || die "IAM user $NAME does not exist in $CALLER_ACCOUNT"
  [ "$path" = "$USER_PATH" ] || die "IAM user $NAME was not created by this script (path $path); not deleting it"

  for key in $(aws iam list-access-keys --user-name "$NAME" --query 'AccessKeyMetadata[].AccessKeyId' --output text); do
    aws iam delete-access-key --user-name "$NAME" --access-key-id "$key"
  done
  for arn in $(aws iam list-attached-user-policies --user-name "$NAME" --query 'AttachedPolicies[].PolicyArn' --output text); do
    aws iam detach-user-policy --user-name "$NAME" --policy-arn "$arn"
  done
  for policy in $(aws iam list-user-policies --user-name "$NAME" --query 'PolicyNames[]' --output text); do
    aws iam delete-user-policy --user-name "$NAME" --policy-name "$policy"
  done
  aws iam delete-user --user-name "$NAME"
  echo "Removed IAM user $NAME and its access keys from account $CALLER_ACCOUNT."
}

"$ACTION"
