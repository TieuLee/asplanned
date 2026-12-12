#!/usr/bin/env bash
# Creates or deletes a temporary apply role for local coverage runs, with the
# same permissions as the CI apply role (docs/coverage.md), trusted only by
# the identity running this script.
#
# Usage: tests/coverage/local-aws-role.sh create|delete [NAME]
#        (NAME defaults to asplanned-coverage-ci-apply-local; prints the ARN on create)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
name=${2:-asplanned-coverage-ci-apply-local}
[[ "$name" == asplanned-coverage-ci-* ]] || { echo "name must start with asplanned-coverage-ci-" >&2; exit 2; }

case "${1:-}" in
  create)
    account=$(aws sts get-caller-identity --query Account --output text)
    caller=$(aws sts get-caller-identity --query Arn --output text)
    # An assumed-role session ARN; trust the role behind it.
    if [[ "$caller" == arn:aws:sts::*:assumed-role/* ]]; then
      r=${caller#*:assumed-role/}; r=${r%%/*}
      principal=$(aws iam get-role --role-name "$r" --query Role.Arn --output text)
    else
      principal=$caller
    fi
    trust=$(jq -n --arg a "$account" --arg p "$principal" '{Version: "2012-10-17", Statement: [{
      Effect: "Allow", Principal: {AWS: "arn:aws:iam::\($a):root"}, Action: ["sts:AssumeRole", "sts:TagSession"],
      Condition: {ArnEquals: {"aws:PrincipalArn": $p}}}]}')
    aws iam create-role --role-name "$name" --assume-role-policy-document "$trust" --max-session-duration 3600 \
      --description "Temporary apply role for asplanned coverage tests" >/dev/null
    aws iam attach-role-policy --role-name "$name" --policy-arn arn:aws:iam::aws:policy/PowerUserAccess
    aws iam put-role-policy --role-name "$name" --policy-name coverage \
      --policy-document "$(sed "s/ACCOUNT/$account/g" "$here/aws-apply-policy.json")"
    sleep 10 # IAM is eventually consistent
    aws iam get-role --role-name "$name" --query Role.Arn --output text
    ;;
  delete)
    aws iam delete-role-policy --role-name "$name" --policy-name coverage 2>/dev/null || true
    aws iam detach-role-policy --role-name "$name" --policy-arn arn:aws:iam::aws:policy/PowerUserAccess 2>/dev/null || true
    aws iam delete-role --role-name "$name"
    echo "deleted $name"
    ;;
  *) echo "usage: local-aws-role.sh create|delete [NAME]" >&2; exit 2 ;;
esac
