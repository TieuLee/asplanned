#!/usr/bin/env bash
# Creates or deletes a temporary apply role for local coverage runs, with the
# same permissions as the CI apply role (aws-apply-policy.json), its
# permissions boundary policy, and a trust policy for the identity running
# this script only.
#
# Usage: tests/coverage/local-aws-role.sh create|delete ACCOUNT_ID
# create prints two lines: the role ARN and the boundary policy ARN, for
# run.sh --aws-role and --aws-boundary.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
role=asplanned-coverage-ci-apply-local
# Inside the scenario prefix (test resources must carry it), so the role
# policy below denies changing or attaching it explicitly.
boundary=asplanned-coverage-ci-boundary-local

[ $# = 2 ] || { echo "usage: local-aws-role.sh create|delete ACCOUNT_ID" >&2; exit 2; }
want=$2
account=$(aws sts get-caller-identity --query Account --output text)
[ "$account" = "$want" ] || { echo "signed in to a different AWS account than the one given; refusing" >&2; exit 1; }
boundary_arn="arn:aws:iam::$account:policy/$boundary"

# The CI policies name the CI boundary; the local copy names the local one.
policy() { sed "s/ACCOUNT/$account/g; s#policy/asplanned-ci-coverage-boundary\"#policy/$boundary\"#g" "$1"; }

case "$1" in
  create)
    caller=$(aws sts get-caller-identity --query Arn --output text)
    # An assumed-role session ARN; trust the role behind it.
    if [[ "$caller" == arn:aws:sts::*:assumed-role/* ]]; then
      r=${caller#*:assumed-role/}; r=${r%%/*}
      principal=$(aws iam get-role --role-name "$r" --query Role.Arn --output text)
    else
      principal=$caller
    fi
    aws iam create-policy --policy-name "$boundary" --description "Boundary for asplanned coverage scenario roles" \
      --policy-document "$(policy "$here/aws-boundary-policy.json")" >/dev/null
    trust=$(jq -n --arg a "$account" --arg p "$principal" '{Version: "2012-10-17", Statement: [{
      Effect: "Allow", Principal: {AWS: "arn:aws:iam::\($a):root"}, Action: ["sts:AssumeRole", "sts:TagSession"],
      Condition: {ArnEquals: {"aws:PrincipalArn": $p}}}]}')
    aws iam create-role --role-name "$role" --assume-role-policy-document "$trust" --max-session-duration 3600 \
      --description "Temporary apply role for asplanned coverage tests" >/dev/null
    aws iam attach-role-policy --role-name "$role" --policy-arn arn:aws:iam::aws:policy/PowerUserAccess
    aws iam put-role-policy --role-name "$role" --policy-name coverage \
      --policy-document "$(policy "$here/aws-apply-policy.json" | jq --arg b "$boundary_arn" \
        '.Statement += [
          {Sid: "NeverChangeTheLocalBoundary", Effect: "Deny", Action: "iam:*", Resource: $b},
          {Sid: "NeverAttachTheLocalBoundary", Effect: "Deny", Action: ["iam:AttachRolePolicy", "iam:AttachUserPolicy", "iam:AttachGroupPolicy"],
           Resource: "*", Condition: {ArnEquals: {"iam:PolicyARN": $b}}}]')"
    sleep 10 # IAM is eventually consistent
    aws iam get-role --role-name "$role" --query Role.Arn --output text
    echo "$boundary_arn"
    ;;
  delete)
    aws iam delete-role-policy --role-name "$role" --policy-name coverage 2>/dev/null || true
    aws iam detach-role-policy --role-name "$role" --policy-arn arn:aws:iam::aws:policy/PowerUserAccess 2>/dev/null || true
    aws iam delete-role --role-name "$role" 2>/dev/null || true
    aws iam delete-policy --policy-arn "$boundary_arn" 2>/dev/null || true
    if aws iam get-role --role-name "$role" >/dev/null 2>&1 || aws iam get-policy --policy-arn "$boundary_arn" >/dev/null 2>&1; then
      echo "couldn't delete everything" >&2; exit 1
    fi
    echo "deleted $role and $boundary"
    ;;
  *) echo "usage: local-aws-role.sh create|delete ACCOUNT_ID" >&2; exit 2 ;;
esac
