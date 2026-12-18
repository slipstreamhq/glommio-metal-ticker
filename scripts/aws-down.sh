#!/usr/bin/env bash
# Tears down all AWS resources tagged Project=glommio-metal-ticker so idle cost is $0.
#
# Usage:
#   ./scripts/aws-down.sh        # terminates instances and deletes security group (keeps AMI)
#   ./scripts/aws-down.sh --all  # also deregisters AMIs and deletes EBS snapshots
set -euo pipefail

PROJECT_TAG="${PROJECT_TAG:-glommio-metal-ticker}"
REGION="${AWS_REGION:-$(aws configure get region 2>/dev/null || echo eu-north-1)}"
DELETE_ALL=0
if [[ "${1:-}" == "--all" ]]; then
    DELETE_ALL=1
fi

echo "==> Scanning $REGION for resources tagged Project=$PROJECT_TAG"

INSTANCES="$(aws ec2 describe-instances \
    --region "$REGION" \
    --filters "Name=tag:Project,Values=$PROJECT_TAG" \
              "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query "Reservations[].Instances[].InstanceId" --output text)"

if [[ -n "$INSTANCES" && "$INSTANCES" != "None" ]]; then
    echo "==> Terminating instances: $INSTANCES"
    # shellcheck disable=SC2086
    aws ec2 terminate-instances --region "$REGION" --instance-ids $INSTANCES >/dev/null
    # shellcheck disable=SC2086
    aws ec2 wait instance-terminated --region "$REGION" --instance-ids $INSTANCES
else
    echo "    No active instances found."
fi

SGS="$(aws ec2 describe-security-groups \
    --region "$REGION" \
    --filters "Name=tag:Project,Values=$PROJECT_TAG" \
    --query "SecurityGroups[].GroupId" --output text)"
for sg in $SGS; do
    [[ "$sg" == "None" ]] && continue
    echo "==> Deleting security group: $sg"
    aws ec2 delete-security-group --region "$REGION" --group-id "$sg" || true
done

if [[ "$DELETE_ALL" -eq 1 ]]; then
    AMIS="$(aws ec2 describe-images \
        --region "$REGION" \
        --owners self \
        --filters "Name=tag:Project,Values=$PROJECT_TAG" \
        --query "Images[].ImageId" --output text)"
    for ami in $AMIS; do
        [[ "$ami" == "None" ]] && continue
        echo "==> Deregistering AMI: $ami"
        aws ec2 deregister-image --region "$REGION" --image-id "$ami"
    done

    SNAPS="$(aws ec2 describe-snapshots \
        --region "$REGION" \
        --owner-ids self \
        --filters "Name=tag:Project,Values=$PROJECT_TAG" \
        --query "Snapshots[].SnapshotId" --output text)"
    for snap in $SNAPS; do
        [[ "$snap" == "None" ]] && continue
        echo "==> Deleting snapshot: $snap"
        aws ec2 delete-snapshot --region "$REGION" --snapshot-id "$snap"
    done
fi

echo "==> Teardown complete in $REGION."
