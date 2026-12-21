#!/usr/bin/env bash
# Launches a cheap AWS Nitro EC2 instance running the latest published
# glommio-metal-ticker UEFI AMI, locked down to your current public IP on TCP 8080.
#
# Environment overrides (all optional, zero secrets stored):
#   AWS_REGION     - target region (defaults to aws CLI region or eu-north-1)
#   INSTANCE_TYPE  - EC2 type (default: t3.micro; try c5d.large or i4i.large for local NVMe)
#   USE_SPOT       - 1 for Spot (default), 0 for On-Demand
#   ALLOW_CIDR     - inbound HTTP/WS CIDR (default: auto-detected <your-ip>/32)
#   PROJECT_TAG    - resource tag for clean teardown (default: glommio-metal-ticker)
set -euo pipefail

PROJECT_TAG="${PROJECT_TAG:-glommio-metal-ticker}"
REGION="${AWS_REGION:-$(aws configure get region 2>/dev/null || echo eu-north-1)}"
INSTANCE_TYPE="${INSTANCE_TYPE:-t3.micro}"
USE_SPOT="${USE_SPOT:-1}"
SG_NAME="${PROJECT_TAG}-sg"

if [[ -z "${ARCH:-}" ]]; then
    if [[ "$INSTANCE_TYPE" =~ ^(t4g|c6g|c6gd|c6gn|c7g|c7gd|c7gn|c8g|m6g|m7g|m8g|r6g|r7g|r8g|a1)\. ]]; then
        AWS_ARCH="arm64"
    else
        AWS_ARCH="x86_64"
    fi
else
    AWS_ARCH="$ARCH"
fi

echo "==> Looking up latest $AWS_ARCH AMI tagged Project=$PROJECT_TAG in $REGION"
AMI_ID="$(aws ec2 describe-images \
    --region "$REGION" \
    --owners self \
    --filters "Name=tag:Project,Values=$PROJECT_TAG" "Name=architecture,Values=$AWS_ARCH" "Name=state,Values=available" \
    --query "sort_by(Images, &CreationDate)[-1].ImageId" \
    --output text)"

if [[ -z "$AMI_ID" || "$AMI_ID" == "None" ]]; then
    echo "error: no AMI found tagged Project=$PROJECT_TAG in $REGION (run ./scripts/aws-publish-ami.sh first)" >&2
    exit 1
fi
echo "    AMI: $AMI_ID"

VPC_ID="${VPC_ID:-$(aws ec2 describe-vpcs \
    --region "$REGION" \
    --filters Name=isDefault,Values=true \
    --query "Vpcs[0].VpcId" --output text)}"
if [[ -z "$VPC_ID" || "$VPC_ID" == "None" ]]; then
    echo "error: no default VPC found in $REGION (set VPC_ID explicitly)" >&2
    exit 1
fi

if [[ -z "${ALLOW_CIDR:-}" ]]; then
    MY_IP="$(curl -fsS --max-time 5 https://checkip.amazonaws.com | tr -d '[:space:]')"
    ALLOW_CIDR="${MY_IP}/32"
fi
echo "    Inbound TCP 8080/8443 + UDP 8443/9000 allowed from: $ALLOW_CIDR"

SG_ID="$(aws ec2 describe-security-groups \
    --region "$REGION" \
    --filters "Name=vpc-id,Values=$VPC_ID" "Name=group-name,Values=$SG_NAME" \
    --query "SecurityGroups[0].GroupId" --output text 2>/dev/null || true)"

if [[ -z "$SG_ID" || "$SG_ID" == "None" ]]; then
    SG_ID="$(aws ec2 create-security-group \
        --region "$REGION" \
        --vpc-id "$VPC_ID" \
        --group-name "$SG_NAME" \
        --description "Demo HTTP/HTTPS/HTTP3/UDP access for $PROJECT_TAG" \
        --tag-specifications "ResourceType=security-group,Tags=[{Key=Project,Value=$PROJECT_TAG},{Key=Name,Value=$SG_NAME}]" \
        --query GroupId --output text)"
fi
for rule in "tcp:8080" "tcp:8443" "udp:8443" "udp:9000"; do
    proto="${rule%%:*}"
    port="${rule##*:}"
    aws ec2 authorize-security-group-ingress \
        --region "$REGION" \
        --group-id "$SG_ID" \
        --protocol "$proto" --port "$port" --cidr "$ALLOW_CIDR" >/dev/null 2>&1 || true
done

EXTRA_ARGS=()
if [[ "$USE_SPOT" == "1" ]]; then
    EXTRA_ARGS+=(--instance-market-options "MarketType=spot,SpotOptions={SpotInstanceType=one-time}")
fi
# Prevent silent surplus CPU credit charges on burstable T-family instances.
if [[ "$INSTANCE_TYPE" == t3.* || "$INSTANCE_TYPE" == t3a.* || "$INSTANCE_TYPE" == t4g.* ]]; then
    EXTRA_ARGS+=(--credit-specification "CpuCredits=standard")
fi

echo "==> Launching $INSTANCE_TYPE (spot=$USE_SPOT) from $AMI_ID in $REGION"
INSTANCE_ID="$(aws ec2 run-instances \
    --region "$REGION" \
    --image-id "$AMI_ID" \
    --instance-type "$INSTANCE_TYPE" \
    --security-group-ids "$SG_ID" \
    --associate-public-ip-address \
    --metadata-options "HttpTokens=required,HttpEndpoint=enabled" \
    --tag-specifications \
        "ResourceType=instance,Tags=[{Key=Project,Value=$PROJECT_TAG},{Key=Name,Value=$PROJECT_TAG}]" \
        "ResourceType=volume,Tags=[{Key=Project,Value=$PROJECT_TAG},{Key=Name,Value=$PROJECT_TAG}]" \
    "${EXTRA_ARGS[@]}" \
    --query "Instances[0].InstanceId" --output text)"

echo "    InstanceId: $INSTANCE_ID (waiting for running state...)"
aws ec2 wait instance-running --region "$REGION" --instance-ids "$INSTANCE_ID"

PUBLIC_IP="$(aws ec2 describe-instances \
    --region "$REGION" \
    --instance-ids "$INSTANCE_ID" \
    --query "Reservations[0].Instances[0].PublicIpAddress" --output text)"

echo ""
echo "==> Bare-metal unikernel is running!"
echo "    Dashboard : http://${PUBLIC_IP}:8080/"
echo "    HTTPS     : https://${PUBLIC_IP}:8443/health  (TLS 1.3 self-signed Ed25519)"
echo "    HTTP/3    : curl --http3-only -k https://${PUBLIC_IP}:8443/health"
echo "    Health    : http://${PUBLIC_IP}:8080/health"
echo "    Metrics   : http://${PUBLIC_IP}:8080/metrics"
echo "    API       : http://${PUBLIC_IP}:8080/api/status"
echo "    UDP :9000 : echo PING | nc -u -w2 ${PUBLIC_IP} 9000"
echo "    Console   : aws ec2 get-console-output --region $REGION --instance-id $INSTANCE_ID --latest --output text"
echo "    Teardown  : ./scripts/aws-down.sh"
