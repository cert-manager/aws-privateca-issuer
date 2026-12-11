#!/usr/bin/env bash
set -euo pipefail

KIND=${KIND:-kind}
K8S_CLUSTER_NAME=${K8S_CLUSTER_NAME:?K8S_CLUSTER_NAME must be set}
VERSION=$(git describe --tags)
IMAGE_REPOSITORY=aws-privateca-issuer

REPO_ROOT=$(git rev-parse --show-toplevel)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "==> building $IMAGE_REPOSITORY:$VERSION"
docker build --build-arg pkg_version="$VERSION" --tag "$IMAGE_REPOSITORY:$VERSION" "$REPO_ROOT"
"$KIND" load docker-image "$IMAGE_REPOSITORY:$VERSION" --name "$K8S_CLUSTER_NAME"

echo "==> packaging chart $VERSION"
cp -r "$REPO_ROOT/charts/aws-pca-issuer" "$WORK/chart"
"$REPO_ROOT/hack/set-chart-image-repository.sh" "$WORK/chart/values.yaml" "$IMAGE_REPOSITORY"
helm package "$WORK/chart" --version "$VERSION" --app-version "$VERSION" --destination "$WORK"

HELM_CHART_FILE="$WORK/aws-privateca-issuer-$VERSION.tgz" EXPECTED_IMAGE="$IMAGE_REPOSITORY:$VERSION" "$REPO_ROOT/e2e/helm_test.sh"
