#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)

# Ensure the local btcwallet-tools image includes the pinned protobuf tooling
# unless the caller (such as Make's rpc target) already satisfied docker-tools.
if [ "${SKIP_TOOLS_BUILD:-0}" != "1" ]; then
    make -C "${REPO_ROOT}" docker-tools
fi

docker run --rm \
    --user "$(id -u):$(id -g)" \
    --volume "${SCRIPT_DIR}:/workspace" \
    --workdir /workspace \
    btcwallet-tools \
    protoc -I. api.proto --go_out=plugins=grpc:walletrpc
