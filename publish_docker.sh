#!/usr/bin/env sh

export QUARKUS_CONTAINER_IMAGE_REGISTRY="${REGISTRY:-ghcr.io}"
export QUARKUS_CONTAINER_IMAGE_TAG="${VERSION:-latest-dev}"

# build artifact
./gradlew :service:assemble -Dquarkus.container-image.build=true -Dquarkus.container-image.push=true
