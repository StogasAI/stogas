#!/usr/bin/env bash
# Makes Docker on a GitHub-hosted Linux runner pull Docker Hub images through Google's copy of
# Docker Hub, mirror.gcr.io, as the GitLab release build does (release/gitlab.sh). Docker falls
# back to Docker Hub for an image that the copy lacks. Docker Hub refused GitHub's runners with
# "toomanyrequests" and "incorrect username or password" on December 16, 2026. Every image that
# the workflows and release scripts run is pinned by its digest, so the copy cannot change it.
set -euo pipefail
config=/etc/docker/daemon.json
current=$(sudo cat "$config" 2> /dev/null || echo '{}')
jq '. + {"registry-mirrors": ["https://mirror.gcr.io"]}' <<< "$current" | sudo tee "$config" > /dev/null
sudo systemctl restart docker
docker info --format '{{.RegistryConfig.Mirrors}}'
