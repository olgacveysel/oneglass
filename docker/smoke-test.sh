#!/bin/sh
# Starts an Oneglass image the way it is used, and fails unless it works: check --demo must find
# the demo's planted gaps (exit 1; 0 would mean none were found, 2 that it could not run), and
# serve --demo must become healthy. CI runs it on the image it built, and on the image it pushes.
# Usage: docker/smoke-test.sh IMAGE
set -u
image="$1"

docker run --rm "$image" check --demo > /dev/null
code=$?
echo "check --demo: exit code $code"
[ "$code" -eq 1 ] || exit 1

name="oneglass-smoke-$$"
docker run -d --name "$name" --health-interval 2s "$image" serve --demo --host 0.0.0.0 > /dev/null
state=starting
for _ in $(seq 30); do
  state=$(docker inspect -f '{{.State.Health.Status}}' "$name")
  [ "$state" = healthy ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || break
  sleep 2
done
echo "serve --demo: $state"
[ "$state" = healthy ] || docker logs "$name"
docker rm -f "$name" > /dev/null
[ "$state" = healthy ]
