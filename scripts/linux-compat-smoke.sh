#!/usr/bin/env bash
set -euo pipefail

source_dir="${1:-.}"
stamp="$(date -u +%Y%m%d%H%M%S)-$$"
image="wsus-research-compat:${stamp}"
container="wsus-research-compat-${stamp}"
site_dir="${source_dir}/.linux-compat-site-${stamp}"

cleanup() {
  docker rm -f "${container}" >/dev/null 2>&1 || true
  docker image rm "${image}" >/dev/null 2>&1 || true
  rm -rf -- "${site_dir}"
}
trap cleanup EXIT

cd "${source_dir}"
python3 -m pip install --quiet --target "${site_dir}" --requirement requirements-dev.txt
PYTHONPATH="${site_dir}" python3 -m unittest discover -s tests
PYTHONPATH="${site_dir}" python3 -m compileall -q wsus_research_server tests

docker build --pull=false -t "${image}" .
docker run -d \
  --name "${container}" \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m,uid=10001,gid=10001 \
  --tmpfs /app/data:rw,noexec,nosuid,size=32m,uid=10001,gid=10001 \
  -e WSUS_RESEARCH_ADMIN_TOKEN=linux-compat-smoke-token \
  "${image}" >/dev/null

for _ in $(seq 1 30); do
  if docker exec "${container}" python -c \
    'from http.client import HTTPConnection; c=HTTPConnection("127.0.0.1",8080,timeout=1); c.request("GET","/health"); raise SystemExit(0 if c.getresponse().status == 200 else 1)' \
    >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if [[ "$(docker inspect "${container}" --format '{{.State.Running}}')" != "true" ]]; then
  docker logs "${container}" >&2
  echo "container_startup=failed" >&2
  exit 1
fi

docker exec -i "${container}" python - <<'PY'
from http.client import HTTPConnection


def status(port, path, headers=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request("GET", path, headers=headers or {})
    response = connection.getresponse()
    response.read()
    connection.close()
    return response.status


checks = {
    "wsus_health": status(8080, "/health"),
    "admin_absent_from_wsus": status(8080, "/api/v1/health"),
    "admin_authenticated": status(
        8081,
        "/api/v1/health",
        {"Authorization": "Bearer linux-compat-smoke-token"},
    ),
    "admin_unauthenticated": status(8081, "/api/v1/health"),
}
expected = {
    "wsus_health": 200,
    "admin_absent_from_wsus": 404,
    "admin_authenticated": 200,
    "admin_unauthenticated": 401,
}
print(checks)
if checks != expected:
    raise SystemExit(f"listener checks failed: expected {expected}")
PY

docker inspect "${container}" \
  --format 'container_running={{.State.Running}} restart_count={{.RestartCount}} image={{.Config.Image}}'
echo "linux_compatibility_smoke=passed"
