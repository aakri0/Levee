#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

cmd="${1:-up}"

case "$cmd" in
  up)
    echo "[levee] building + starting target + mitigation..."
    docker compose up --build -d target mitigation
    echo "[levee] dashboard: http://localhost:5001"
    echo "[levee] tail logs: ./start.sh logs"
    ;;
  attack)
    echo "[levee] launching attacker (rate=${RATE:-200}/s for ${DURATION:-20}s)..."
    docker compose --profile attack run --rm \
      -e RATE="${RATE:-200}" -e DURATION="${DURATION:-20}" \
      attacker
    ;;
  legit)
    echo "[levee] sending 5 legitimate requests through the mitigation..."
    for i in 1 2 3 4 5; do
      docker compose exec mitigation \
        python -c "import urllib.request; print(urllib.request.urlopen('http://172.30.0.20:8080/hello-$i').read().decode())"
    done
    ;;
  logs)
    docker compose logs -f mitigation
    ;;
  down)
    docker compose --profile attack down -v
    ;;
  *)
    echo "usage: $0 {up|attack|legit|logs|down}"
    exit 1
    ;;
esac
