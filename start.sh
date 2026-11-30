#!/usr/bin/env bash
# VeriTrust — one-command demo startup.
#   ./start.sh            start main app (:5000) + receiver portal (:5001)
#   ./start.sh --seed     also seed the demo world (student asha, admin,
#                         issuer vtu, signed credential, Acme + Shady)
#   ./start.sh --stop     stop both servers
# First run creates a venv (.venv), installs requirements, and generates the
# platform keys + database on first launch. Demo data is NOT seeded unless
# --seed is given. Ctrl-C stops both servers.
set -euo pipefail
cd "$(dirname "$0")"

if [[ "${1:-}" == "--stop" ]]; then
  kill "$(cat .demo_main.pid 2>/dev/null)" "$(cat .demo_portal.pid 2>/dev/null)" 2>/dev/null || true
  rm -f .demo_main.pid .demo_portal.pid
  echo "Stopped."
  exit 0
fi

if [[ ! -d .venv ]]; then
  echo "Creating virtual environment (.venv)…"
  python3 -m venv .venv
  .venv/bin/python -m pip install -q --upgrade pip
  .venv/bin/python -m pip install -q -r requirements.txt
fi
PY=.venv/bin/python

# The portal needs Acme's keys; seeding creates them. Without a seed, the
# portal still starts but has no receiver identity until one is registered.
if [[ "${1:-}" == "--seed" ]]; then
  echo "Creating the demo admin (before the server starts)…"
  $PY seed_demo.py --bootstrap-admin
fi

echo "Starting main app on http://127.0.0.1:5000 …"
$PY app.py > .demo_main.log 2>&1 &
echo $! > .demo_main.pid
for _ in $(seq 1 30); do curl -fsS -o /dev/null http://127.0.0.1:5000/ 2>/dev/null && break; sleep 1; done

if [[ "${1:-}" == "--seed" ]]; then
  echo "Seeding the demo world…"
  $PY seed_demo.py
fi

if [[ -f demo_receiver_keys.json ]]; then
  echo "Starting receiver portal (Acme) on http://127.0.0.1:5001 …"
  $PY receiver_portal.py --server http://127.0.0.1:5000 --id acme \
    --keys demo_receiver_keys.json --port 5001 > .demo_portal.log 2>&1 &
  echo $! > .demo_portal.pid
  for _ in $(seq 1 30); do curl -fsS -o /dev/null http://127.0.0.1:5001/ 2>/dev/null && break; sleep 1; done
fi

echo
echo "VeriTrust is running:"
echo "  Main app:        http://127.0.0.1:5000"
echo "  Receiver portal: http://127.0.0.1:5001   (Acme, keys stay local)"
echo "  Demo guide:      DEMO_GUIDE.md"
echo "Logs: .demo_main.log / .demo_portal.log — stop with ./start.sh --stop"
