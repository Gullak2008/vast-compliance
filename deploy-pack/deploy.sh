#!/usr/bin/env bash
# VaST Compliance — one-command deploy
set -e
cd "$(dirname "$0")"
if ! command -v docker >/dev/null 2>&1; then
  echo "Docker nahi mila. Pehle Docker install karo: https://docs.docker.com/get-docker/"
  exit 1
fi
if [ ! -f .env ]; then
  SECRET=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  printf 'VAST_JWT_SECRET=%s\nPORT=8080\n' "$SECRET" > .env
  echo ".env ban gaya (JWT secret auto-generated)"
fi
docker compose up -d --build
PORT=$(grep -E '^PORT=' .env | cut -d= -f2)
echo ""
echo "VaST Compliance chal raha hai:  http://localhost:${PORT:-8080}"
echo "Login: admin@tenant01.example .. admin@tenant49.example / super@vast.example"
echo "Password (dev): VaST-Dev-Passphrase-2026!  — production se pehle badlo!"
echo ""
echo "Public link chahiye to (temporary testing):"
echo "  cloudflared tunnel --url http://localhost:${PORT:-8080}"
