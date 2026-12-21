#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v node &>/dev/null; then
  echo "[ERROR] Node.js not found. Install Node.js 22+ first."
  exit 1
fi

NODE_VERSION=$(node -v | sed 's/v//' | cut -d. -f1)
if [ "$NODE_VERSION" -lt 22 ]; then
  echo "[ERROR] Node.js 22+ required (found v$(node -v))"
  exit 1
fi

if [ ! -d "node_modules" ]; then
  echo "[infra-monitor] Installing dependencies..."
  npm ci 2>/dev/null || npm install
fi

echo "[infra-monitor] Starting in dev mode..."
exec npx tsx server/index.ts
