#!/data/data/com.termux/files/usr/bin/bash
set -Eeuo pipefail

REPO_URL="https://github.com/jamilinto1197-ai/Prybet.git"
BRANCH="phase-1-hardening"
PROJECT_DIR="$HOME/Prybet"

printf '\n== Prybet: Android/Termux setup ==\n'
printf 'This installs the project and performs a read-only reachability probe.\n'
printf 'It does not log in to or change router settings.\n\n'

if ! command -v pkg >/dev/null 2>&1; then
  echo "This script must be run inside Termux." >&2
  exit 1
fi

pkg update -y
pkg install -y python git

if [ -d "$PROJECT_DIR/.git" ]; then
  echo "Existing Prybet checkout found; updating it..."
  git -C "$PROJECT_DIR" fetch origin "$BRANCH"
  git -C "$PROJECT_DIR" checkout "$BRANCH"
  git -C "$PROJECT_DIR" pull --ff-only origin "$BRANCH"
elif [ -e "$PROJECT_DIR" ]; then
  echo "$PROJECT_DIR exists but is not a Git checkout. Move it aside and rerun." >&2
  exit 1
else
  git clone --branch "$BRANCH" --single-branch "$REPO_URL" "$PROJECT_DIR"
fi

cd "$PROJECT_DIR"
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .

printf '\n== Running first router probe ==\n'
f670l-monitor probe

printf '\n== Setup complete ==\n'
printf 'Project: %s\n' "$PROJECT_DIR"
printf 'To run the probe again: cd ~/Prybet && . .venv/bin/activate && f670l-monitor probe\n'
