#!/usr/bin/env bash
# One-command launcher for the live demo (see docs/demo/DEMO.md).
#
# Opens four terminals side by side, all using the same fresh data folder:
#   server   python -m scs server --verbose
#   alice    python -m scs client --verbose   (waits until the server is listening)
#   bob      python -m scs client             (waits until the server is listening)
#   tools    a shell for keygen, cat, the extra clients and the attack tests
#
# On macOS it uses Terminal.app (through osascript). With --tmux, or when Terminal.app is
# not available, it uses one tmux window with four panes instead.
#
# Usage: scripts/demo.sh [--keep] [--tmux] [--port PORT] [--data-dir DIR] [--dry-run]
#   --keep       do not delete the data folder first (default: start from an empty one)
#   --tmux       use tmux instead of Terminal.app
#   --port       server port (default 5050)
#   --data-dir   data folder, relative to the repository root (default data/demo)
#   --dry-run    print what would be opened, open nothing

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SELF="$REPO/scripts/demo.sh"
PORT=5050
DATA_DIR="data/demo"
KEEP=0
USE_TMUX=0
DRY_RUN=0
PANE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep) KEEP=1 ;;
    --tmux) USE_TMUX=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --port) PORT="$2"; shift ;;
    --data-dir) DATA_DIR="$2"; shift ;;
    --pane) PANE="$2"; shift ;;  # internal: what one terminal runs
    -h|--help) sed -n '2,19p' "$SELF" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done

COMMON=(--port "$PORT" --data-dir "$DATA_DIR")

# --------------------------------------------------------------------------- one pane

activate() {
  cd "$REPO"
  if [[ -f .venv/bin/activate ]]; then
    # shellcheck disable=SC1091
    source .venv/bin/activate
  else
    echo "No .venv found in $REPO: using $(command -v python3 || echo 'no python3')."
    echo "Create it with: python3.11 -m venv .venv && .venv/bin/pip install -r requirements.txt"
  fi
  export SCS_DATA="$DATA_DIR" SCS_PORT="$PORT"
}

wait_for_server() {
  echo "Waiting for the server on 127.0.0.1:$PORT (type its password in the server window)..."
  until nc -z 127.0.0.1 "$PORT" 2>/dev/null; do sleep 0.5; done
}

stay_open() {
  # Keep the terminal usable after the program ends (to rerun it, e.g. after a rotation).
  echo
  echo "Rerun with: $*"
  exec "${SHELL:-/bin/zsh}" -i
}

run_pane() {
  activate
  case "$1" in
    server)
      printf '\033]0;SCS server\007'
      echo "== SERVER  (Ctrl+C stops it) =="
      python -m scs server --verbose "${COMMON[@]}" || true
      stay_open python -m scs server --verbose "${COMMON[@]}"
      ;;
    alice)
      printf '\033]0;SCS alice (verbose)\007'
      echo "== ALICE  (client with --verbose) =="
      wait_for_server
      python -m scs client --verbose "${COMMON[@]}" || true
      stay_open python -m scs client --verbose "${COMMON[@]}"
      ;;
    bob)
      printf '\033]0;SCS bob\007'
      echo "== BOB  (plain client) =="
      wait_for_server
      python -m scs client "${COMMON[@]}" || true
      stay_open python -m scs client "${COMMON[@]}"
      ;;
    tools)
      printf '\033]0;SCS tools\007'
      cat <<EOF
== TOOLS  (venv active, repository root) ==
Data folder: \$SCS_DATA = $DATA_DIR      Port: \$SCS_PORT = $PORT
Follow docs/demo/DEMO.md. Handy commands:
  head -3 \$SCS_DATA/keys/server.pem
  python -m json.tool \$SCS_DATA/users.json
  python -m scs keygen --name carol --data-dir \$SCS_DATA
  python -m scs client --verbose --port \$SCS_PORT --data-dir \$SCS_DATA
  python -m scs client --tamper --port \$SCS_PORT --data-dir \$SCS_DATA
  pytest -v tests/integration/test_attacks.py
EOF
      exec "${SHELL:-/bin/zsh}" -i
      ;;
    *) echo "unknown pane $1" >&2; exit 2 ;;
  esac
}

if [[ -n "$PANE" ]]; then
  run_pane "$PANE"
  exit 0
fi

# --------------------------------------------------------------------------- launcher

case "$DATA_DIR" in
  ""|"/"|"."|".."|"data") echo "Refusing to use --data-dir '$DATA_DIR'." >&2; exit 2 ;;
esac

if nc -z 127.0.0.1 "$PORT" 2>/dev/null; then
  echo "Port $PORT is already in use (an old server still running?). Stop it or use --port." >&2
  [[ $DRY_RUN -eq 1 ]] || exit 1
fi

if [[ $KEEP -eq 0 ]]; then
  if [[ $DRY_RUN -eq 1 ]]; then
    echo "would delete $REPO/$DATA_DIR"
  elif [[ -e "$REPO/$DATA_DIR" ]]; then
    echo "Starting fresh: deleting $REPO/$DATA_DIR"
    rm -rf "${REPO:?}/$DATA_DIR"
  fi
fi

PASS_ON=(--port "$PORT" --data-dir "$DATA_DIR")
pane_cmd() { printf "'%s' --pane %s %s" "$SELF" "$1" "${PASS_ON[*]}"; }

if [[ $USE_TMUX -eq 0 ]] && { [[ "$(uname)" != "Darwin" ]] || ! command -v osascript >/dev/null; }; then
  USE_TMUX=1
fi
case "$REPO" in
  *\'*|*\"*) echo "The repository path contains a quote; move it or use --tmux." >&2
             [[ $USE_TMUX -eq 1 ]] || exit 1 ;;
esac

if [[ $USE_TMUX -eq 1 ]]; then
  if ! command -v tmux >/dev/null; then
    echo "tmux is not installed (brew install tmux), and Terminal.app is not available." >&2
    exit 1
  fi
  if [[ $DRY_RUN -eq 1 ]]; then
    for p in server alice bob tools; do echo "tmux pane: $(pane_cmd $p)"; done
    exit 0
  fi
  SESSION="scs-demo"
  tmux kill-session -t "$SESSION" 2>/dev/null || true
  tmux new-session -d -s "$SESSION" -x 240 -y 60 "$(pane_cmd server)"
  tmux split-window -h -t "$SESSION:0.0" "$(pane_cmd alice)"
  tmux split-window -v -t "$SESSION:0.1" "$(pane_cmd bob)"
  tmux split-window -v -t "$SESSION:0.0" "$(pane_cmd tools)"
  tmux set-option -t "$SESSION" mouse on >/dev/null
  tmux select-pane -t "$SESSION:0.0"
  if [[ -n "${TMUX:-}" ]]; then
    tmux switch-client -t "$SESSION"
  else
    tmux attach -t "$SESSION"
  fi
  exit 0
fi

# Terminal.app: a 2 x 2 grid on the main screen (server and tools on the left,
# alice and bob on the right). Window bounds are in points: half the pixels on Retina.
read -r SCREEN_W SCREEN_H < <(
  system_profiler SPDisplaysDataType 2>/dev/null | awk '
    /Resolution:/ { w = $2; h = $4; if (/Retina/) { w = int(w / 2); h = int(h / 2) } }
    /UI Looks like:/ { w = $4; h = $6 }
    /Main Display: Yes/ && w { print w, h; found = 1; exit }
    END { if (!found) print "1440 900" }'
)
SCREEN_W=${SCREEN_W:-1440}
SCREEN_H=${SCREEN_H:-900}
TOP=25  # menu bar
HALF_W=$((SCREEN_W / 2))
HALF_H=$(((SCREEN_H - TOP) / 2))

applescript() {
  cat <<EOF
tell application "Terminal"
  activate
EOF
  local i=0 name x y
  for name in server tools alice bob; do
    x=$(( (i / 2) * HALF_W ))
    y=$(( TOP + (i % 2) * HALF_H ))
    cat <<EOF
  do script "$(pane_cmd "$name")"
  delay 0.3
  set bounds of front window to {$x, $y, $((x + HALF_W)), $((y + HALF_H))}
EOF
    i=$((i + 1))
  done
  echo "end tell"
}

if [[ $DRY_RUN -eq 1 ]]; then
  applescript
  exit 0
fi

applescript | osascript >/dev/null
echo "Opened 4 Terminal windows. Type the server password in the 'SCS server' window first."
