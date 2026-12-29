#!/usr/bin/env bash
set -euo pipefail

LABEL="com.kage.mac-worker"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PLIST_PATH="${HOME}/Library/LaunchAgents/${LABEL}.plist"
LOG_DIR="${HOME}/Library/Logs/KageWorker"
PYTHON_BIN="${REPO_DIR}/venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="$(command -v python3)"
fi

cmd="${1:-help}"
case "${cmd}" in
  set-token)
    wid="${2:-}"
    if [[ -z "${wid}" ]]; then
      echo "Usage: $0 set-token <worker_id>"
      exit 1
    fi
    read -r -s -p "Paste KAGE worker token (hidden): " wtok
    echo ""
    security add-generic-password -U -a "kage-mac-worker" -s "${wid}" -w "${wtok}"
    echo "Stored token securely in macOS Keychain for worker '${wid}'."
    ;;
  install)
    wid="${2:-}"
    url="${3:-https://superban-os.onrender.com}"
    if [[ -z "${wid}" ]]; then
      echo "Usage: $0 install <worker_id> [control_plane_url]"
      exit 1
    fi
    mkdir -p "${HOME}/Library/LaunchAgents" "${LOG_DIR}"
    sed \
      -e "s|__PYTHON_BIN__|${PYTHON_BIN}|g" \
      -e "s|__WORKER_SCRIPT__|${SCRIPT_DIR}/mac_worker.py|g" \
      -e "s|__CONTROL_PLANE_URL__|${url}|g" \
      -e "s|__WORKER_ID__|${wid}|g" \
      -e "s|__LOG_DIR__|${LOG_DIR}|g" \
      "${SCRIPT_DIR}/com.kage.mac-worker.plist.template" > "${PLIST_PATH}"
    chmod 644 "${PLIST_PATH}"
    launchctl unload "${PLIST_PATH}" 2>/dev/null || true
    launchctl load -w "${PLIST_PATH}"
    echo "Installed and started ${LABEL} -> ${url} (worker_id=${wid})"
    ;;
  start)
    launchctl load -w "${PLIST_PATH}"
    echo "Started ${LABEL}."
    ;;
  stop)
    launchctl unload "${PLIST_PATH}" 2>/dev/null || true
    echo "Stopped ${LABEL}."
    ;;
  restart)
    launchctl unload "${PLIST_PATH}" 2>/dev/null || true
    launchctl load -w "${PLIST_PATH}"
    echo "Restarted ${LABEL}."
    ;;
  status)
    launchctl list | grep "${LABEL}" || echo "${LABEL} is not loaded."
    ;;
  logs)
    tail -n 60 "${LOG_DIR}/kage-mac-worker.log" "${LOG_DIR}/kage-mac-worker.err.log" 2>/dev/null || echo "No logs yet."
    ;;
  update)
    git -C "${REPO_DIR}" pull --ff-only
    launchctl unload "${PLIST_PATH}" 2>/dev/null || true
    launchctl load -w "${PLIST_PATH}"
    echo "Updated and restarted ${LABEL}."
    ;;
  uninstall)
    launchctl unload "${PLIST_PATH}" 2>/dev/null || true
    rm -f "${PLIST_PATH}"
    echo "Uninstalled ${LABEL}."
    ;;
  *)
    echo "Usage: $0 {set-token <wid>|install <wid> [url]|start|stop|restart|status|logs|update|uninstall}"
    ;;
esac
