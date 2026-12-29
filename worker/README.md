# KAGE Optional Mac mini Worker Agent

This lightweight macOS background agent (`launchd`) turns your Mac mini into an optional heavy-duty compute node for KAGE while **Render (512 MB RAM)** stays the lightweight primary website and control plane.

## Quick Setup
1. Open KAGE → **Tools** → **Hybrid Compute** → click **Enroll Mac Worker** and copy the one-time token (`kagew_...`).
2. Store the token securely in macOS Keychain (never in shell history or `.env`):
   ```bash
   chmod +x worker/manage_worker.sh
   ./worker/manage_worker.sh set-token <worker_id>
   ```
3. Install & start as a native macOS LaunchAgent:
   ```bash
   ./worker/manage_worker.sh install <worker_id> https://superban-os.onrender.com
   ```
4. Day-to-day commands:
   ```bash
   ./worker/manage_worker.sh status
   ./worker/manage_worker.sh logs
   ./worker/manage_worker.sh stop
   ./worker/manage_worker.sh start
   ./worker/manage_worker.sh restart
   ./worker/manage_worker.sh update
   ./worker/manage_worker.sh uninstall
   ```

## Security & Network Model
- **Outbound HTTPS only**: no inbound ports, port forwarding, or public exposure of your Mac mini.
- **Zero DB credentials on Mac**: worker writes message batches exclusively through Render's authenticated API (`POST /api/worker/jobs/{id}/messages`).
- **Allowlisted jobs only**: no arbitrary shell execution from the dashboard.
- **Replay & fencing protection**: every mutating worker request carries `X-Worker-Timestamp` + `X-Worker-Nonce`, and every checkpoint/completion requires a matching monotonic `fencing_token`.

## Sleep, Shutdown, Power Loss & Logout
- The Mac worker **cannot execute while the Mac is asleep, shut down, logged out, or without power**.
- When connectivity stops, heartbeats expire after `45s`: Render marks the worker **`OFFLINE`** and moves active jobs to **`RECOVERY_PENDING`**, preserving the exact last committed checkpoint.
- Heavy jobs (`10M` scans, `> 10,000` messages, large exports) **never fall back to Render's 512 MB service**.
- When the Mac wakes/boots and your user session logs back in, `launchd` starts the agent automatically, re-authenticates, and resumes eligible jobs from their last committed checkpoint.

## Telegram Session Ownership
- Never run the same Telegram auth key simultaneously on Render and the Mac mini.
- Before scanning on Mac, configure a **dedicated** authorized session via `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`, and `TELEGRAM_WORKER_SESSION` in your Mac worker environment. The worker acquires a single-owner lease (`/api/worker/session_lease/acquire`) before connecting MTProto and releases it when finished.
