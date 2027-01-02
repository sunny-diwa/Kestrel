# Kestrel Lightweight Desktop & Tray Packaging

The core `kestrel` engine binary stays **100% free of GUI/WebView dependencies** so CLI, server, and CI builds remain small and fast.

## Option 1 — Zero-Bloat Tray / Status Bar Integration
Use the built-in `--status-line` flag with Waybar, Polybar, SketchyBar, tmux, or any system tray script:

```sh
kestrel --status-line
# Example output: CPU 18% | RAM 52% | OK
```

## Option 2 — Tauri v2 Desktop App (Optional)
[`tauri.conf.json`](tauri.conf.json) points directly at `../web/dist`, includes [`icons/icon.png`](icons/icon.png) and minimal [`capabilities/default.json`](capabilities/default.json), and enforces a strict loopback-only WebSocket CSP (`ws://127.0.0.1:*` / `ws://localhost:*`, `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`). To bundle a ~5–10 MB native desktop app (vs. ~150 MB Electron) without adding GUI crates to the root `Cargo.toml`:

```sh
npm --prefix ../web run build
# Inside desktop/ after installing @tauri-apps/cli:
tauri init --ci --app-name Kestrel --window-title "Kestrel — System Stats & Diagnostics"
tauri build
```

Launch the backend sidecar as `kestrel --server --port 0 --parent-pid <pid>` and connect the UI to `ws://127.0.0.1:<port>?token=<token>` read from `.ipc_secret`.
