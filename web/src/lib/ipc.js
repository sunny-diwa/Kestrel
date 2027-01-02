/**
 * Minimal WebSocket IPC client matching Kestrel Rust `src/protocol.rs` WSEnvelope format.
 */
export class KestrelIpcClient {
  constructor() {
    this.ws = null;
    this.seq = 0;
    this.listeners = new Set();
    this.statusListeners = new Set();
    this.status = 'disconnected';
  }

  setStatus(status) {
    this.status = status;
    this.statusListeners.forEach((fn) => fn(status));
  }

  onStatus(fn) {
    this.statusListeners.add(fn);
    return () => this.statusListeners.delete(fn);
  }

  onMessage(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  connect(baseUrl, token) {
    this.disconnect();
    const cleaned = baseUrl.trim().replace(/\/$/, '');
    const url = token.trim()
      ? `${cleaned}${cleaned.includes('?') ? '&' : '?'}token=${encodeURIComponent(token.trim())}`
      : cleaned;

    this.setStatus('connecting');
    try {
      const ws = new WebSocket(url);
      this.ws = ws;

      ws.onopen = () => {
        this.setStatus('connected');
        this.send('stats_subscribe', {});
        this.send('stats_get_alarms', {});
        this.send('stats_get_alarm_history', { limit: 50 });
        this.send('stats_summary', {});
        this.send('stats_history', {});
        this.send('stats_diagnostics_context', {});
        this.send('list_sessions', {});
        this.send('get_settings', {});
        this.send('get_approval_history', { limit: 50 });
        this.send('get_open_exposures', { only_open: true });
        this.send('get_eval_results', { limit: 50 });
        this.send('get_agent_memory', { limit: 100 });
      };

      ws.onmessage = (event) => {
        try {
          const envelope = JSON.parse(event.data);
          this.listeners.forEach((fn) => fn(envelope));
        } catch {
          // ignore malformed frame
        }
      };

      ws.onerror = () => {
        this.setStatus('error');
      };

      ws.onclose = () => {
        if (this.ws === ws) {
          this.ws = null;
          this.setStatus('disconnected');
        }
      };
    } catch {
      this.setStatus('error');
    }
  }

  send(type, payload = {}, requestId = null) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return false;
    this.seq += 1;
    const envelope = {
      type,
      seq: this.seq,
      ...(requestId ? { request_id: requestId } : {}),
      payload,
    };
    this.ws.send(JSON.stringify(envelope));
    return true;
  }

  disconnect() {
    if (this.ws) {
      const old = this.ws;
      this.ws = null;
      old.close();
    }
    this.setStatus('disconnected');
  }
}
