import React from 'react';

export function SessionsView({ sessions, onLoad, onDelete, onRefresh }) {
  return (
    <div className="card">
      <div className="card-header">
        <div>
          <span className="card-title">Troubleshooting Sessions</span>
          <div className="muted">{sessions.length} stored sessions</div>
        </div>
        <button className="btn sm" onClick={onRefresh}>Refresh</button>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Session ID</th>
              <th>Title</th>
              <th>Status</th>
              <th>Engine / Model</th>
              <th>Updated</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {sessions.map((s) => (
              <tr key={s.thread_id}>
                <td className="muted">{s.thread_id}</td>
                <td><strong>{s.title}</strong></td>
                <td>
                  <span className={`badge ${s.status === 'completed' ? 'ok' : s.status === 'active' ? 'warn' : ''}`}>
                    {s.status}
                  </span>
                </td>
                <td className="muted">{s.engine_used} · {s.provider_or_model}</td>
                <td className="muted">{s.updated_at}</td>
                <td className="row">
                  <button className="btn sm" onClick={() => onLoad(s.thread_id)}>Open</button>
                  <button className="btn sm danger" onClick={() => onDelete(s.thread_id)}>Delete</button>
                </td>
              </tr>
            ))}
            {!sessions.length && (
              <tr><td colSpan="6" className="muted">No saved sessions yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
