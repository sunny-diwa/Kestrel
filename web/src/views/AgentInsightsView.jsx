import React, { useMemo, useState } from 'react';

function scoreBadgeClass(score) {
  if (score >= 0.8) return 'ok';
  if (score >= 0.6) return 'warn';
  return 'firing';
}

export function AgentInsightsView({
  activeThreadId,
  compaction,
  evalResults,
  agentMemories,
  langsmithActive,
  onCompactNow,
  onRunJudge,
  onRefreshInsights,
  onDeleteMemory,
  onSubmitFeedback,
  feedbackAck,
}) {
  const [fbComment, setFbComment] = useState('');
  const [memoryFilter, setMemoryFilter] = useState('all');
  const [copiedTrace, setCopiedTrace] = useState(false);

  const latestTraceId = useMemo(() => {
    const found = evalResults.find((r) => r.trace_id);
    return found ? found.trace_id : null;
  }, [evalResults]);

  const meanEvalScore = useMemo(() => {
    if (!evalResults.length) return null;
    const sum = evalResults.reduce((acc, r) => acc + (Number(r.score) || 0), 0);
    return sum / evalResults.length;
  }, [evalResults]);

  const trendPoints = useMemo(() => {
    const ordered = [...evalResults].reverse().slice(-24);
    if (ordered.length < 2) return '';
    const w = 220;
    const h = 36;
    return ordered
      .map((r, i) => {
        const x = (i / (ordered.length - 1)) * w;
        const y = h - Math.max(0, Math.min(1, Number(r.score) || 0)) * (h - 6) - 3;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  }, [evalResults]);

  const filteredMemories = useMemo(() => {
    if (memoryFilter === 'all') return agentMemories;
    return agentMemories.filter((m) => m.kind === memoryFilter);
  }, [agentMemories, memoryFilter]);

  return (
    <div style={{ display: 'grid', gap: 14 }}>
      <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
          <span className={`badge ${langsmithActive ? 'ok' : ''}`}>
            LangSmith: {langsmithActive ? 'Active' : 'Off'}
          </span>
          {latestTraceId && (
            <span className="row" style={{ gap: 4 }}>
              <a
                className="badge info"
                href="https://smith.langchain.com"
                target="_blank"
                rel="noreferrer"
                title={`Open LangSmith (trace ${latestTraceId})`}
                style={{ textDecoration: 'none' }}
              >
                Trace {latestTraceId.slice(0, 8)} ↗
              </a>
              <button
                className="btn sm"
                style={{ padding: '2px 6px', fontSize: 11 }}
                onClick={() => {
                  navigator.clipboard?.writeText(latestTraceId);
                  setCopiedTrace(true);
                  setTimeout(() => setCopiedTrace(false), 1800);
                }}
              >
                {copiedTrace ? 'Copied' : 'Copy ID'}
              </button>
            </span>
          )}
          {meanEvalScore !== null && (
            <span className={`badge ${scoreBadgeClass(meanEvalScore)}`}>
              Eval Mean {(meanEvalScore * 100).toFixed(0)}%
            </span>
          )}
        </div>
        <div className="row" style={{ gap: 8 }}>
          <button className="btn sm" onClick={onRefreshInsights}>Refresh</button>
          <button className="btn sm" onClick={onCompactNow}>Compact Memory</button>
          <button
            className="btn sm primary"
            disabled={!activeThreadId}
            onClick={() => onRunJudge(activeThreadId)}
          >
            Run LLM Judge
          </button>
        </div>
      </div>

      {/* Compacted Conversation Memory */}
      <section className="card">
        <div className="row" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
          <strong>Context Compaction Checkpoint</strong>
          {compaction ? (
            <div className="row" style={{ gap: 6 }}>
              <span className="badge info">{compaction.compaction_source || 'compacted'}</span>
              <span className="badge">Through turn {compaction.compacted_through_turn}</span>
              <span className="badge ok">Saved ~{compaction.estimated_tokens_saved || 0} tok</span>
            </div>
          ) : (
            <span className="muted" style={{ fontSize: 12 }}>No compaction yet</span>
          )}
        </div>
        {compaction ? (
          <div style={{ display: 'grid', gap: 8, fontSize: 12.5 }}>
            {compaction.problem_statement && (
              <div><span className="muted">Problem:</span> {compaction.problem_statement}</div>
            )}
            {compaction.summary_markdown && (
              <pre style={{ margin: 0, whiteSpace: 'pre-wrap', fontSize: 12, opacity: 0.9 }}>
                {compaction.summary_markdown}
              </pre>
            )}
            {Array.isArray(compaction.rejected_approaches) && compaction.rejected_approaches.length > 0 && (
              <div>
                <span className="muted">Rejected / Failed Approaches:</span>
                <ul style={{ margin: '4px 0 0 18px', padding: 0 }}>
                  {compaction.rejected_approaches.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>
            )}
            {Array.isArray(compaction.user_preferences) && compaction.user_preferences.length > 0 && (
              <div>
                <span className="muted">Preferences:</span> {compaction.user_preferences.join(' · ')}
              </div>
            )}
          </div>
        ) : (
          <div className="muted" style={{ fontSize: 12.5 }}>
            Older chat turns are automatically summarized into a rolling SQLite checkpoint with secret redaction and kept out of security auditor prompts.
          </div>
        )}
      </section>

      {/* Evaluators */}
      <section className="card">
        <div className="row" style={{ justifyContent: 'space-between', marginBottom: 8, flexWrap: 'wrap', gap: 8 }}>
          <strong>Agent Evaluators ({evalResults.length})</strong>
          <div className="row" style={{ gap: 10 }}>
            {trendPoints && (
              <svg width="220" height="36" viewBox="0 0 220 36" aria-label="Evaluator score trend">
                <polyline
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  opacity="0.85"
                  points={trendPoints}
                />
              </svg>
            )}
            <span className="muted" style={{ fontSize: 11.5 }}>
              Deterministic + LLM-as-Judge · synced to LangSmith feedback
            </span>
          </div>
        </div>
        {evalResults.length === 0 ? (
          <div className="muted" style={{ fontSize: 12.5 }}>No evaluation records yet.</div>
        ) : (
          <div style={{ display: 'grid', gap: 8 }}>
            {evalResults.slice(0, 20).map((ev) => (
              <div
                key={ev.eval_id}
                className="row"
                style={{
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: 10,
                  paddingBottom: 6,
                  borderBottom: '1px solid rgba(255,255,255,0.06)',
                }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                    <code style={{ fontSize: 12 }}>{ev.evaluator}</code>
                    <span className="muted" style={{ fontSize: 11 }}>{ev.thread_id}</span>
                  </div>
                  <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>{ev.comment}</div>
                </div>
                <span className={`badge ${ev.passed ? scoreBadgeClass(ev.score) : 'firing'}`}>
                  {(Number(ev.score) * 100).toFixed(0)}%
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Human Feedback */}
      <section className="card">
        <div className="row" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
          <strong>Rate Latest Session</strong>
          {feedbackAck && <span className="badge ok">Feedback saved</span>}
        </div>
        <div style={{ display: 'grid', gap: 8 }}>
          <input
            className="input"
            type="text"
            placeholder="Optional note (e.g., fix worked cleanly, or avoided repeating restart)"
            value={fbComment}
            onChange={(e) => setFbComment(e.target.value)}
          />
          <div className="row" style={{ gap: 8 }}>
            <button
              className="btn sm primary"
              onClick={() => {
                onSubmitFeedback(activeThreadId || 'demo', 1.0, fbComment, latestTraceId);
                setFbComment('');
              }}
            >
              Helpful (1.0)
            </button>
            <button
              className="btn sm"
              onClick={() => {
                onSubmitFeedback(activeThreadId || 'demo', 0.0, fbComment, latestTraceId);
                setFbComment('');
              }}
            >
              Needs Work (0.0)
            </button>
          </div>
        </div>
      </section>

      {/* Episodic Memory */}
      <section className="card">
        <div className="row" style={{ justifyContent: 'space-between', marginBottom: 8, flexWrap: 'wrap', gap: 8 }}>
          <strong>Episodic Agent Memory ({filteredMemories.length})</strong>
          <div className="row" style={{ gap: 6 }}>
            {['all', 'known_fix', 'failed_attempt', 'env_fact', 'user_preference'].map((k) => (
              <button
                key={k}
                className={`btn sm ${memoryFilter === k ? 'primary' : ''}`}
                onClick={() => setMemoryFilter(k)}
              >
                {k === 'all' ? 'All' : k.replace('_', ' ')}
              </button>
            ))}
          </div>
        </div>
        {filteredMemories.length === 0 ? (
          <div className="muted" style={{ fontSize: 12.5 }}>No matching episodic memory entries.</div>
        ) : (
          <div style={{ display: 'grid', gap: 8 }}>
            {filteredMemories.map((m) => (
              <div
                key={m.memory_id}
                className="row"
                style={{
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: 10,
                  paddingBottom: 6,
                  borderBottom: '1px solid rgba(255,255,255,0.06)',
                }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                    <span className={`badge ${m.kind === 'known_fix' ? 'ok' : m.kind === 'failed_attempt' ? 'warn' : 'info'}`}>
                      {m.kind}
                    </span>
                    <span className="badge">{m.os_name}</span>
                    <strong style={{ fontSize: 12.5 }}>{m.topic}</strong>
                    <span className="muted" style={{ fontSize: 11 }}>hits: {m.hit_count || 0}</span>
                  </div>
                  <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>{m.content}</div>
                </div>
                <button className="btn sm" onClick={() => onDeleteMemory(m.memory_id)}>Delete</button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
