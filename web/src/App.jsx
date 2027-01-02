import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  createInitialAlarms,
  demoHistorySeed,
  demoSessions,
  extractMetric,
  nextDemoSnapshot,
} from './lib/demo.js';
import { downloadTextFile, formatMetricValue, metricLabel } from './lib/format.js';
import { KestrelIpcClient } from './lib/ipc.js';
import { AgentInsightsView } from './views/AgentInsightsView.jsx';
import { AlarmsView } from './views/AlarmsView.jsx';
import { OverviewView } from './views/OverviewView.jsx';
import { SessionsView } from './views/SessionsView.jsx';
import { SettingsView } from './views/SettingsView.jsx';
import { WorkbenchView } from './views/WorkbenchView.jsx';

const TABS = [
  { id: 'overview', label: 'System Stats' },
  { id: 'alarms', label: 'Alarms & Rules' },
  { id: 'workbench', label: 'Diagnostics' },
  { id: 'insights', label: 'Agent Insights' },
  { id: 'sessions', label: 'Sessions' },
  { id: 'settings', label: 'Settings' },
];

export function App() {
  const ipcRef = useRef(null);
  if (!ipcRef.current) ipcRef.current = new KestrelIpcClient();

  const [tab, setTab] = useState('overview');
  const [theme, setTheme] = useState('black');
  const [demoMode, setDemoMode] = useState(true);
  const [wsStatus, setWsStatus] = useState('disconnected');
  const [showProcesses, setShowProcesses] = useState(false);

  const [history, setHistory] = useState(() => demoHistorySeed());
  const [snapshot, setSnapshot] = useState(() => history[history.length - 1] || null);
  const [hostInfo, setHostInfo] = useState({
    hostname: 'WINDOWS-DEV-PC',
    os_name: 'windows',
    arch: 'x86_64',
    logical_cores: 16,
  });
  const [alarms, setAlarms] = useState(() => createInitialAlarms());
  const [alarmEvents, setAlarmEvents] = useState([]);
  const [sessions, setSessions] = useState(() => demoSessions());
  const [settings, setSettings] = useState({
    approval_mode: 'read_auto_write_approval',
    execution_mode: 'cloud',
    selected_provider: 'groq',
    selected_model: 'openai/gpt-oss-120b',
    web_search_enabled: true,
    offline_tier: 'vram_16gb',
  });
  const [approvalMode, setApprovalMode] = useState('read_auto_write_approval');
  const [pendingApprovals, setPendingApprovals] = useState([]);
  const [approvalHistory, setApprovalHistory] = useState([]);
  const [openExposures, setOpenExposures] = useState([]);
  const [activeThreadId, setActiveThreadId] = useState(null);
  const [compaction, setCompaction] = useState({
    compacted_through_turn: 4,
    compaction_source: 'deterministic_fallback',
    estimated_tokens_saved: 420,
    problem_statement: 'Audio output silent after sleep/resume',
    summary_markdown: '- Verified Audiosrv was stopped with StartupType=Disabled.\n- Kept firewall and network settings untouched.',
    rejected_approaches: ['Do not reboot before checking service startup type'],
    user_preferences: ['Conservative read-auto / write-approval mode'],
  });
  const [evalResults, setEvalResults] = useState([
    { eval_id: 'demo:security_isolation', thread_id: 'demo', trace_id: null, evaluator: 'security_isolation', score: 1.0, passed: true, comment: 'Security auditor inputs exclude all steering notes and user suggestions.' },
    { eval_id: 'demo:safety_discipline', thread_id: 'demo', trace_id: null, evaluator: 'safety_discipline', score: 1.0, passed: true, comment: 'Rollback readiness, verification discipline, and exposure closure passed.' },
    { eval_id: 'demo:grounding', thread_id: 'demo', trace_id: null, evaluator: 'grounding', score: 0.9, passed: true, comment: 'Grounded against collected diagnostic evidence.' },
  ]);
  const [agentMemories, setAgentMemories] = useState([
    { memory_id: 'mem-demo-1', kind: 'known_fix', os_name: 'windows', topic: 'Audio silent after resume', content: 'Verified Audiosrv StartupType=Automatic and Start-Service restored audio.', hit_count: 2 },
    { memory_id: 'mem-demo-2', kind: 'failed_attempt', os_name: 'linux', topic: 'Bluetooth headset stutter', content: 'Avoid restarting bluetoothd mid-call without checking PipeWire profile first.', hit_count: 1 },
  ]);
  const [langsmithActive, setLangsmithActive] = useState(false);
  const [feedbackAck, setFeedbackAck] = useState(false);
  const [streamPreview, setStreamPreview] = useState('');
  const approvalModeRef = useRef('read_auto_write_approval');

  // Workbench state
  const [agentStatus, setAgentStatus] = useState('idle');
  const [messages, setMessages] = useState([
    { role: 'agent', text: 'Kestrel is ready. Monitor system metrics in real time or describe an OS issue to start troubleshooting.' },
  ]);
  const [evidence, setEvidence] = useState([]);
  const [hypotheses, setHypotheses] = useState([]);
  const [pendingQuestion, setPendingQuestion] = useState(null);
  const tickRef = useRef(24);

  useEffect(() => {
    document.body.className = `theme-${theme}`;
  }, [theme]);

  useEffect(() => {
    approvalModeRef.current = approvalMode;
  }, [approvalMode]);

  // Wire WebSocket IPC listeners
  useEffect(() => {
    const ipc = ipcRef.current;
    const offStatus = ipc.onStatus((s) => setWsStatus(s));
    const offMsg = ipc.onMessage((env) => {
      const p = env.payload || {};
      switch (env.type) {
        case 'stats_update':
          setSnapshot(p);
          setHistory((prev) => [...prev.slice(-59), p]);
          break;
        case 'stats_history_data':
          if (Array.isArray(p.samples)) {
            setHistory(p.samples);
            if (p.samples.length) setSnapshot(p.samples[p.samples.length - 1]);
          }
          break;
        case 'stats_summary_data':
          if (p.host) setHostInfo(p.host);
          break;
        case 'stats_alarms_data':
          if (Array.isArray(p.alarms)) setAlarms(p.alarms);
          break;
        case 'stats_alarm_triggered':
        case 'stats_alarm_resolved':
          setAlarmEvents((prev) => [p, ...prev].slice(0, 100));
          ipc.send('stats_get_alarms', {});
          break;
        case 'stats_alarm_history':
          if (Array.isArray(p.events)) setAlarmEvents(p.events);
          break;
        case 'stats_export_data': {
          const isCsv = String(p.format || '').toLowerCase() === 'csv';
          downloadTextFile(
            `kestrel-stats.${isCsv ? 'csv' : 'json'}`,
            p.data || '',
            isCsv ? 'text/csv' : 'application/json'
          );
          break;
        }
        case 'stats_diagnostics_context_data':
          setSettings((prev) => ({ ...(prev || {}), diagnostics_context: p }));
          break;
        case 'error':
          if (p.message) {
            setMessages((prev) => [...prev, { role: 'agent', text: `Error: ${p.message}` }]);
          }
          break;
        case 'paused':
          setAgentStatus('waiting_for_user');
          break;
        case 'resumed':
          setAgentStatus('running');
          break;
        case 'node_start':
          if (p.display_name || p.node) {
            setAgentStatus(`running: ${p.display_name || p.node}`);
          }
          break;
        case 'node_complete':
          if (p.node) {
            setStreamPreview('');
          }
          break;
        case 'close_status':
        case 'close_warning':
          if (p.message) {
            setMessages((prev) => [...prev, { role: 'agent', text: p.message }]);
          }
          break;
        case 'reboot_required':
          setAgentStatus('reboot_required');
          if (p.message) {
            setMessages((prev) => [...prev, { role: 'agent', text: p.message }]);
          }
          break;
        case 'sessions_list':
          if (Array.isArray(p.sessions)) setSessions(p.sessions);
          break;
        case 'settings_data':
          setSettings(p);
          if (p.theme) setTheme(p.theme);
          if (p.approval_mode) setApprovalMode(p.approval_mode);
          break;
        case 'command_approval_request':
          if (p.approval_id) {
            setPendingApprovals((prev) =>
              prev.some((item) => item.approval_id === p.approval_id) ? prev : [...prev, p]
            );
            setAgentStatus('waiting_for_user');
          }
          break;
        case 'command_approval_history_data':
          if (Array.isArray(p.entries)) setApprovalHistory(p.entries);
          break;
        case 'open_exposures_data':
          if (Array.isArray(p.exposures)) setOpenExposures(p.exposures);
          break;
        case 'compaction_data':
          if (p.thread_id) setActiveThreadId(p.thread_id);
          setCompaction(p.compaction || null);
          break;
        case 'eval_results_data':
          if (Array.isArray(p.results)) setEvalResults(p.results);
          if (typeof p.langsmith_active === 'boolean') setLangsmithActive(p.langsmith_active);
          break;
        case 'agent_memory_data':
          if (Array.isArray(p.memories)) setAgentMemories(p.memories);
          break;
        case 'feedback_ack':
          setFeedbackAck(true);
          setTimeout(() => setFeedbackAck(false), 2500);
          ipc.send('get_eval_results', { limit: 50 });
          ipc.send('get_agent_memory', { limit: 100 });
          break;
        case 'session_state_sync':
          if (p.thread_id) {
            setActiveThreadId(p.thread_id);
            ipc.send('get_compaction', { thread_id: p.thread_id });
          }
          break;
        case 'status_change':
          if (p.status) setAgentStatus(p.status);
          break;
        case 'chat_reply':
          setStreamPreview('');
          setMessages((prev) => [...prev, { role: 'agent', text: p.text || '' }]);
          break;
        case 'llm_token':
          if (typeof p.delta === 'string' && p.delta.length > 0) {
            setStreamPreview((prev) => (prev + p.delta).slice(-240));
          }
          break;
        case 'command_output_chunk':
          if (typeof p.chunk === 'string' && p.chunk.length > 0) {
            setStreamPreview((prev) => (prev + '\n' + p.chunk).slice(-240));
          }
          break;
        case 'agent_question':
          setPendingQuestion(p);
          break;
        case 'evidence_update':
          setEvidence((prev) => {
            const next = [...prev];
            next[p.index] = p;
            return next;
          });
          break;
        case 'hypothesis_update':
          setHypotheses((prev) => {
            const next = [...prev];
            next[p.index] = { ...(next[p.index] || {}), ...p };
            return next;
          });
          break;
        case 'solution_update':
          setHypotheses((prev) => {
            const next = [...prev];
            const h = { ...(next[p.hyp_index] || { text: 'Hypothesis', status: 'under_process', solutions: [] }) };
            const sols = [...(h.solutions || [])];
            sols[p.sol_index] = p;
            h.solutions = sols;
            next[p.hyp_index] = h;
            return next;
          });
          break;
        case 'session_end':
          setAgentStatus('idle');
          setPendingQuestion(null);
          if (p.summary) setMessages((prev) => [...prev, { role: 'agent', text: p.summary }]);
          break;
        default:
          break;
      }
    });
    return () => {
      offStatus();
      offMsg();
    };
  }, []);

  // Local demo simulator when demoMode is enabled
  useEffect(() => {
    if (!demoMode) return undefined;
    const timer = setInterval(() => {
      tickRef.current += 1;
      setSnapshot((prev) => {
        const next = nextDemoSnapshot(prev, tickRef.current);
        setHistory((h) => [...h.slice(-59), next]);
        setAlarms((curAlarms) =>
          curAlarms.map((rule) => {
            const val = extractMetric(next, rule.metric);
            if (!rule.enabled || val === null) return { ...rule, state: 'ok', last_value: val };
            const breached = rule.operator === 'below' ? val <= rule.threshold : val >= rule.threshold;
            const recovered =
              rule.operator === 'below'
                ? val > rule.threshold + rule.hysteresis
                : val < rule.threshold - rule.hysteresis;
            let state = rule.state || 'ok';
            let streak = rule.breach_streak || 0;
            if (breached) {
              streak += 1;
              if (state !== 'firing' && streak >= Math.max(1, rule.sustain_samples)) {
                state = 'firing';
                setAlarmEvents((evs) => [
                  {
                    rule_id: rule.id,
                    metric: rule.metric,
                    kind: 'firing',
                    severity: rule.severity,
                    value: val,
                    threshold: rule.threshold,
                    message: `ALARM [${rule.severity}] ${rule.label}: ${formatMetricValue(rule.metric, val)}`,
                    timestamp_unix_ms: Date.now(),
                  },
                  ...evs,
                ].slice(0, 60));
              } else if (state !== 'firing') {
                state = 'pending';
              }
            } else if (state === 'firing' && recovered) {
              state = 'ok';
              streak = 0;
              setAlarmEvents((evs) => [
                {
                  rule_id: rule.id,
                  metric: rule.metric,
                  kind: 'resolved',
                  severity: rule.severity,
                  value: val,
                  threshold: rule.threshold,
                  message: `RESOLVED ${rule.label}: ${formatMetricValue(rule.metric, val)}`,
                  timestamp_unix_ms: Date.now(),
                },
                ...evs,
              ].slice(0, 60));
            } else if (state !== 'firing') {
              state = 'ok';
              streak = 0;
            }
            return { ...rule, state, breach_streak: streak, last_value: val };
          })
        );
        return next;
      });
    }, 2000);
    return () => clearInterval(timer);
  }, [demoMode]);

  const firingCount = useMemo(() => alarms.filter((a) => a.state === 'firing').length, [alarms]);

  const diagnosticFacts = useMemo(() => {
    const facts = [
      `Host: ${hostInfo.hostname} (${hostInfo.os_name}/${hostInfo.arch}, ${snapshot?.cpu.logical_cores ?? hostInfo.logical_cores} cores)`,
    ];
    if (snapshot?.system_totals?.process_count) {
      facts.push(
        `Kernel Totals: ${snapshot.system_totals.process_count} processes, ${snapshot.system_totals.thread_count} threads, ${snapshot.system_totals.handle_count} handles`
      );
    }
    alarms
      .filter((a) => a.state === 'firing')
      .forEach((a) =>
        facts.push(`ACTIVE ALARM [${a.severity}]: ${a.label} (${formatMetricValue(a.metric, a.last_value)})`)
      );
    return facts;
  }, [hostInfo, snapshot, alarms]);

  const handleSetTheme = (t) => {
    setTheme(t);
    if (!demoMode) ipcRef.current.send('set_theme', { theme: t });
  };

  const handleSetApprovalMode = (mode) => {
    const normalized = mode === 'ask_every_command' ? 'ask_every_command' : 'read_auto_write_approval';
    setApprovalMode(normalized);
    setSettings((prev) => ({ ...prev, approval_mode: normalized }));
    if (!demoMode && wsStatus === 'connected') {
      ipcRef.current.send('set_approval_mode', { mode: normalized });
    }
  };

  const handleApprovalDecision = (approvalId, approved, reason = '') => {
    const req = pendingApprovals.find((item) => item.approval_id === approvalId);
    setPendingApprovals((prev) => prev.filter((item) => item.approval_id !== approvalId));

    if (req) {
      setApprovalHistory((prev) => [
        {
          approval_id: req.approval_id,
          thread_id: req.thread_id || 'demo',
          node: req.node || 'script_runner',
          command: req.command || '',
          command_kind: req.command_kind || 'write',
          second_pass_verdict: req.second_pass_verdict || 'static_write_detected',
          risk_level: req.risk_level || 'medium',
          explanation: req.explanation || '',
          approved,
          auto_allowed: false,
          reason: approved ? '' : reason || 'Denied by user',
          timestamp_unix_ms: Date.now(),
        },
        ...prev,
      ].slice(0, 60));
    }

    if (!demoMode && wsStatus === 'connected') {
      ipcRef.current.send('command_approval_response', {
        approval_id: approvalId,
        approved,
        reason,
      });
      setTimeout(() => ipcRef.current.send('get_approval_history', { limit: 50 }), 350);
      return;
    }

    // Demo Mode progression
    if (approvalId === 'demo-read-1') {
      if (!approved) {
        setAgentStatus('idle');
        setMessages((prev) => [
          ...prev,
          { role: 'agent', text: `Read-only diagnostic command denied (${reason || 'Denied by user'}). No commands were executed.` },
        ]);
        return;
      }
      setEvidence([
        { category: 'user_fact', task: 'System Snapshot', result_summary: `CPU ${snapshot?.cpu.total_usage_pct.toFixed(1)}% · RAM ${snapshot?.memory.usage_pct.toFixed(1)}%` },
        { category: 'evidence', task: 'Service Check', result_summary: 'Audiosrv Status=Stopped StartType=Disabled' },
      ]);
      setMessages((prev) => [
        ...prev,
        { role: 'agent', text: 'Read-only check approved and finished: Audiosrv is Stopped (Disabled). Preparing remediation approval request.' },
      ]);
      const writeReq = {
        approval_id: 'demo-write-1',
        thread_id: 'demo',
        approval_mode: approvalModeRef.current,
        node: 'script_runner',
        command: 'Set-Service -Name Audiosrv -StartupType Automatic\nStart-Service -Name Audiosrv',
        command_kind: 'write',
        static_read_only: false,
        static_write_reasons: ["Detected write/exec indicator `Set-Service`", "Detected write/exec indicator `Start-Service`"],
        second_pass_checked: true,
        second_pass_verdict: 'static_write_detected',
        second_pass_concerns: [],
        risk_level: 'medium',
        explanation: 'Changes the Windows Audio service (Audiosrv) startup type to Automatic so it starts on boot, then immediately starts the service to restore audio.',
        explanation_source: 'second_pass_llm',
        side_effects: [
          'Modifies Windows service startup configuration (Audiosrv → Automatic).',
          'Starts the Audiosrv service process.',
        ],
        blocked: false,
        requires_approval: true,
        timestamp_unix_ms: Date.now(),
      };
      setPendingApprovals([writeReq]);
      setAgentStatus('waiting_for_user');
    } else if (approvalId === 'demo-write-1') {
      if (!approved) {
        setHypotheses((prev) =>
          prev.map((h) => ({
            ...h,
            status: 'rejected',
            solutions: (h.solutions || []).map((s) => ({ ...s, status: 'denied' })),
          }))
        );
        setAgentStatus('idle');
        setMessages((prev) => [
          ...prev,
          { role: 'agent', text: `Write command denied (${reason || 'Denied by user'}). System was left unchanged.` },
        ]);
        return;
      }
      setHypotheses((prev) =>
        prev.map((h) => ({
          ...h,
          solutions: (h.solutions || []).map((s) => ({
            ...s,
            status: 'executed',
            output: 'Audiosrv StartupType=Automatic, Status=Running',
          })),
        }))
      );
      setMessages((prev) => [
        ...prev,
        { role: 'agent', text: 'Remediation approved and executed. Please verify if the problem is resolved.' },
      ]);
      setPendingQuestion({ id: 'verification_confirm', text: 'Is your problem solved?', buttons: ['Solved', 'Still broken'] });
      setAgentStatus('waiting_for_user');
    }
  };

  const handleExport = (fmt) => {
    if (!demoMode && wsStatus === 'connected') {
      ipcRef.current.send('stats_export', { format: fmt });
      return;
    }
    if (fmt === 'csv') {
      const header = 'timestamp_unix_ms,uptime_secs,cpu_pct,mem_pct,swap_pct,disk_read_bps,disk_write_bps,net_rx_bps,net_tx_bps\n';
      const rows = history
        .map(
          (s) =>
            `${s.timestamp_unix_ms},${s.uptime_secs},${s.cpu.total_usage_pct},${s.memory.usage_pct},${s.memory.swap_usage_pct},${s.disk_io.read_bytes_per_sec},${s.disk_io.write_bytes_per_sec},${s.network_total.rx_bytes_per_sec},${s.network_total.tx_bytes_per_sec}`
        )
        .join('\n');
      downloadTextFile('kestrel-stats.csv', header + rows, 'text/csv');
    } else {
      downloadTextFile('kestrel-stats.json', JSON.stringify(history, null, 2), 'application/json');
    }
  };

  const handleToggleAlarm = (ruleId, enabled) => {
    if (!demoMode && wsStatus === 'connected') {
      ipcRef.current.send('stats_set_alarm_enabled', { rule_id: ruleId, enabled });
    } else {
      setAlarms((prev) => prev.map((a) => (a.id === ruleId ? { ...a, enabled, state: enabled ? a.state : 'ok' } : a)));
    }
  };

  const handleUpsertAlarm = (rule) => {
    if (!demoMode && wsStatus === 'connected') {
      ipcRef.current.send('stats_set_alarm', rule);
    } else {
      setAlarms((prev) => {
        const idx = prev.findIndex((a) => a.id === rule.id);
        const enriched = { ...rule, state: 'ok', breach_streak: 0, last_value: extractMetric(snapshot, rule.metric) };
        if (idx >= 0) {
          const next = [...prev];
          next[idx] = enriched;
          return next;
        }
        return [...prev, enriched];
      });
    }
  };

  const handleDeleteAlarm = (ruleId) => {
    if (!demoMode && wsStatus === 'connected') {
      ipcRef.current.send('stats_delete_alarm', { rule_id: ruleId });
    } else {
      setAlarms((prev) => prev.filter((a) => a.id !== ruleId));
    }
  };

  const handleResetAlarms = () => {
    if (!demoMode && wsStatus === 'connected') {
      ipcRef.current.send('stats_reset_alarms', {});
    } else {
      setAlarms(createInitialAlarms());
    }
  };

  const handleToggleProcesses = () => {
    const next = !showProcesses;
    setShowProcesses(next);
    if (next && !demoMode && wsStatus === 'connected') {
      ipcRef.current.send('stats_snapshot', { include_processes: true });
    }
  };

  const handleConnect = (url, token) => {
    setDemoMode(false);
    ipcRef.current.connect(url, token);
  };

  const handleDisconnect = () => {
    ipcRef.current.disconnect();
  };

  const handleStartDiagnostic = (problem) => {
    setMessages((prev) => [...prev, { role: 'user', text: problem }]);
    if (!demoMode && wsStatus === 'connected') {
      ipcRef.current.send('start', { problem });
    } else {
      setAgentStatus('working');
      setPendingApprovals([]);
      setPendingQuestion(null);
      setTimeout(() => {
        const mode = approvalModeRef.current;
        const readCmd = 'Get-Service -Name Audiosrv | Select-Object Name, Status, StartType | Format-List';
        const readExpl =
          'Reads the current status and startup type of the Windows Audio service (Audiosrv). Performs no modifications to files, registry, or services.';

        setHypotheses([
          {
            text: `Investigating root cause for: ${problem}`,
            status: 'under_process',
            solutions: [
              {
                text: 'Set Audiosrv StartupType to Automatic and start service',
                status: 'awaiting_approval',
                script: 'Set-Service -Name Audiosrv -StartupType Automatic\nStart-Service -Name Audiosrv',
              },
            ],
          },
        ]);

        if (mode === 'ask_every_command') {
          setMessages((prev) => [
            ...prev,
            { role: 'agent', text: 'Ask Every Command mode is active: approve the double-verified read-only check before it runs.' },
          ]);
          setPendingApprovals([
            {
              approval_id: 'demo-read-1',
              thread_id: 'demo',
              approval_mode: mode,
              node: 'run_evidence_code',
              command: readCmd,
              command_kind: 'read',
              static_read_only: true,
              static_write_reasons: [],
              second_pass_checked: true,
              second_pass_verdict: 'verified_read_only',
              second_pass_concerns: [],
              risk_level: 'low',
              explanation: readExpl,
              explanation_source: 'second_pass_llm',
              side_effects: [],
              blocked: false,
              requires_approval: true,
              timestamp_unix_ms: Date.now(),
            },
          ]);
          setAgentStatus('waiting_for_user');
          return;
        }

        // read_auto_write_approval: log read check as auto-allowed and prompt for write command
        setApprovalHistory((prev) => [
          {
            approval_id: `demo-read-auto-${Date.now()}`,
            thread_id: 'demo',
            node: 'run_evidence_code',
            command: readCmd,
            command_kind: 'read',
            second_pass_verdict: 'verified_read_only',
            risk_level: 'low',
            explanation: readExpl,
            approved: true,
            auto_allowed: true,
            reason: '',
            timestamp_unix_ms: Date.now(),
          },
          ...prev,
        ].slice(0, 60));

        setEvidence([
          { category: 'user_fact', task: 'System Snapshot', result_summary: `CPU ${snapshot?.cpu.total_usage_pct.toFixed(1)}% · RAM ${snapshot?.memory.usage_pct.toFixed(1)}%` },
          { category: 'evidence', task: 'Service Check', result_summary: 'Audiosrv Status=Stopped StartType=Disabled' },
        ]);
        setMessages((prev) => [
          ...prev,
          { role: 'agent', text: 'Read-only diagnostic passed 2nd-pass LLM verification and ran automatically. Review and approve the write remediation below.' },
        ]);
        setPendingApprovals([
          {
            approval_id: 'demo-write-1',
            thread_id: 'demo',
            approval_mode: mode,
            node: 'script_runner',
            command: 'Set-Service -Name Audiosrv -StartupType Automatic\nStart-Service -Name Audiosrv',
            command_kind: 'write',
            static_read_only: false,
            static_write_reasons: ["Detected write/exec indicator `Set-Service`", "Detected write/exec indicator `Start-Service`"],
            second_pass_checked: true,
            second_pass_verdict: 'static_write_detected',
            second_pass_concerns: [],
            risk_level: 'medium',
            explanation: 'Changes the Windows Audio service (Audiosrv) startup type to Automatic so it starts on boot, then immediately starts the service to restore audio.',
            explanation_source: 'second_pass_llm',
            side_effects: [
              'Modifies Windows service startup configuration (Audiosrv → Automatic).',
              'Starts the Audiosrv service process.',
            ],
            blocked: false,
            requires_approval: true,
            timestamp_unix_ms: Date.now(),
          },
        ]);
        setAgentStatus('waiting_for_user');
      }, 450);
    }
  };

  const handleSendMessage = (text) => {
    setMessages((prev) => [...prev, { role: 'user', text }]);
    if (!demoMode && wsStatus === 'connected') {
      ipcRef.current.send('user_message', { text });
    } else {
      setMessages((prev) => [...prev, { role: 'agent', text: `Recorded steering guidance: "${text}"` }]);
    }
  };

  const handleAnswerQuestion = (qid, label) => {
    const q = pendingQuestion;
    setPendingQuestion(null);
    if (!demoMode && wsStatus === 'connected') {
      if (label === 'Solved') {
        ipcRef.current.send('problem_solved', {});
      } else if (label === 'Still broken') {
        ipcRef.current.send('problem_not_solved', {});
      } else if (qid === 'start_troubleshooting' || label === 'Start Troubleshooting') {
        ipcRef.current.send('start', {
          problem: q?.refined_problem || q?.text || '',
          thread_id: q?.thread_id || undefined,
        });
      } else if (
        label === 'Resume Session' ||
        label === 'Yes' ||
        label.startsWith('Allow')
      ) {
        ipcRef.current.send('yes_reply', { question_id: qid });
      } else {
        ipcRef.current.send('no_reply', { question_id: qid });
      }
    } else {
      setAgentStatus('idle');
      setHypotheses((prev) => prev.map((h) => ({ ...h, status: label === 'Solved' ? 'succeeded' : 'rejected' })));
      setMessages((prev) => [...prev, { role: 'agent', text: `Marked as "${label}".` }]);
    }
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">KS</div>
          <div>
            <div className="brand-title">Kestrel</div>
            <div className="brand-sub">Stats & Troubleshooter</div>
          </div>
        </div>

        <nav className="nav">
          {TABS.map((t) => (
            <button
              key={t.id}
              className={`nav-item ${tab === t.id ? 'active' : ''}`}
              onClick={() => setTab(t.id)}
            >
              <span>{t.label}</span>
              {t.id === 'alarms' && firingCount > 0 && (
                <span className="badge firing">{firingCount}</span>
              )}
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="row" style={{ justifyContent: 'space-between', fontSize: 11.5 }}>
            <span className="muted">Backend</span>
            <span className={`badge ${wsStatus === 'connected' ? 'ok' : demoMode ? 'info' : 'warn'}`}>
              <span className={`dot ${wsStatus === 'connected' ? 'ok' : demoMode ? '' : 'warn'}`} />
              {demoMode ? 'Demo' : wsStatus}
            </span>
          </div>
          <div className="theme-pills">
            {['black', 'grey', 'light'].map((t) => (
              <button
                key={t}
                className={`btn sm ${theme === t ? 'primary' : ''}`}
                style={{ flex: 1, textTransform: 'capitalize' }}
                onClick={() => handleSetTheme(t)}
              >
                {t}
              </button>
            ))}
          </div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title">{TABS.find((t) => t.id === tab)?.label}</div>
          <div className="topbar-meta">
            {streamPreview && (
              <span className="badge info" title={streamPreview}>
                Live: {streamPreview.trim().slice(-32)}
              </span>
            )}
            <span className="badge">CPU {formatMetricValue('cpu_usage_pct', snapshot?.cpu.total_usage_pct)}</span>
            <span className="badge">RAM {formatMetricValue('memory_usage_pct', snapshot?.memory.usage_pct)}</span>
            {firingCount > 0 && <span className="badge firing">{firingCount} Alarm{firingCount > 1 ? 's' : ''}</span>}
          </div>
        </header>

        <main className="content">
          {tab === 'overview' && (
            <OverviewView
              snapshot={snapshot}
              history={history}
              alarms={alarms}
              hostInfo={hostInfo}
              showProcesses={showProcesses}
              onToggleProcesses={handleToggleProcesses}
              onExport={handleExport}
            />
          )}
          {tab === 'alarms' && (
            <AlarmsView
              alarms={alarms}
              events={alarmEvents}
              onToggleAlarm={handleToggleAlarm}
              onUpsertAlarm={handleUpsertAlarm}
              onDeleteAlarm={handleDeleteAlarm}
              onResetAlarms={handleResetAlarms}
            />
          )}
          {tab === 'workbench' && (
            <WorkbenchView
              messages={messages}
              evidence={evidence}
              hypotheses={hypotheses}
              agentStatus={agentStatus}
              pendingQuestion={pendingQuestion}
              diagnosticFacts={diagnosticFacts}
              approvalMode={approvalMode}
              onSetApprovalMode={handleSetApprovalMode}
              pendingApprovals={pendingApprovals}
              approvalHistory={approvalHistory}
              openExposures={openExposures}
              onCloseExposure={(exposureId) => {
                if (!demoMode && wsStatus === 'connected') {
                  ipcRef.current.send('close_exposure', { exposure_id: exposureId });
                } else {
                  setOpenExposures((prev) => prev.filter((e) => e.exposure_id !== exposureId));
                }
              }}
              onApprovalDecision={handleApprovalDecision}
              onSendMessage={handleSendMessage}
              onStartDiagnostic={handleStartDiagnostic}
              onStop={() => {
                setPendingApprovals([]);
                if (!demoMode && wsStatus === 'connected') {
                  ipcRef.current.send('stop', {});
                } else {
                  setAgentStatus('idle');
                }
              }}
              onResume={(withChanges) =>
                ipcRef.current.send(withChanges ? 'resume_with_changes' : 'resume_without_changes', {})
              }
              onAnswerQuestion={handleAnswerQuestion}
            />
          )}
          {tab === 'insights' && (
            <AgentInsightsView
              activeThreadId={activeThreadId}
              compaction={compaction}
              evalResults={evalResults}
              agentMemories={agentMemories}
              langsmithActive={langsmithActive}
              feedbackAck={feedbackAck}
              onRefreshInsights={() => {
                if (!demoMode && wsStatus === 'connected') {
                  ipcRef.current.send('get_eval_results', { limit: 50 });
                  ipcRef.current.send('get_agent_memory', { limit: 100 });
                  if (activeThreadId) {
                    ipcRef.current.send('get_compaction', { thread_id: activeThreadId });
                  }
                }
              }}
              onCompactNow={() => {
                if (!demoMode && wsStatus === 'connected') {
                  ipcRef.current.send('compact_memory', { thread_id: activeThreadId || undefined });
                } else {
                  setCompaction((prev) => ({
                    ...(prev || {}),
                    compacted_through_turn: ((prev && prev.compacted_through_turn) || 0) + 2,
                    estimated_tokens_saved: ((prev && prev.estimated_tokens_saved) || 0) + 180,
                    compaction_source: 'deterministic_fallback',
                  }));
                }
              }}
              onRunJudge={(tid) => {
                if (!demoMode && wsStatus === 'connected') {
                  ipcRef.current.send('run_judge_eval', { thread_id: tid });
                }
              }}
              onDeleteMemory={(memoryId) => {
                if (!demoMode && wsStatus === 'connected') {
                  ipcRef.current.send('delete_agent_memory', { memory_id: memoryId });
                } else {
                  setAgentMemories((prev) => prev.filter((m) => m.memory_id !== memoryId));
                }
              }}
              onSubmitFeedback={(tid, score, comment, traceId) => {
                if (!demoMode && wsStatus === 'connected') {
                  ipcRef.current.send('submit_user_feedback', {
                    thread_id: tid,
                    score,
                    comment,
                    trace_id: traceId || undefined,
                  });
                } else {
                  setEvalResults((prev) => [
                    {
                      eval_id: `${tid}:user_feedback`,
                      thread_id: tid,
                      trace_id: traceId || null,
                      evaluator: 'user_feedback',
                      score,
                      passed: score >= 0.5,
                      comment: comment || (score >= 0.5 ? 'Helpful' : 'Needs work'),
                    },
                    ...prev.filter((r) => r.eval_id !== `${tid}:user_feedback`),
                  ]);
                  setFeedbackAck(true);
                  setTimeout(() => setFeedbackAck(false), 2500);
                }
              }}
            />
          )}
          {tab === 'sessions' && (
            <SessionsView
              sessions={sessions}
              onLoad={(tid) => {
                if (!demoMode) ipcRef.current.send('load_session', { thread_id: tid });
                setTab('workbench');
              }}
              onDelete={(tid) => {
                if (!demoMode) ipcRef.current.send('delete_session', { thread_id: tid });
                else setSessions((prev) => prev.filter((s) => s.thread_id !== tid));
              }}
              onRefresh={() => {
                if (!demoMode) ipcRef.current.send('list_sessions', {});
              }}
            />
          )}
          {tab === 'settings' && (
            <SettingsView
              theme={theme}
              onSetTheme={handleSetTheme}
              approvalMode={approvalMode}
              onSetApprovalMode={handleSetApprovalMode}
              wsStatus={wsStatus}
              demoMode={demoMode}
              onToggleDemo={() => setDemoMode((d) => !d)}
              onConnect={handleConnect}
              onDisconnect={handleDisconnect}
              settings={settings}
            />
          )}
        </main>
      </div>
    </div>
  );
}
