import { useState, useEffect, useCallback, useMemo } from 'react'
import ReactECharts from 'echarts-for-react'
import {
  ShieldCheck,
  Activity,
  ShieldAlert,
  AlertTriangle,
  BrainCircuit,
  Radar,
  Bell,
  Clock,
  ChevronRight,
  Network,
  Flame,
  Gauge,
  Workflow,
  SearchCheck,
  ArrowUpRight,
  CheckCircle2,
  ServerCrash,
} from 'lucide-react'
import { base, TIER_COLORS } from '../utils/echarts'
import {
  getIdsStatus,
  getIdsStatistics,
  getIdsAlerts,
  getSecurityPostureOverview,
  getSecOpsOverview,
  getSecOpsAlerts,
  getSecOpsNotifications,
  getNetworkStatus,
} from '../api/client'

const MODEL_COLORS = {
  RandomForest: '#00d4ff',
  XGBoost: '#10b981',
  LogisticRegression: '#a855f7',
  Ensemble: '#f97316',
}

const SEV_COLOR = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#f59e0b',
  Low: '#10b981',
}

export default function Overview({
  data,
  platformData,
  loading,
  error,
  backendStatus,
  onRetry,
  onNavigate,
}) {
  const [opsState, setOpsState] = useState({
    idsStatus: null,
    idsStats: null,
    idsAlerts: [],
    posture: null,
    secops: null,
    secopsAlerts: [],
    unreadNotifications: null,
    netStatus: null,
    lastUpdated: null,
  })
  const [selectedNode, setSelectedNode] = useState(null)

  const loadLiveOps = useCallback(async () => {
    if (backendStatus !== 'online') return
    const settled = await Promise.allSettled([
      getIdsStatus(),
      getIdsStatistics(),
      getIdsAlerts({ page: 1, perPage: 5 }),
      getSecurityPostureOverview(),
      getSecOpsOverview(),
      getSecOpsAlerts({ page: 1, per_page: 5 }),
      getSecOpsNotifications(),
      getNetworkStatus(),
    ])
    const val = (i) => (settled[i].status === 'fulfilled' ? settled[i].value : null)
    const notifData = val(6)
    const unread =
      notifData?.unread_count ??
      (Array.isArray(notifData?.notifications)
        ? notifData.notifications.filter((n) => !n.is_read).length
        : null)

    setOpsState({
      idsStatus: val(0),
      idsStats: val(1),
      idsAlerts: val(2)?.alerts || [],
      posture: val(3),
      secops: val(4),
      secopsAlerts: val(5)?.alerts || [],
      unreadNotifications: unread,
      netStatus: val(7),
      lastUpdated: new Date(),
    })
  }, [backendStatus])

  useEffect(() => {
    loadLiveOps()
  }, [loadLiveOps])

  const kpis = data?.kpis || {}
  const overview = data?.overview || {}
  const rawTiers = overview.riskTierCounts
  const tierCounts = Array.isArray(rawTiers)
    ? rawTiers.reduce((acc, item) => ({ ...acc, [item.tier]: item.count ?? 0 }), {})
    : (rawTiers || {})
  const totalSessions = kpis.totalSessions || 0
  const attackSessions = kpis.attackSessions || 0
  const normalSessions = Math.max(0, totalSessions - attackSessions)
  const attackPct = totalSessions ? ((attackSessions / totalSessions) * 100).toFixed(1) : '0.0'
  const normalPct = totalSessions ? ((normalSessions / totalSessions) * 100).toFixed(1) : '0.0'

  const mlModels = platformData?.mlModels?.models || {}
  const modelNames = Object.keys(mlModels)
  const anomalySummary = platformData?.anomaly?.summary || {}
  const topAnomalies = platformData?.anomaly?.topAnomalies || []

  const riskScore = Number(kpis.avgRiskScore ?? 0)
  const riskColor =
    riskScore >= 75 ? '#ef4444' : riskScore >= 50 ? '#f97316' : riskScore >= 25 ? '#f59e0b' : '#10b981'
  const riskLabel =
    riskScore >= 75 ? 'CRITICAL' : riskScore >= 50 ? 'ELEVATED' : riskScore >= 25 ? 'MODERATE' : 'LOW'

  const gaugeOpt = useMemo(
    () =>
      base({
        series: [
          {
            type: 'gauge',
            startAngle: 200,
            endAngle: -20,
            min: 0,
            max: 100,
            splitNumber: 4,
            radius: '92%',
            center: ['50%', '62%'],
            progress: { show: true, width: 14, roundCap: true, itemStyle: { color: riskColor } },
            pointer: { show: true, length: '56%', width: 4, itemStyle: { color: '#f8fafc' } },
            axisLine: { roundCap: true, lineStyle: { width: 14, color: [[1, 'rgba(148,163,184,0.14)']] } },
            axisTick: { show: false },
            splitLine: { length: 8, lineStyle: { color: 'rgba(148,163,184,0.28)', width: 1.5 } },
            axisLabel: { distance: 18, color: '#64748b', fontSize: 10 },
            detail: {
              valueAnimation: true,
              offsetCenter: [0, '24%'],
              fontSize: 28,
              fontWeight: 700,
              fontFamily: "'JetBrains Mono', monospace",
              color: '#f8fafc',
              formatter: '{value}',
            },
            data: [{ value: riskScore }],
          },
        ],
      }),
    [riskScore, riskColor]
  )

  // Merge real IDS & SecOps alerts into unified timeline sorted by timestamp desc
  const timelineEvents = useMemo(() => {
    const items = []
    for (const a of opsState.idsAlerts || []) {
      items.push({
        id: `ids-${a.id}`,
        ts: a.timestamp || a.created_at || '',
        severity: a.severity || 'Medium',
        category: a.attack_category || a.rule_name || 'IDS Alert',
        description: a.description || a.rule_id || 'Intrusion signature triggered',
        source: a.source_ip ? `Source IP ${a.source_ip}` : 'IDS Engine',
        targetPage: 'ids',
      })
    }
    for (const a of opsState.secopsAlerts || []) {
      items.push({
        id: `secops-${a.id}`,
        ts: a.created_at || a.timestamp || '',
        severity: a.severity || 'Medium',
        category: a.source_module ? `SecOps · ${a.source_module}` : 'SecOps Alert',
        description: a.title || a.summary || 'Correlated security alert',
        source: a.status ? `Status: ${a.status}` : 'SecOps Engine',
        targetPage: 'secops',
      })
    }
    return items
      .sort((a, b) => String(b.ts).localeCompare(String(a.ts)))
      .slice(0, 6)
  }, [opsState.idsAlerts, opsState.secopsAlerts])

  if (loading) {
    return (
      <div className="page-shell">
        <div className="cmd-hero">
          <div className="cmd-hero-left">
            <div className="cmd-brand-row"><ShieldCheck size={15} /> SENTINELX · INTELLIGENT CYBER DEFENSE PLATFORM</div>
            <h1 className="cmd-title">SECURITY OPERATIONS COMMAND CENTRE</h1>
            <p className="cmd-sub">Synchronizing security telemetry and intelligence modules...</p>
          </div>
        </div>
      </div>
    )
  }

  if (error || !data) {
    return (
      <div className="page-shell">
        <div className="cmd-hero">
          <div className="cmd-hero-left">
            <div className="cmd-brand-row"><ShieldCheck size={15} /> SENTINELX · INTELLIGENT CYBER DEFENSE PLATFORM</div>
            <h1 className="cmd-title">SECURITY OPERATIONS COMMAND CENTRE</h1>
            <p className="cmd-sub">Backend API connection required to load telemetry</p>
          </div>
          <div className="cmd-status-strip">
            <span className="cmd-pill crit"><ServerCrash size={14} /> API OFFLINE</span>
            {onRetry && (
              <button type="button" className="cmd-pill btn" onClick={onRetry}>
                Retry Connection
              </button>
            )}
          </div>
        </div>
      </div>
    )
  }

  const protos = (overview.protocolStats || []).map((p) => {
    const rawRate = p.attackRate ?? p.rate ?? (p.total ? (p.attacks / p.total) * 100 : 0)
    const numRate = Number(rawRate) || 0
    return {
      ...p,
      attackRate: numRate.toFixed(1),
      attackRateNum: numRate,
    }
  })
  const tiers = ['Critical', 'High', 'Medium', 'Low'].map((t) => {
    const count = tierCounts[t] ?? 0
    const pct = totalSessions ? ((count / totalSessions) * 100).toFixed(1) : '0.0'
    return { tier: t, count, pct, color: TIER_COLORS[t] || '#38bdf8' }
  })

  const idsRunning = opsState.idsStatus?.running || opsState.idsStatus?.enabled || backendStatus === 'online'
  const netRunning = opsState.netStatus?.running

  return (
    <div className="page-shell">
      {/* ── SECTION 1: COMMAND CENTRE HERO HEADER ────────────────────────── */}
      <section className="cmd-hero">
        <img
          src="/images/modules/overview.jpg"
          alt="Security Operations Command Centre"
          className="cmd-hero-bg-img"
        />
        <svg className="cmd-hero-net" viewBox="0 0 1200 180" preserveAspectRatio="none" aria-hidden="true">
          <g stroke="rgba(56,189,248,0.22)" strokeWidth="1">
            <line x1="780" y1="35" x2="920" y2="82" />
            <line x1="920" y1="82" x2="1060" y2="42" />
            <line x1="920" y1="82" x2="1010" y2="142" />
            <line x1="1060" y1="42" x2="1150" y2="110" />
            <line x1="1010" y1="142" x2="1150" y2="110" />
          </g>
          <g fill="#00d4ff">
            <circle cx="780" cy="35" r="3" className="cmd-node-pulse" />
            <circle cx="920" cy="82" r="4.5" className="cmd-node-pulse" style={{ animationDelay: '0.6s' }} />
            <circle cx="1060" cy="42" r="3.5" className="cmd-node-pulse" style={{ animationDelay: '1.1s' }} />
            <circle cx="1010" cy="142" r="3.5" className="cmd-node-pulse" style={{ animationDelay: '1.7s' }} />
            <circle cx="1150" cy="110" r="4" className="cmd-node-pulse" style={{ animationDelay: '2.2s' }} />
          </g>
        </svg>

        <div className="cmd-hero-left">
          <div className="cmd-brand-row">
            <ShieldCheck size={15} />
            <span>SentinelX — Intelligent Cyber Defense Platform</span>
          </div>
          <h1 className="cmd-title">SECURITY OPERATIONS COMMAND CENTRE</h1>
          <p className="cmd-sub">AI-powered network threat detection and security intelligence</p>
        </div>

        <div className="cmd-status-strip">
          <span className={`cmd-pill ${backendStatus === 'online' ? 'ok' : 'crit'}`}>
            <Activity size={13} />
            {netRunning ? 'Network Monitor: Active' : backendStatus === 'online' ? 'Telemetry: Connected' : 'Telemetry: Offline'}
          </span>
          <span className={`cmd-pill ${idsRunning ? 'ok' : 'warn'}`}>
            <Flame size={13} />
            IDS Engine: {opsState.idsStatus ? (idsRunning ? 'Active' : 'Idle') : 'Unavailable'}
          </span>
          <button
            type="button"
            className="cmd-pill btn"
            onClick={() => onNavigate?.('secops')}
            title="Open SecOps Notifications"
          >
            <Bell size={13} />
            {opsState.unreadNotifications != null
              ? `${opsState.unreadNotifications} Unread Alerts`
              : 'Notifications'}
          </button>
          <span className="cmd-pill" style={{ color: '#94a3b8' }}>
            <Clock size={13} />
            {opsState.lastUpdated ? opsState.lastUpdated.toLocaleTimeString() : 'Live Snapshot'}
          </span>
        </div>
      </section>

      {/* ── SECTION 2: OVERALL SECURITY SITUATION ────────────────────────── */}
      <section className="situation-grid">
        <div className="risk-meter-card">
          <div style={{ width: '100%', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 12, fontWeight: 700, letterSpacing: '0.06em', color: '#94a3b8', textTransform: 'uppercase' }}>
              Composite Risk Index
            </span>
            <span className="badge" style={{ background: `${riskColor}20`, color: riskColor, border: `1px solid ${riskColor}44` }}>
              {riskLabel}
            </span>
          </div>
          <div style={{ width: '100%', height: 185 }}>
            <ReactECharts option={gaugeOpt} style={{ height: '100%' }} />
          </div>
          <div style={{ fontSize: 12, color: '#94a3b8', textAlign: 'center' }}>
            Average composite risk across {totalSessions.toLocaleString()} evaluated sessions
          </div>
        </div>

        <div className="situation-panels">
          <div className="intel-tile">
            <div className="intel-tile-head">
              <span>Total Network Sessions</span>
              <Activity size={15} color="#00d4ff" />
            </div>
            <div className="intel-tile-val">{totalSessions.toLocaleString()}</div>
            <div className="intel-tile-desc">Monitored dataset &amp; inspection records</div>
          </div>

          <div className="intel-tile">
            <div className="intel-tile-head">
              <span>Attacks Detected</span>
              <ShieldAlert size={15} color="#ef4444" />
            </div>
            <div className="intel-tile-val" style={{ color: '#f87171' }}>{attackSessions.toLocaleString()}</div>
            <div className="intel-tile-desc">{attackPct}% of evaluated network sessions flagged</div>
          </div>

          <div className="intel-tile">
            <div className="intel-tile-head">
              <span>High / Critical Exposure</span>
              <AlertTriangle size={15} color="#f97316" />
            </div>
            <div className="intel-tile-val" style={{ color: '#fb923c' }}>{kpis.highCriticalPct}%</div>
            <div className="intel-tile-desc">
              {((tierCounts.Critical ?? 0) + (tierCounts.High ?? 0)).toLocaleString()} sessions requiring priority triage
            </div>
          </div>

          <div className="intel-tile">
            <div className="intel-tile-head">
              <span>Best Performing ML Model</span>
              <BrainCircuit size={15} color="#10b981" />
            </div>
            <div className="intel-tile-val" style={{ color: '#34d399', fontSize: 20 }}>
              {kpis.bestModel || 'N/A'}
            </div>
            <div className="intel-tile-desc">Held-out test ROC AUC: {kpis.bestModelAuc ?? '—'}</div>
          </div>
        </div>
      </section>

      {/* ── SECTION 3 & SECTION 6: THREAT INTEL CENTER + RISK DISTRIBUTION ── */}
      <section className="grid-2">
        <div className="panel">
          <div className="soc-sec-head">
            <div>
              <div className="soc-sec-title"><ShieldAlert size={16} color="#00d4ff" /> Threat Intelligence Center</div>
              <div className="soc-sec-sub">Session classification split &amp; protocol threat categories (click to inspect)</div>
            </div>
            <button type="button" className="soc-link-btn" onClick={() => onNavigate?.('sessions', { clearFilter: true })}>
              Session Inspector <ChevronRight size={14} />
            </button>
          </div>

          <div style={{ marginBottom: 16 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 6 }}>
              <span style={{ color: '#34d399', fontWeight: 600 }}>Normal: {normalSessions.toLocaleString()} ({normalPct}%)</span>
              <span style={{ color: '#f87171', fontWeight: 600 }}>Malicious: {attackSessions.toLocaleString()} ({attackPct}%)</span>
            </div>
            <div className="split-strip">
              <div style={{ width: `${normalPct}%`, background: '#10b981' }} />
              <div style={{ width: `${attackPct}%`, background: '#ef4444' }} />
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 14 }}>
            <button
              type="button"
              className="sev-bar-row"
              onClick={() => onNavigate?.('sessions', { sessionFilter: { tier: 'Critical' } })}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', width: '100%' }}>
                <span style={{ fontSize: 11.5, color: '#94a3b8', fontWeight: 600 }}>CRITICAL SESSIONS</span>
                <ArrowUpRight size={14} color="#ef4444" />
              </div>
              <span className="mono" style={{ fontSize: 20, fontWeight: 700, color: '#f87171' }}>
                {(tierCounts.Critical ?? 0).toLocaleString()}
              </span>
            </button>

            <button
              type="button"
              className="sev-bar-row"
              onClick={() => onNavigate?.('sessions', { sessionFilter: { tier: 'High' } })}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', width: '100%' }}>
                <span style={{ fontSize: 11.5, color: '#94a3b8', fontWeight: 600 }}>HIGH-RISK SESSIONS</span>
                <ArrowUpRight size={14} color="#f97316" />
              </div>
              <span className="mono" style={{ fontSize: 20, fontWeight: 700, color: '#fb923c' }}>
                {(tierCounts.High ?? 0).toLocaleString()}
              </span>
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ fontSize: 11, fontWeight: 700, color: '#64748b', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
              Protocol Threat Categories
            </div>
            {protos.map((p) => (
              <button
                key={p.protocol}
                type="button"
                className="sev-bar-row"
                onClick={() => onNavigate?.('sessions', { sessionFilter: { proto: p.protocol, attack: 'Attack' } })}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%' }}>
                  <span style={{ fontWeight: 600, color: '#f1f5f9' }}>{p.protocol} Traffic</span>
                  <span className="mono" style={{ fontSize: 12, color: '#94a3b8' }}>
                    {p.attacks?.toLocaleString()} attacks / {p.total?.toLocaleString()} ({p.attackRate}%)
                  </span>
                </div>
              </button>
            ))}
          </div>
        </div>

        {/* ── SECTION 6: INTERACTIVE THREAT RISK DISTRIBUTION ──────────────── */}
        <div className="panel">
          <div className="soc-sec-head">
            <div>
              <div className="soc-sec-title"><Gauge size={16} color="#f97316" /> Threat Risk Distribution</div>
              <div className="soc-sec-sub">Click any risk tier to open filtered Session Inspector</div>
            </div>
            <span className="mono" style={{ fontSize: 12, color: '#94a3b8' }}>
              {totalSessions.toLocaleString()} total
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {tiers.map((item) => (
              <button
                key={item.tier}
                type="button"
                className="sev-bar-row"
                onClick={() => onNavigate?.('sessions', { sessionFilter: { tier: item.tier } })}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%' }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontWeight: 600, color: '#f1f5f9' }}>
                    <span style={{ width: 8, height: 8, borderRadius: '50%', background: item.color }} />
                    {item.tier} Risk
                  </span>
                  <span className="mono" style={{ fontSize: 12.5, color: '#cbd5e1' }}>
                    {item.count.toLocaleString()} ({item.pct}%)
                  </span>
                </div>
                <div className="sev-bar-track">
                  <div className="sev-bar-fill" style={{ width: `${item.pct}%`, background: item.color }} />
                </div>
              </button>
            ))}
          </div>

          <div style={{ marginTop: 14, padding: '10px 12px', borderRadius: 8, background: 'rgba(15,23,42,0.7)', border: '1px solid var(--border)', fontSize: 12, color: '#94a3b8' }}>
            Unencrypted sessions: <strong style={{ color: '#fbbf24' }}>{kpis.noEncryptionPct}%</strong> —{' '}
            <button
              type="button"
              onClick={() => onNavigate?.('risk')}
              style={{ background: 'none', border: 'none', color: '#00d4ff', cursor: 'pointer', fontWeight: 600 }}
            >
              Inspect Risk Factors →
            </button>
          </div>
        </div>
      </section>

      {/* ── SECTION 4 & SECTION 5: NETWORK VISUALIZATION + ACTIVITY TIMELINE ─ */}
      <section className="grid-2">
        <div className="panel">
          <div className="soc-sec-head">
            <div>
              <div className="soc-sec-title"><Network size={16} color="#00d4ff" /> Session Relationship Topology</div>
              <div className="soc-sec-sub">Protocol-to-Risk correlation from evaluated session dataset (click any node)</div>
            </div>
          </div>

          <svg viewBox="0 0 640 245" style={{ width: '100%', height: 220, background: 'rgba(6,9,19,0.55)', borderRadius: 10, border: '1px solid var(--border)' }}>
            {/* Links: Core -> Protocols */}
            {protos.map((p, idx) => {
              const py = 52 + idx * 70
              const isHot = p.attackRateNum >= 50
              return (
                <g key={`link-${p.protocol}`}>
                  <line x1="95" y1="122" x2="295" y2={py} stroke={isHot ? 'rgba(239,68,68,0.55)' : 'rgba(56,189,248,0.45)'} strokeWidth="2" />
                  <line x1="295" y1={py} x2="515" y2="52" stroke="rgba(239,68,68,0.28)" strokeDasharray="4 3" />
                  <line x1="295" y1={py} x2="515" y2="122" stroke="rgba(249,115,22,0.28)" strokeDasharray="4 3" />
                  <line x1="295" y1={py} x2="515" y2="192" stroke="rgba(16,185,129,0.28)" />
                </g>
              )
            })}

            {/* Core Hub */}
            <g style={{ cursor: 'pointer' }} onClick={() => setSelectedNode({ title: 'Evaluated Session Dataset', detail: `${totalSessions.toLocaleString()} sessions · ${attackSessions.toLocaleString()} attacks (${attackPct}%)` })}>
              <circle cx="95" cy="122" r="28" fill="#082f49" stroke="#00d4ff" strokeWidth="2.2" />
              <text x="95" y="119" textAnchor="middle" fill="#f8fafc" fontSize="11" fontWeight="700">SOC</text>
              <text x="95" y="133" textAnchor="middle" fill="#38bdf8" fontSize="9.5">{totalSessions.toLocaleString()}</text>
            </g>

            {/* Protocol Nodes */}
            {protos.map((p, idx) => {
              const py = 52 + idx * 70
              const color = p.attackRateNum >= 50 ? '#ef4444' : '#38bdf8'
              return (
                <g
                  key={`node-${p.protocol}`}
                  style={{ cursor: 'pointer' }}
                  onClick={() => setSelectedNode({
                    title: `${p.protocol} Protocol Cluster`,
                    detail: `${p.total?.toLocaleString()} sessions · ${p.attacks?.toLocaleString()} flagged (${p.attackRate}% attack rate)`,
                    filter: { proto: p.protocol },
                  })}
                >
                  <rect x="242" y={py - 20} width="106" height="40" rx="8" fill="#0f172a" stroke={color} strokeWidth="1.8" />
                  <text x="295" y={py - 2} textAnchor="middle" fill="#f8fafc" fontSize="11.5" fontWeight="700">{p.protocol}</text>
                  <text x="295" y={py + 12} textAnchor="middle" fill={color} fontSize="10">{p.attackRate}% attack</text>
                </g>
              )
            })}

            {/* Risk Endpoint Nodes */}
            {[
              { label: 'Critical', count: tierCounts.Critical ?? 0, y: 52, color: '#ef4444' },
              { label: 'High / Med', count: (tierCounts.High ?? 0) + (tierCounts.Medium ?? 0), y: 122, color: '#f97316' },
              { label: 'Low Risk', count: tierCounts.Low ?? 0, y: 192, color: '#10b981' },
            ].map((ep) => (
              <g
                key={ep.label}
                style={{ cursor: 'pointer' }}
                onClick={() => setSelectedNode({
                  title: `${ep.label} Classification`,
                  detail: `${ep.count.toLocaleString()} sessions in this severity segment`,
                  filter: ep.label === 'Critical' ? { tier: 'Critical' } : ep.label === 'Low Risk' ? { tier: 'Low' } : { tier: 'High' },
                })}
              >
                <rect x="462" y={ep.y - 18} width="128" height="36" rx="8" fill="#0b1322" stroke={ep.color} strokeWidth="1.6" />
                <text x="526" y={ep.y - 1} textAnchor="middle" fill="#f8fafc" fontSize="11" fontWeight="600">{ep.label}</text>
                <text x="526" y={ep.y + 12} textAnchor="middle" fill={ep.color} fontSize="10">{ep.count.toLocaleString()} sessions</text>
              </g>
            ))}
          </svg>

          {selectedNode && (
            <div style={{ marginTop: 10, padding: '10px 12px', borderRadius: 8, background: 'rgba(0,212,255,0.08)', border: '1px solid rgba(56,189,248,0.28)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
              <div>
                <div style={{ fontSize: 12.5, fontWeight: 700, color: '#f8fafc' }}>{selectedNode.title}</div>
                <div style={{ fontSize: 12, color: '#94a3b8' }}>{selectedNode.detail}</div>
              </div>
              {selectedNode.filter && (
                <button
                  type="button"
                  className="soc-link-btn"
                  onClick={() => onNavigate?.('sessions', { sessionFilter: selectedNode.filter })}
                >
                  Inspect <ChevronRight size={13} />
                </button>
              )}
            </div>
          )}
        </div>

        {/* ── SECTION 5: SECURITY ACTIVITY TIMELINE ───────────────────────── */}
        <div className="panel">
          <div className="soc-sec-head">
            <div>
              <div className="soc-sec-title"><Clock size={16} color="#a855f7" /> Security Activity Timeline</div>
              <div className="soc-sec-sub">Live IDS alerts &amp; SecOps findings with real timestamps</div>
            </div>
            <button type="button" className="soc-link-btn" onClick={() => onNavigate?.('ids')}>
              IDS Queue <ChevronRight size={14} />
            </button>
          </div>

          {timelineEvents.length === 0 ? (
            <div style={{ padding: '36px 20px', textAlign: 'center', border: '1px dashed var(--border)', borderRadius: 10, color: '#64748b' }}>
              <CheckCircle2 size={24} style={{ marginBottom: 8, opacity: 0.7 }} />
              <div style={{ fontWeight: 600, color: '#94a3b8', marginBottom: 4 }}>No Timestamped Security Events Recorded</div>
              <div style={{ fontSize: 12 }}>
                {backendStatus === 'online'
                  ? 'IDS and SecOps queues currently have no active timestamped alerts.'
                  : 'Connect the FastAPI backend to load live IDS and SecOps event timestamps.'}
              </div>
            </div>
          ) : (
            <div className="timeline-list">
              {timelineEvents.map((ev) => {
                const c = SEV_COLOR[ev.severity] || '#38bdf8'
                return (
                  <div key={ev.id} className="timeline-item">
                    <span className="timeline-dot" style={{ background: c }} />
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span className="badge" style={{ background: `${c}20`, color: c }}>{ev.severity}</span>
                        <span style={{ fontSize: 12.5, fontWeight: 600, color: '#f1f5f9' }}>{ev.category}</span>
                        <span className="mono" style={{ fontSize: 11, color: '#64748b' }}>{ev.ts}</span>
                      </div>
                      <div style={{ fontSize: 12, color: '#94a3b8', marginTop: 3 }}>{ev.description}</div>
                      <div style={{ fontSize: 11, color: '#64748b', marginTop: 2 }}>{ev.source}</div>
                    </div>
                    <button
                      type="button"
                      className="soc-link-btn"
                      onClick={() => onNavigate?.(ev.targetPage)}
                    >
                      Investigate
                    </button>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </section>

      {/* ── SECTION 7 & SECTION 8: AI/ML INTELLIGENCE + ANOMALY INTELLIGENCE ─ */}
      <section className="grid-2">
        <div className="panel">
          <div className="soc-sec-head">
            <div>
              <div className="soc-sec-title"><BrainCircuit size={16} color="#10b981" /> AI &amp; ML Intelligence</div>
              <div className="soc-sec-sub">Dataset-trained supervised pipeline (held-out evaluation, not live packet sniffing)</div>
            </div>
            <button type="button" className="soc-link-btn" onClick={() => onNavigate?.('models')}>
              ML Laboratory <ChevronRight size={14} />
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
            {modelNames.map((name) => {
              const m = mlModels[name]
              const c = MODEL_COLORS[name] || '#38bdf8'
              const isBest = name === kpis.bestModel
              const aucPct = Math.round((m.roc_auc || 0) * 100)
              return (
                <div key={name} style={{ padding: '9px 12px', borderRadius: 8, border: '1px solid var(--border)', background: 'rgba(10,16,31,0.65)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 5 }}>
                    <span style={{ fontWeight: 600, color: '#f1f5f9', fontSize: 13 }}>
                      {name} {isBest && <span className="badge badge-green" style={{ marginLeft: 6 }}>BEST</span>}
                    </span>
                    <span className="mono" style={{ fontSize: 12, color: c }}>
                      AUC {m.roc_auc} · F1 {m.f1_attack} · Acc {m.accuracy}
                    </span>
                  </div>
                  <div className="sev-bar-track">
                    <div className="sev-bar-fill" style={{ width: `${aucPct}%`, background: c }} />
                  </div>
                </div>
              )
            })}
          </div>
        </div>

        <div className="panel">
          <div className="soc-sec-head">
            <div>
              <div className="soc-sec-title"><Radar size={16} color="#f59e0b" /> Anomaly Intelligence</div>
              <div className="soc-sec-sub">Unsupervised Isolation Forest &amp; Local Outlier Factor consensus</div>
            </div>
            <button type="button" className="soc-link-btn" onClick={() => onNavigate?.('anomaly')}>
              Anomaly Centre <ChevronRight size={14} />
            </button>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8, marginBottom: 12 }}>
            <div className="intel-tile" style={{ padding: '10px 12px' }}>
              <span style={{ fontSize: 11, color: '#94a3b8' }}>Isolation Forest</span>
              <span className="mono" style={{ fontSize: 18, fontWeight: 700, color: '#38bdf8' }}>
                {anomalySummary.isoAnomalies?.toLocaleString() ?? 'N/A'}
              </span>
            </div>
            <div className="intel-tile" style={{ padding: '10px 12px' }}>
              <span style={{ fontSize: 11, color: '#94a3b8' }}>LOF Outliers</span>
              <span className="mono" style={{ fontSize: 18, fontWeight: 700, color: '#a855f7' }}>
                {anomalySummary.lofAnomalies?.toLocaleString() ?? 'N/A'}
              </span>
            </div>
            <div className="intel-tile" style={{ padding: '10px 12px' }}>
              <span style={{ fontSize: 11, color: '#94a3b8' }}>Consensus</span>
              <span className="mono" style={{ fontSize: 18, fontWeight: 700, color: '#ef4444' }}>
                {anomalySummary.consensusAnomalies?.toLocaleString() ?? 'N/A'}
              </span>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {topAnomalies.slice(0, 4).map((row, i) => (
              <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '7px 10px', borderRadius: 7, background: 'rgba(10,16,31,0.65)', border: '1px solid var(--border)', fontSize: 12 }}>
                <span className="mono" style={{ color: '#e2e8f0' }}>{row.session_id}</span>
                <span style={{ color: '#94a3b8' }}>{row.protocol_type} · Risk {(+row.risk_score).toFixed(1)}</span>
                <span className={`badge ${row.attack_detected ? 'badge-red' : 'badge-amber'}`}>
                  {row.attack_detected ? 'Attack' : 'Outlier'}
                </span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── SECTION 9: SECURITY OPERATIONS SUMMARY ───────────────────────── */}
      <section className="panel">
        <div className="soc-sec-head">
          <div>
            <div className="soc-sec-title"><Workflow size={16} color="#00d4ff" /> Security Operations Summary</div>
            <div className="soc-sec-sub">Cross-module operational posture across IDS, Posture, SecOps &amp; ML Detection</div>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 12 }}>
          <div className="intel-tile">
            <div className="intel-tile-head"><span>IDS Total Alerts</span><Flame size={14} color="#ef4444" /></div>
            <div className="intel-tile-val">{opsState.idsStats?.total_alerts ?? 'Not Available'}</div>
            <div className="intel-tile-desc">
              Open: {opsState.idsStats?.open_alerts ?? 'N/A'} · Critical/High: {opsState.idsStats ? (opsState.idsStats.critical_alerts ?? 0) + (opsState.idsStats.high_alerts ?? 0) : 'N/A'}
            </div>
          </div>

          <div className="intel-tile">
            <div className="intel-tile-head"><span>SecOps Alert Queue</span><Workflow size={14} color="#00d4ff" /></div>
            <div className="intel-tile-val">{opsState.secops?.total_alerts ?? 'Not Available'}</div>
            <div className="intel-tile-desc">
              Open: {opsState.secops?.open_alerts ?? 'N/A'} · Resolved: {opsState.secops?.resolved_alerts ?? 'N/A'}
            </div>
          </div>

          <div className="intel-tile">
            <div className="intel-tile-head"><span>Security Posture</span><Gauge size={14} color="#10b981" /></div>
            <div className="intel-tile-val" style={{ color: '#34d399' }}>
              {opsState.posture?.overall_score != null ? `${opsState.posture.overall_score}/100` : 'Not Available'}
            </div>
            <div className="intel-tile-desc">
              Rating: {opsState.posture?.rating ?? 'No Data'}
            </div>
          </div>

          <div className="intel-tile">
            <div className="intel-tile-head"><span>ML Threat Detection</span><BrainCircuit size={14} color="#a855f7" /></div>
            <div className="intel-tile-val">{kpis.bestModelAuc ?? 'No Data'}</div>
            <div className="intel-tile-desc">Best AUC ({kpis.bestModel || 'Model'})</div>
          </div>
        </div>
      </section>

      {/* ── SECTION 10: WHAT NEEDS YOUR ATTENTION? ───────────────────────── */}
      <section className="panel">
        <div className="soc-sec-head">
          <div>
            <div className="soc-sec-title"><AlertTriangle size={16} color="#f59e0b" /> WHAT NEEDS YOUR ATTENTION?</div>
            <div className="soc-sec-sub">Recommended analyst investigation paths derived from current platform telemetry</div>
          </div>
        </div>

        <div className="attention-grid">
          <button
            type="button"
            className="attention-card"
            onClick={() => onNavigate?.('sessions', { sessionFilter: { tier: 'Critical' } })}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="badge badge-red">Priority 1</span>
              <SearchCheck size={16} color="#ef4444" />
            </div>
            <div style={{ fontWeight: 700, color: '#f8fafc', fontSize: 13.5 }}>Investigate Critical-Risk Sessions</div>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>
              {(tierCounts.Critical ?? 0).toLocaleString()} sessions scored Critical in Session Inspector.
            </div>
          </button>

          <button
            type="button"
            className="attention-card"
            onClick={() => onNavigate?.('anomaly')}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="badge badge-amber">Unsupervised</span>
              <Radar size={16} color="#f59e0b" />
            </div>
            <div style={{ fontWeight: 700, color: '#f8fafc', fontSize: 13.5 }}>Review Consensus Anomalies</div>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>
              {(anomalySummary.consensusAnomalies ?? 0).toLocaleString()} outliers flagged by both Isolation Forest &amp; LOF.
            </div>
          </button>

          <button
            type="button"
            className="attention-card"
            onClick={() => onNavigate?.('ids')}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="badge badge-red">Alert Queue</span>
              <Flame size={16} color="#f97316" />
            </div>
            <div style={{ fontWeight: 700, color: '#f8fafc', fontSize: 13.5 }}>Examine IDS Alerts &amp; Rules</div>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>
              {opsState.idsStats ? `${opsState.idsStats.open_alerts ?? 0} open IDS alerts awaiting triage.` : 'Inspect passive IDS rules and alert history.'}
            </div>
          </button>

          <button
            type="button"
            className="attention-card"
            onClick={() => onNavigate?.('posture')}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="badge badge-green">Governance</span>
              <Gauge size={16} color="#10b981" />
            </div>
            <div style={{ fontWeight: 700, color: '#f8fafc', fontSize: 13.5 }}>Review Security Posture Register</div>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>
              {opsState.posture?.overall_score != null ? `Current posture score: ${opsState.posture.overall_score}/100.` : 'Audit unified risk findings & posture snapshots.'}
            </div>
          </button>

          <button
            type="button"
            className="attention-card"
            onClick={() => onNavigate?.('models')}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="badge" style={{ background: 'rgba(0,212,255,0.12)', color: '#00d4ff' }}>ML Lab</span>
              <BrainCircuit size={16} color="#00d4ff" />
            </div>
            <div style={{ fontWeight: 700, color: '#f8fafc', fontSize: 13.5 }}>Inspect ML Model Performance</div>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>
              Compare {kpis.bestModel} (AUC {kpis.bestModelAuc}) against ensemble baselines.
            </div>
          </button>
        </div>
      </section>
    </div>
  )
}
