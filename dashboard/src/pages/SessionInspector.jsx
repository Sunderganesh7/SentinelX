import { useState, useEffect, useCallback } from 'react'
import ReactECharts from 'echarts-for-react'
import { SearchCheck } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import { base, baseTooltip, TIER_COLORS } from '../utils/echarts'
import { getSessions, getDatasetSessions } from '../api/client'

const TIERS = ['All', 'Low', 'Medium', 'High', 'Critical']
const PROTOS = ['All', 'TCP', 'UDP', 'ICMP']
const ATTACKS = ['All', 'Attack', 'Normal']

function SessionRadar({ session }) {
  const maxVals = { network_packet_size: 1285, login_attempts: 13, session_duration: 7200, ip_reputation_score: 1, failed_logins: 5, risk_score: 100 }
  const opt = base({
    tooltip: baseTooltip,
    radar: {
      indicator: [
        { name: 'Packet Size', max: 1 },
        { name: 'Login Attempts', max: 1 },
        { name: 'Session Duration', max: 1 },
        { name: 'IP Reputation', max: 1 },
        { name: 'Failed Logins', max: 1 },
        { name: 'Risk Score', max: 1 },
      ],
      center: ['50%', '50%'],
      radius: '65%',
      axisLine: { lineStyle: { color: 'rgba(0,212,255,0.15)' } },
      splitLine: { lineStyle: { color: 'rgba(0,212,255,0.08)' } },
      splitArea: { show: false },
      axisName: { color: '#8098b8', fontSize: 11 },
    },
    series: [{
      type: 'radar',
      data: [{
        name: session.session_id,
        value: [
          session.network_packet_size / maxVals.network_packet_size,
          session.login_attempts / maxVals.login_attempts,
          Math.min(session.session_duration / maxVals.session_duration, 1),
          session.ip_reputation_score / maxVals.ip_reputation_score,
          session.failed_logins / maxVals.failed_logins,
          session.risk_score / maxVals.risk_score,
        ],
        lineStyle: { color: TIER_COLORS[session.risk_tier] || '#00d4ff', width: 2 },
        itemStyle: { color: TIER_COLORS[session.risk_tier] || '#00d4ff' },
        areaStyle: { color: TIER_COLORS[session.risk_tier] || '#00d4ff', opacity: 0.12 },
      }],
    }],
  })
  return <ReactECharts option={opt} style={{ height: '100%' }} />
}

export default function SessionInspector({ activeDatasetId = 'sample', initialFilter, onHealthCheck, onOpenThreatIntel, onOpenAiAnalyst }) {
  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [tier, setTier] = useState(initialFilter?.tier || 'All')
  const [proto, setProto] = useState(initialFilter?.proto || 'All')
  const [attack, setAttack] = useState(initialFilter?.attack || 'All')
  const [selected, setSelected] = useState(null)
  const [page, setPage] = useState(1)
  const PER_PAGE = 15

  useEffect(() => {
    if (!initialFilter) return
    if (initialFilter.tier !== undefined) setTier(initialFilter.tier)
    if (initialFilter.proto !== undefined) setProto(initialFilter.proto)
    if (initialFilter.attack !== undefined) setAttack(initialFilter.attack)
    setPage(1)
  }, [initialFilter])

  const [items, setItems] = useState([])
  const [total, setTotal] = useState(0)
  const [totalPages, setTotalPages] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search), 250)
    return () => clearTimeout(t)
  }, [search])

  const loadSessions = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const params = {
        search: debouncedSearch,
        riskTier: tier,
        protocol: proto,
        attack,
        source: 'all',
        page,
        perPage: PER_PAGE,
      }
      const res =
        activeDatasetId && activeDatasetId !== 'sample'
          ? await getDatasetSessions(activeDatasetId, params)
          : await getSessions(params)
      setItems(res.items || [])
      setTotal(res.total || 0)
      setTotalPages(res.total_pages || 0)
    } catch (e) {
      setItems([])
      setTotal(0)
      setTotalPages(0)
      setError(e.message || 'Failed to load sessions from backend')
      if (onHealthCheck) onHealthCheck()
    } finally {
      setLoading(false)
    }
  }, [activeDatasetId, debouncedSearch, tier, proto, attack, page, onHealthCheck])

  useEffect(() => {
    setSelected(null)
    setPage(1)
  }, [activeDatasetId])

  useEffect(() => {
    loadSessions()
  }, [loadSessions])

  return (
    <div className="page-shell">
      <PageHeader
        moduleId="sessions"
        eyebrow="Network & Telemetry"
        title="Session Inspector"
        subtitle="Search, filter and profile individual network sessions"
        icon={SearchCheck}
        actions={
          <div className="page-stat-chips">
            <span className="chip" style={{ '--c': '#00d4ff' }}>{total.toLocaleString()} matching</span>
          </div>
        }
      />

      <div className="filter-bar">
        <div className="search-wrap">
          <span className="search-icon">⌕</span>
          <input
            className="search-input"
            placeholder="Search session ID..."
            value={search}
            onChange={e => { setSearch(e.target.value); setPage(1) }}
          />
        </div>
        {[['Risk Tier', TIERS, tier, v => { setTier(v); setPage(1) }],
          ['Protocol', PROTOS, proto, v => { setProto(v); setPage(1) }],
          ['Attack Status', ATTACKS, attack, v => { setAttack(v); setPage(1) }]
        ].map(([label, opts, val, setter]) => (
          <div key={label} className="filter-select-wrap">
            <label className="filter-label">{label}</label>
            <select className="filter-select" value={val} onChange={e => setter(e.target.value)}>
              {opts.map(o => <option key={o} value={o}>{o}</option>)}
            </select>
          </div>
        ))}
      </div>

      <div className={`inspector-layout ${selected ? 'has-detail' : ''}`}>
        <div className="table-section">
          {error ? (
            <div className="chart-card" style={{ padding: 36, textAlign: 'center' }}>
              <div style={{ color: '#ff4444', fontWeight: 600, marginBottom: 6 }}>
                ⚠ Failed to fetch sessions
              </div>
              <div style={{ color: '#8098b8', fontSize: 13, marginBottom: 14 }}>{error}</div>
              <button className="page-btn" onClick={loadSessions}>Retry</button>
            </div>
          ) : loading ? (
            <div className="chart-card" style={{ padding: 36, textAlign: 'center', color: '#8098b8' }}>
              Loading sessions...
            </div>
          ) : items.length === 0 ? (
            <div className="chart-card" style={{ padding: 36, textAlign: 'center', color: '#8098b8' }}>
              No sessions match the current filters.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Session ID</th>
                    <th>Risk Score</th>
                    <th>Risk Tier</th>
                    <th>Protocol</th>
                    <th>Encryption</th>
                    <th>IP Reputation</th>
                    <th>Failed Logins</th>
                    <th>Unusual Time</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((s) => (
                    <tr
                      key={s.session_id}
                      className={`clickable-row ${selected?.session_id === s.session_id ? 'row-selected' : ''}`}
                      onClick={() => setSelected(selected?.session_id === s.session_id ? null : s)}
                    >
                      <td className="mono">{s.session_id}</td>
                      <td>
                        <div className="risk-bar-wrap">
                          <div className="risk-bar-fill" style={{ width: `${s.risk_score}%`, background: TIER_COLORS[s.risk_tier] }} />
                          <span>{(+s.risk_score).toFixed(1)}</span>
                        </div>
                      </td>
                      <td><span className={`badge badge-tier-${s.risk_tier?.toLowerCase()}`}>{s.risk_tier}</span></td>
                      <td><span className="badge badge-gray">{s.protocol_type}</span></td>
                      <td>{s.encryption_used}</td>
                      <td className="mono">{(+s.ip_reputation_score).toFixed(3)}</td>
                      <td>{s.failed_logins}</td>
                      <td>{s.unusual_time_access ? <span className="badge badge-red">Yes</span> : <span className="muted">No</span>}</td>
                      <td><span className={`badge ${s.attack_detected ? 'badge-red' : 'badge-green'}`}>{s.attack_detected ? 'Attack' : 'Normal'}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="pagination">
            <button className="page-btn" disabled={loading || page <= 1} onClick={() => setPage(p => p - 1)}>← Prev</button>
            <span className="page-info">
              Page {totalPages === 0 ? 0 : page} of {totalPages} · {total.toLocaleString()} sessions
            </span>
            <button className="page-btn" disabled={loading || page >= totalPages} onClick={() => setPage(p => p + 1)}>Next →</button>
          </div>
        </div>

        {selected && (
          <aside className="session-detail" aria-label="Session Investigation Details">
            <div className="detail-header">
              <div style={{ minWidth: 0 }}>
                <div className="detail-id">{selected.session_id}</div>
                <span className={`badge ${selected.attack_detected ? 'badge-red' : 'badge-green'}`} style={{ marginTop: 8 }}>
                  {selected.attack_detected ? '⚠ ATTACK DETECTED' : '✓ Normal Session'}
                </span>
              </div>
              <button type="button" className="close-btn" onClick={() => setSelected(null)} aria-label="Close session detail">✕</button>
            </div>

            <div className="detail-radar">
              <SessionRadar session={selected} />
            </div>

            <div className="detail-grid">
              {[
                ['Risk Score', `${(+selected.risk_score).toFixed(1)}/100`],
                ['Risk Tier', selected.risk_tier],
                ['Protocol', selected.protocol_type],
                ['Encryption', selected.encryption_used],
                ['IP Reputation', (+selected.ip_reputation_score).toFixed(4)],
                ['Packet Size', selected.network_packet_size],
                ['Login Attempts', selected.login_attempts],
                ['Failed Logins', selected.failed_logins],
                ['Session Duration', `${(+selected.session_duration).toFixed(1)}s`],
                ['Browser', selected.browser_type],
                ['Unusual Time Access', selected.unusual_time_access ? 'Yes' : 'No'],
              ].map(([k, v]) => (
                <div key={k} className="detail-stat">
                  <div className="detail-stat-label">{k}</div>
                  <div className="detail-stat-val">{v}</div>
                </div>
              ))}
            </div>

            {(onOpenThreatIntel || onOpenAiAnalyst) && (
              <div className="detail-actions-wrap">
                <div className="detail-actions-note">
                  No raw IP/hash in session schema.
                </div>
                <div className="detail-actions">
                  {onOpenAiAnalyst && (
                    <button type="button" className="detail-action-btn primary" onClick={() => onOpenAiAnalyst({ session_id: selected.session_id })}>
                      Ask AI Analyst →
                    </button>
                  )}
                  {onOpenThreatIntel && (
                    <button type="button" className="detail-action-btn" onClick={onOpenThreatIntel}>
                      Open Threat Intel →
                    </button>
                  )}
                </div>
              </div>
            )}
          </aside>
        )}
      </div>
    </div>
  )
}
