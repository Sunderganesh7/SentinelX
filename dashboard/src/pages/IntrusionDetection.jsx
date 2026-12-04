import { useState, useEffect, useCallback } from 'react'
import ReactECharts from 'echarts-for-react'
import { Flame, ShieldCheck, BellRing, AlertTriangle, Server, Activity } from 'lucide-react'
import KPICard from '../components/KPICard'
import ChartCard from '../components/ChartCard'
import PageHeader from '../components/PageHeader'
import { base, axisStyle, baseTooltip } from '../utils/echarts'
import {
  getIdsStatus,
  getIdsStatistics,
  getIdsAlerts,
  getIdsRules,
  updateIdsRule,
  updateIdsAlert,
  explainIdsAlert,
  lookupThreatIntelIp,
  createIncident,
} from '../api/client'

const SEVERITIES = ['All', 'critical', 'high', 'medium', 'low']
const CATEGORIES = ['All', 'port_scan', 'brute_force', 'traffic_flood', 'network_behavior']
const STATUSES = ['All', 'New', 'Investigating', 'Resolved', 'False Positive']

function sevBadge(sev) {
  if (sev === 'critical' || sev === 'high') return 'badge-red'
  if (sev === 'medium') return 'badge-amber'
  return 'badge-gray'
}

export default function IntrusionDetection({ backendStatus, onHealthCheck, onOpenNetworkMonitoring }) {
  const [tab, setTab] = useState('alerts')
  const [status, setStatus] = useState(null)
  const [stats, setStats] = useState(null)
  const [alerts, setAlerts] = useState([])
  const [total, setTotal] = useState(0)
  const [totalPages, setTotalPages] = useState(0)
  const [page, setPage] = useState(1)

  const [severity, setSeverity] = useState('All')
  const [category, setCategory] = useState('All')
  const [alertStatus, setAlertStatus] = useState('All')
  const [srcIp, setSrcIp] = useState('')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')

  const [selected, setSelected] = useState(null)
  const [editStatus, setEditStatus] = useState('New')
  const [editNotes, setEditNotes] = useState('')
  const [saving, setSaving] = useState(false)

  const [tiResult, setTiResult] = useState(null)
  const [tiLoading, setTiLoading] = useState(false)
  const [tiError, setTiError] = useState(null)

  const [aiResult, setAiResult] = useState(null)
  const [aiLoading, setAiLoading] = useState(false)
  const [aiError, setAiError] = useState(null)
  const [incLoading, setIncLoading] = useState(false)
  const [incMsg, setIncMsg] = useState(null)

  const [rules, setRules] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const loadAll = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [st, stat, al, rl] = await Promise.all([
        getIdsStatus(),
        getIdsStatistics(),
        getIdsAlerts({
          severity,
          category,
          status: alertStatus,
          srcIp,
          dateFrom,
          dateTo,
          page,
          perPage: 15,
        }),
        getIdsRules(),
      ])
      setStatus(st)
      setStats(stat)
      setAlerts(al.items || [])
      setTotal(al.total || 0)
      setTotalPages(al.total_pages || 0)
      setRules(rl || [])
    } catch (err) {
      setError(err.message || 'Failed to load IDS data')
      if (onHealthCheck) onHealthCheck()
    } finally {
      setLoading(false)
    }
  }, [severity, category, alertStatus, srcIp, dateFrom, dateTo, page, onHealthCheck])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  const openAlert = (a) => {
    setSelected(a)
    setEditStatus(a.status)
    setEditNotes(a.analyst_notes || '')
    setTiResult(null)
    setTiError(null)
    setAiResult(null)
    setAiError(null)
  }

  const handleSaveAlert = async () => {
    if (!selected) return
    setSaving(true)
    try {
      const updated = await updateIdsAlert(selected.alert_id, {
        status: editStatus,
        analyst_notes: editNotes,
      })
      setSelected(updated)
      loadAll()
    } catch (err) {
      setError(err.message || 'Failed to update alert')
    } finally {
      setSaving(false)
    }
  }

  const handleThreatIntel = async () => {
    if (!selected?.src_ip) return
    setTiLoading(true)
    setTiError(null)
    try {
      const res = await lookupThreatIntelIp(selected.src_ip)
      setTiResult(res)
    } catch (err) {
      setTiError(err.message || 'Threat intelligence lookup failed')
    } finally {
      setTiLoading(false)
    }
  }

  const handleExplainAlert = async () => {
    if (!selected) return
    setAiLoading(true)
    setAiError(null)
    try {
      const res = await explainIdsAlert(selected.alert_id)
      setAiResult(res)
      if (res.request_status !== 'ok') {
        setAiError(res.error || `Gemini status: ${res.request_status}`)
      }
    } catch (err) {
      setAiError(err.message || 'Gemini explanation failed')
    } finally {
      setAiLoading(false)
    }
  }

  const handleToggleRule = async (r) => {
    try {
      await updateIdsRule({ rule_name: r.rule_name, enabled: !r.enabled })
      loadAll()
    } catch (err) {
      setError(err.message || 'Failed to update rule')
    }
  }

  const handleEscalateIncident = async () => {
    if (!selected) return
    setIncLoading(true)
    setIncMsg(null)
    try {
      const inc = await createIncident({
        title: `IDS Alert: ${selected.rule_name} (${selected.src_ip || 'local'})`,
        description: selected.evidence,
        category: selected.category,
        severity: selected.severity,
        ids_alert_id: selected.alert_id,
      })
      setIncMsg(`Escalated to ${inc.incident_id}`)
    } catch (err) {
      setIncMsg(err.message || 'Failed to create incident')
    } finally {
      setIncLoading(false)
    }
  }

  const sevCounts = stats?.severity_counts || { critical: 0, high: 0, medium: 0, low: 0 }
  const catCounts = stats?.category_counts || {}
  const trends = stats?.detection_trends || []
  const hosts = stats?.suspicious_hosts || []

  const catOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    xAxis: { ...axisStyle, type: 'category', data: Object.keys(catCounts) },
    yAxis: { ...axisStyle, type: 'value', name: 'Alerts', nameTextStyle: { color: '#8098b8', fontSize: 11 } },
    grid: { left: 50, right: 16, top: 28, bottom: 36 },
    series: [{
      type: 'bar',
      barWidth: '42%',
      data: Object.values(catCounts).map((v, i) => ({
        value: v,
        itemStyle: { color: ['#00d4ff', '#ff4444', '#ff8c00', '#a855f7'][i % 4], borderRadius: [5, 5, 0, 0] },
      })),
    }],
  })

  const trendOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    xAxis: { ...axisStyle, type: 'category', data: trends.map(t => t.bucket.slice(11)) },
    yAxis: { ...axisStyle, type: 'value', name: 'Alerts', nameTextStyle: { color: '#8098b8', fontSize: 11 } },
    grid: { left: 50, right: 16, top: 28, bottom: 36 },
    series: [{
      type: 'line',
      smooth: true,
      data: trends.map(t => t.count),
      lineStyle: { color: '#ff4444', width: 2 },
      areaStyle: { color: 'rgba(255,68,68,0.14)' },
    }],
  })

  const sevOpt = base({
    tooltip: { ...baseTooltip, trigger: 'item', formatter: '{b}: {c} ({d}%)' },
    legend: { bottom: 6, textStyle: { color: '#8098b8' }, itemWidth: 12 },
    series: [{
      type: 'pie',
      radius: ['45%', '70%'],
      center: ['50%', '44%'],
      data: [
        { name: 'Critical', value: sevCounts.critical || 0, itemStyle: { color: '#ff4444' } },
        { name: 'High', value: sevCounts.high || 0, itemStyle: { color: '#ff8c00' } },
        { name: 'Medium', value: sevCounts.medium || 0, itemStyle: { color: '#fbbf24' } },
        { name: 'Low', value: sevCounts.low || 0, itemStyle: { color: '#00d4ff' } },
      ],
      label: { show: false },
      itemStyle: { borderColor: '#060c18', borderWidth: 3 },
    }],
  })

  return (
    <div className="page-shell">
      <PageHeader
        moduleId="ids"
        eyebrow="Network & Telemetry"
        title="Intrusion Detection System"
        subtitle="Passive rule-based IDS correlating network telemetry & authorized authentication logs"
        icon={Flame}
        statusText={backendStatus === 'online' ? 'IDS ACTIVE' : 'API OFFLINE'}
        statusTone={backendStatus === 'online' ? 'online' : 'offline'}
        actions={
          onOpenNetworkMonitoring ? (
            <button
              type="button"
              className="netmon-nav-btn"
              onClick={onOpenNetworkMonitoring}
              aria-label="Open Network Monitoring"
            >
              <Activity size={15} strokeWidth={2} className="netmon-nav-btn-icon" aria-hidden="true" />
              <span>Network Monitoring</span>
            </button>
          ) : null
        }
      />

      {backendStatus === 'offline' && (
        <div className="live-alert live-alert-error">
          <span><strong>Backend API is offline.</strong> Start FastAPI on port 8000 to view IDS alerts.</span>
          {onHealthCheck && <button className="page-btn" onClick={onHealthCheck}>Retry Connection</button>}
        </div>
      )}

      {error && (
        <div className="live-alert live-alert-error">
          <span>⚠ {error}</span>
          <button type="button" className="page-btn" onClick={loadAll}>Retry</button>
        </div>
      )}

      <div className="kpi-grid">
        <KPICard
          label="IDS Engine"
          value={status?.active ? 'Active' : 'Offline'}
          sub={`${status?.rules_enabled ?? 0}/${status?.rules_total ?? 0} rules enabled`}
          color="#10b981"
          icon={<ShieldCheck size={15} />}
        />
        <KPICard
          label="Total Alerts"
          value={stats?.total_alerts ?? 0}
          sub={`Open: ${status?.open_alerts ?? 0}`}
          color="#00d4ff"
          icon={<BellRing size={15} />}
        />
        <KPICard
          label="Critical / High"
          value={(sevCounts.critical || 0) + (sevCounts.high || 0)}
          sub={`Med: ${sevCounts.medium || 0} · Low: ${sevCounts.low || 0}`}
          color="#ef4444"
          icon={<AlertTriangle size={15} />}
        />
        <KPICard
          label="Suspicious Hosts"
          value={hosts.length}
          sub={hosts[0] ? `Top: ${hosts[0].ip} (${hosts[0].alerts})` : 'None flagged'}
          color="#f59e0b"
          icon={<Server size={15} />}
        />
      </div>

      {status && (
        <div className="live-alert live-alert-info" style={{ marginTop: 14 }}>
          <div style={{ fontSize: 12 }}>
            <div>{status.brute_force_note}</div>
            <div style={{ marginTop: 4 }}>{status.syn_flood_note}</div>
          </div>
        </div>
      )}

      <div className="live-tabs" style={{ marginTop: 14 }}>
        <button type="button" className={`live-tab ${tab === 'alerts' ? 'active' : ''}`} onClick={() => setTab('alerts')}>
          Alerts &amp; Investigation
        </button>
        <button type="button" className={`live-tab ${tab === 'rules' ? 'active' : ''}`} onClick={() => setTab('rules')}>
          Detection Rules ({rules.length})
        </button>
      </div>

      {tab === 'alerts' ? (
        <>
          <div className="chart-grid col-3">
            <ChartCard title="Attack Category Distribution" subtitle="Port scan · Brute force · Flood · Behavior" height={230}>
              <ReactECharts option={catOpt} style={{ height: '100%' }} />
            </ChartCard>
            <ChartCard title="Detection Trends" subtitle="Alerts by hour" height={230}>
              <ReactECharts option={trendOpt} style={{ height: '100%' }} />
            </ChartCard>
            <ChartCard title="Severity Breakdown" subtitle="Critical · High · Medium · Low" height={230}>
              <ReactECharts option={sevOpt} style={{ height: '100%' }} />
            </ChartCard>
          </div>

          <div className="filter-bar" style={{ marginTop: 18 }}>
            <div className="search-wrap">
              <span className="search-icon">⌕</span>
              <input
                className="search-input"
                placeholder="Filter by source IP..."
                value={srcIp}
                onChange={e => { setSrcIp(e.target.value); setPage(1) }}
              />
            </div>
            {[['Severity', SEVERITIES, severity, v => { setSeverity(v); setPage(1) }],
              ['Category', CATEGORIES, category, v => { setCategory(v); setPage(1) }],
              ['Status', STATUSES, alertStatus, v => { setAlertStatus(v); setPage(1) }]
            ].map(([label, opts, val, setter]) => (
              <div key={label} className="filter-select-wrap">
                <label className="filter-label">{label}</label>
                <select className="filter-select" value={val} onChange={e => setter(e.target.value)}>
                  {opts.map(o => <option key={o} value={o}>{o}</option>)}
                </select>
              </div>
            ))}
            <div className="filter-select-wrap">
              <label className="filter-label">From</label>
              <input type="date" className="live-input" value={dateFrom} onChange={e => { setDateFrom(e.target.value); setPage(1) }} />
            </div>
            <div className="filter-select-wrap">
              <label className="filter-label">To</label>
              <input type="date" className="live-input" value={dateTo} onChange={e => { setDateTo(e.target.value); setPage(1) }} />
            </div>
          </div>

          <div className="inspector-layout" style={{ marginTop: 16 }}>
            <div className="table-section" style={{ flex: selected ? '0 0 58%' : '1' }}>
              {loading ? (
                <div className="chart-card" style={{ padding: 32, textAlign: 'center', color: '#8098b8' }}>Loading IDS alerts...</div>
              ) : alerts.length === 0 ? (
                <div className="chart-card" style={{ padding: 32, textAlign: 'center', color: '#8098b8' }}>
                  No IDS alerts match the current filters.
                </div>
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Alert ID</th>
                        <th>Category</th>
                        <th>Severity</th>
                        <th>Source IP</th>
                        <th>Rule</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {alerts.map(a => (
                        <tr
                          key={a.alert_id}
                          className={`clickable-row ${selected?.alert_id === a.alert_id ? 'row-selected' : ''}`}
                          onClick={() => openAlert(a)}
                        >
                          <td className="mono">{a.alert_id}</td>
                          <td><span className="badge badge-gray">{a.category}</span></td>
                          <td><span className={`badge ${sevBadge(a.severity)}`}>{a.severity}</span></td>
                          <td className="mono">{a.src_ip || '—'}</td>
                          <td className="mono">{a.rule_name}</td>
                          <td><span className="badge badge-gray">{a.status}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <div className="pagination">
                <button className="page-btn" disabled={page <= 1} onClick={() => setPage(p => p - 1)}>← Prev</button>
                <span className="page-info">Page {totalPages === 0 ? 0 : page} of {totalPages} · {total} alerts</span>
                <button className="page-btn" disabled={page >= totalPages} onClick={() => setPage(p => p + 1)}>Next →</button>
              </div>
            </div>

            {selected && (
              <div className="session-detail" style={{ flex: '1' }}>
                <div className="detail-header">
                  <div>
                    <div className="detail-id">{selected.alert_id}</div>
                    <span className={`badge ${sevBadge(selected.severity)}`} style={{ marginTop: 6 }}>
                      {selected.severity.toUpperCase()} · {selected.category}
                    </span>
                  </div>
                  <button className="close-btn" onClick={() => setSelected(null)}>✕</button>
                </div>

                <div className="detail-grid" style={{ marginTop: 12 }}>
                  <div className="detail-stat"><div className="detail-stat-label">Rule</div><div className="detail-stat-val mono">{selected.rule_name}</div></div>
                  <div className="detail-stat"><div className="detail-stat-label">Confidence</div><div className="detail-stat-val">{selected.confidence}</div></div>
                  <div className="detail-stat"><div className="detail-stat-label">Source</div><div className="detail-stat-val mono">{selected.src_ip || '—'}{selected.src_port ? `:${selected.src_port}` : ''}</div></div>
                  <div className="detail-stat"><div className="detail-stat-label">Destination</div><div className="detail-stat-val mono">{selected.dst_ip || '—'}{selected.dst_port ? `:${selected.dst_port}` : ''}</div></div>
                </div>

                <div className="detail-stat" style={{ marginTop: 10, padding: 10 }}>
                  <div className="detail-stat-label">Evidence</div>
                  <div style={{ fontSize: 12, color: '#e2e8f0', marginTop: 4 }}>{selected.evidence}</div>
                </div>
                <div className="detail-stat" style={{ marginTop: 8, padding: 10 }}>
                  <div className="detail-stat-label">Recommended Action</div>
                  <div style={{ fontSize: 12, color: '#8098b8', marginTop: 4 }}>{selected.recommended_action}</div>
                </div>

                <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <label className="filter-label" htmlFor="ids-status-select">Investigation Status</label>
                  <select id="ids-status-select" className="filter-select" value={editStatus} onChange={e => setEditStatus(e.target.value)}>
                    {STATUSES.filter(s => s !== 'All').map(s => <option key={s} value={s}>{s}</option>)}
                  </select>
                  <label className="filter-label" htmlFor="ids-notes-input">Analyst Notes</label>
                  <textarea
                    id="ids-notes-input"
                    rows={2}
                    className="live-input"
                    value={editNotes}
                    onChange={e => setEditNotes(e.target.value)}
                    placeholder="Add investigation notes..."
                  />
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <button type="button" className="live-btn-primary" onClick={handleSaveAlert} disabled={saving}>
                      {saving ? 'Saving...' : 'Save Status'}
                    </button>
                    {selected.src_ip && (
                      <button type="button" className="page-btn" onClick={handleThreatIntel} disabled={tiLoading}>
                        {tiLoading ? 'Checking IOC...' : 'Lookup Source IP'}
                      </button>
                    )}
                    <button type="button" className="page-btn" onClick={handleExplainAlert} disabled={aiLoading}>
                      {aiLoading ? 'Explaining...' : 'Explain Alert (AI)'}
                    </button>
                    <button type="button" className="page-btn" onClick={handleEscalateIncident} disabled={incLoading}>
                      {incLoading ? 'Escalating...' : 'Create Incident'}
                    </button>
                  </div>
                </div>
                {incMsg && <div style={{ fontSize: 12, color: '#38bdf8', marginTop: 8 }}>{incMsg}</div>}

                {tiError && <div className="live-alert live-alert-error" style={{ marginTop: 10 }}>⚠ {tiError}</div>}
                {tiResult && (
                  <div className="detail-stat" style={{ marginTop: 10, padding: 10 }}>
                    <div className="detail-stat-label">Threat Intelligence ({tiResult.indicator})</div>
                    {tiResult.results.map(r => (
                      <div key={r.provider} style={{ fontSize: 12, marginTop: 4 }}>
                        <strong>{r.provider}:</strong> {r.verdict} ({r.provider_status}) {r.reputation_or_abuse_score != null ? `· Score: ${r.reputation_or_abuse_score}` : ''}
                      </div>
                    ))}
                  </div>
                )}

                {aiError && <div className="live-alert live-alert-error" style={{ marginTop: 10 }}>⚠ {aiError}</div>}
                {aiResult?.explanation && (
                  <div className="detail-stat" style={{ marginTop: 10, padding: 10 }}>
                    <div className="detail-stat-label">Gemini Alert Explanation ({aiResult.model_used})</div>
                    <div style={{ fontSize: 12, color: '#e2e8f0', marginTop: 4 }}>{aiResult.explanation.alert_meaning}</div>
                    <div style={{ fontSize: 11.5, color: '#8098b8', marginTop: 6 }}>
                      <strong>Impact:</strong> {aiResult.explanation.potential_impact}
                    </div>
                    <div style={{ fontSize: 11.5, color: '#8098b8', marginTop: 4 }}>
                      <strong>False Positives:</strong> {aiResult.explanation.possible_false_positives.join('; ')}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </>
      ) : (
        <div className="table-section">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Category</th>
                  <th>Severity</th>
                  <th>Threshold</th>
                  <th>Window (s)</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {rules.map(r => (
                  <tr key={r.rule_name}>
                    <td className="mono">{r.rule_name}</td>
                    <td><span className="badge badge-gray">{r.category}</span></td>
                    <td><span className={`badge ${sevBadge(r.severity)}`}>{r.severity}</span></td>
                    <td className="mono">{r.threshold}</td>
                    <td className="mono">{r.window_seconds}</td>
                    <td><span className={`badge ${r.enabled ? 'badge-green' : 'badge-gray'}`}>{r.enabled ? 'Enabled' : 'Disabled'}</span></td>
                    <td>
                      <button type="button" className="page-btn" onClick={() => handleToggleRule(r)}>
                        {r.enabled ? 'Disable' : 'Enable'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
