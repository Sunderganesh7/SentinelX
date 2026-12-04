import { useState, useEffect, useCallback } from 'react'
import ReactECharts from 'echarts-for-react'
import { Workflow, Activity } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import { base, axisStyle, baseTooltip } from '../utils/echarts'
import {
  getSecOpsOverview,
  getSecOpsAlerts,
  getSecOpsAlert,
  updateSecOpsAlert,
  addSecOpsAlertNote,
  assignSecOpsAlert,
  escalateSecOpsAlert,
  linkSecOpsIncident,
  explainSecOpsAlert,
  getSecOpsCorrelations,
  getSecOpsNotifications,
  markSecOpsNotificationRead,
  getSecOpsWorkflows,
  updateSecOpsWorkflow,
  downloadSecOpsReport,
} from '../api/client'
import './IncidentResponse.css'

const SEVERITIES = ['All', 'Critical', 'High', 'Medium', 'Low']
const STATUSES = ['All', 'New', 'Acknowledged', 'Investigating', 'Escalated', 'Resolved', 'False Positive']
const ALERT_STATUSES = ['New', 'Acknowledged', 'Investigating', 'Escalated', 'Resolved', 'False Positive']
const MODULES = [
  'All',
  'Intrusion Detection',
  'Vulnerability Assessment',
  'Incident Response',
  'Network Monitoring',
  'ML Threat Detection',
  'Threat Intelligence',
  'Security Posture',
]

function sevClass(sev) {
  if (sev === 'Critical') return 'soc-sev-critical'
  if (sev === 'High') return 'soc-sev-high'
  if (sev === 'Medium') return 'soc-sev-medium'
  return 'soc-sev-low'
}

function statusClass(st) {
  if (st === 'New') return 'soc-st-open'
  if (st === 'Acknowledged' || st === 'Investigating') return 'soc-st-investigating'
  if (st === 'Escalated') return 'soc-st-contained'
  return 'soc-st-resolved'
}

export default function SecurityOperations({ backendStatus, onOpenNetworkMonitoring }) {
  const [view, setView] = useState('alerts')
  const [overview, setOverview] = useState(null)
  const [alerts, setAlerts] = useState([])
  const [total, setTotal] = useState(0)
  const [totalPages, setTotalPages] = useState(0)
  const [page, setPage] = useState(1)

  const [severity, setSeverity] = useState('All')
  const [sourceModule, setSourceModule] = useState('All')
  const [statusFilter, setStatusFilter] = useState('All')
  const [search, setSearch] = useState('')
  const [sortBy, setSortBy] = useState('priority_score')
  const [sortDir, setSortDir] = useState('desc')

  const [correlations, setCorrelations] = useState([])
  const [notifications, setNotifications] = useState([])
  const [workflows, setWorkflows] = useState([])

  // Selected alert workspace drawer (6 tabs)
  const [selected, setSelected] = useState(null)
  const [detailTab, setDetailTab] = useState('overview')
  const [editStatus, setEditStatus] = useState('New')
  const [editResolution, setEditResolution] = useState('')
  const [assignName, setAssignName] = useState('')
  const [linkIncId, setLinkIncId] = useState('')
  const [noteAuthor, setNoteAuthor] = useState('')
  const [noteContent, setNoteContent] = useState('')
  const [aiResult, setAiResult] = useState(null)
  const [aiLoading, setAiLoading] = useState(false)

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [actionMsg, setActionMsg] = useState('')
  const [pdfLoading, setPdfLoading] = useState(false)

  const loadAll = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const [ov, al, corrs, notifs, wfs] = await Promise.all([
        getSecOpsOverview(),
        getSecOpsAlerts({
          severity,
          sourceModule,
          status: statusFilter,
          search,
          sortBy,
          sortDir,
          page,
          perPage: 15,
        }),
        getSecOpsCorrelations(),
        getSecOpsNotifications(),
        getSecOpsWorkflows(),
      ])
      setOverview(ov)
      setAlerts(al.items || [])
      setTotal(al.total || 0)
      setTotalPages(al.total_pages || 0)
      setCorrelations(corrs || [])
      setNotifications(notifs || [])
      setWorkflows(wfs || [])
    } catch (err) {
      setError(err.message || 'Failed to load Security Operations data')
    } finally {
      setLoading(false)
    }
  }, [severity, sourceModule, statusFilter, search, sortBy, sortDir, page])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  // Reliable 15s polling for notifications & alert updates
  useEffect(() => {
    const id = setInterval(() => {
      getSecOpsNotifications().then(setNotifications).catch(() => {})
    }, 15000)
    return () => clearInterval(id)
  }, [])

  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape' && selected) setSelected(null)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [selected])

  const openAlert = async (alertId) => {
    setError('')
    setDetailTab('overview')
    setAiResult(null)
    try {
      const detail = await getSecOpsAlert(alertId)
      setSelected(detail)
      setEditStatus(detail.status)
      setEditResolution(detail.resolution_notes || '')
      setAssignName(detail.assigned_to || '')
      setLinkIncId(detail.related_incident_id || '')
    } catch (err) {
      setError(err.message || 'Failed to load alert details')
    }
  }

  const handleSort = (col) => {
    if (sortBy === col) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    else {
      setSortBy(col)
      setSortDir('desc')
    }
    setPage(1)
  }

  const handleAcknowledge = async (alertId) => {
    setError('')
    try {
      const updated = await updateSecOpsAlert(alertId, { status: 'Acknowledged', actor: 'SOC-Analyst' })
      if (selected?.alert_id === alertId) setSelected(updated)
      setActionMsg(`Alert ${alertId} acknowledged`)
      await loadAll()
    } catch (err) {
      setError(err.message || 'Failed to acknowledge alert')
    }
  }

  const handleUpdateAlert = async (e) => {
    e.preventDefault()
    if (!selected) return
    setError('')
    try {
      const updated = await updateSecOpsAlert(selected.alert_id, {
        status: editStatus,
        resolution_notes: editResolution.trim() || undefined,
      })
      setSelected(updated)
      setActionMsg(`Updated ${updated.alert_id} → ${updated.status}`)
      await loadAll()
    } catch (err) {
      setError(err.message || 'Failed to update alert')
    }
  }

  const handleAssign = async (e) => {
    e.preventDefault()
    if (!selected || !assignName.trim()) return
    setError('')
    try {
      const updated = await assignSecOpsAlert(selected.alert_id, { assigned_to: assignName.trim() })
      setSelected(updated)
      setActionMsg(`Assigned ${updated.alert_id} to ${assignName.trim()}`)
      await loadAll()
    } catch (err) {
      setError(err.message || 'Failed to assign alert')
    }
  }

  const handleEscalate = async () => {
    if (!selected) return
    setError('')
    try {
      const updated = await escalateSecOpsAlert(selected.alert_id, {})
      setSelected(updated)
      setEditStatus(updated.status)
      setLinkIncId(updated.related_incident_id || '')
      setActionMsg(`Escalated ${updated.alert_id} to incident ${updated.related_incident_id}`)
      await loadAll()
    } catch (err) {
      setError(err.message || 'Failed to escalate alert')
    }
  }

  const handleLinkIncident = async (e) => {
    e.preventDefault()
    if (!selected || !linkIncId.trim()) return
    setError('')
    try {
      const updated = await linkSecOpsIncident(selected.alert_id, { incident_id: linkIncId.trim() })
      setSelected(updated)
      setActionMsg(`Linked ${updated.alert_id} to ${linkIncId.trim()}`)
      await loadAll()
    } catch (err) {
      setError(err.message || 'Failed to link incident')
    }
  }

  const handleAddNote = async (e) => {
    e.preventDefault()
    if (!selected || !noteContent.trim()) return
    setError('')
    try {
      const updated = await addSecOpsAlertNote(selected.alert_id, {
        author: noteAuthor.trim() || null,
        content: noteContent.trim(),
      })
      setSelected(updated)
      setNoteContent('')
      setActionMsg('Investigation note added')
    } catch (err) {
      setError(err.message || 'Failed to add note')
    }
  }

  const handleExplain = async () => {
    if (!selected) return
    setAiLoading(true)
    setDetailTab('ai')
    setError('')
    try {
      const res = await explainSecOpsAlert(selected.alert_id)
      setAiResult(res)
    } catch (err) {
      setError(err.message || 'Gemini analysis failed')
    } finally {
      setAiLoading(false)
    }
  }

  const handleNotificationClick = async (n) => {
    try {
      if (!n.is_read) {
        await markSecOpsNotificationRead(n.notification_id, true)
        setNotifications((prev) => prev.map((x) => (x.notification_id === n.notification_id ? { ...x, is_read: true } : x)))
      }
      if (n.alert_id) {
        await openAlert(n.alert_id)
      }
    } catch (err) {
      setError(err.message || 'Failed to open notification')
    }
  }

  const handleToggleWorkflow = async (wf) => {
    try {
      await updateSecOpsWorkflow({ rule_id: wf.rule_id, enabled: !wf.enabled })
      setActionMsg(`Workflow "${wf.name}" ${!wf.enabled ? 'enabled' : 'disabled'}`)
      await loadAll()
    } catch (err) {
      setError(err.message || 'Failed to update workflow')
    }
  }

  const handleDownloadPdf = async () => {
    setPdfLoading(true)
    setError('')
    try {
      await downloadSecOpsReport({ severity })
      setActionMsg('Downloaded secops_alert_report.pdf')
    } catch (err) {
      setError(err.message || 'PDF download failed')
    } finally {
      setPdfLoading(false)
    }
  }

  const unreadCount = notifications.filter((n) => !n.is_read).length
  const sevCounts = overview?.severity_counts || { Critical: 0, High: 0, Medium: 0, Low: 0 }
  const modCounts = overview?.module_counts || {}
  const statCounts = overview?.status_counts || {}
  const catCounts = overview?.category_counts || {}
  const trends = overview?.trends || []
  const resTrends = overview?.resolution_trends || []

  const sevOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 26 },
    xAxis: { ...axisStyle, type: 'category', data: ['Critical', 'High', 'Medium', 'Low'] },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [{
      type: 'bar',
      barWidth: '46%',
      data: [
        { value: sevCounts.Critical || 0, itemStyle: { color: '#ff4444', borderRadius: [5, 5, 0, 0] } },
        { value: sevCounts.High || 0, itemStyle: { color: '#ff8c00', borderRadius: [5, 5, 0, 0] } },
        { value: sevCounts.Medium || 0, itemStyle: { color: '#fbbf24', borderRadius: [5, 5, 0, 0] } },
        { value: sevCounts.Low || 0, itemStyle: { color: '#64748b', borderRadius: [5, 5, 0, 0] } },
      ],
    }],
  })

  const modKeys = Object.keys(modCounts)
  const modOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 14, right: 16, top: 18, bottom: 14, containLabel: true },
    xAxis: { ...axisStyle, type: 'category', data: modKeys.length ? modKeys : ['None'], axisLabel: { ...axisStyle.axisLabel, rotate: 0, interval: 0, width: 74, overflow: 'truncate' } },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [{ type: 'bar', barWidth: '46%', data: modKeys.length ? modKeys.map((k) => modCounts[k]) : [0], itemStyle: { color: '#00d4ff', borderRadius: [5, 5, 0, 0] } }],
  })

  const trendOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 26 },
    xAxis: { ...axisStyle, type: 'category', data: trends.length ? trends.map((t) => t.date) : ['No data'] },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [{ type: 'line', smooth: true, data: trends.length ? trends.map((t) => t.count) : [0], itemStyle: { color: '#ff4444' }, areaStyle: { color: 'rgba(255,68,68,0.12)' } }],
  })

  const statusOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 28 },
    xAxis: { ...axisStyle, type: 'category', data: ALERT_STATUSES },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [{ type: 'bar', barWidth: '46%', data: ALERT_STATUSES.map((s) => statCounts[s] || 0), itemStyle: { color: '#a855f7', borderRadius: [5, 5, 0, 0] } }],
  })

  const catKeys = Object.keys(catCounts)
  const catOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 30 },
    xAxis: { ...axisStyle, type: 'category', data: catKeys.length ? catKeys : ['None'] },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [{ type: 'bar', barWidth: '46%', data: catKeys.length ? catKeys.map((k) => catCounts[k]) : [0], itemStyle: { color: '#38bdf8', borderRadius: [5, 5, 0, 0] } }],
  })

  const resTrendOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 26 },
    xAxis: { ...axisStyle, type: 'category', data: resTrends.length ? resTrends.map((t) => t.date) : ['No resolutions'] },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [{ type: 'line', smooth: true, data: resTrends.length ? resTrends.map((t) => t.count) : [0], itemStyle: { color: '#00ff88' }, areaStyle: { color: 'rgba(0,255,136,0.12)' } }],
  })

  return (
    <div className="soc-page">
      <PageHeader
        moduleId="secops"
        eyebrow="Posture & SOAR"
        title="Security Operations & Alert Management"
        subtitle="Centralized Alert Correlation · Safe Automated Workflows · Notifications · Gemini Triage"
        icon={Workflow}
        statusText={backendStatus === 'offline' ? 'Backend Offline' : 'SecOps Engine Active'}
        statusTone={backendStatus === 'offline' ? 'offline' : 'online'}
        actions={
          <div className="soc-header-actions">
            {onOpenNetworkMonitoring && (
              <button
                type="button"
                className="netmon-nav-btn"
                onClick={onOpenNetworkMonitoring}
                aria-label="Open Network Monitoring"
              >
                <Activity size={15} strokeWidth={2} className="netmon-nav-btn-icon" aria-hidden="true" />
                <span>Network Monitoring</span>
              </button>
            )}
            <button type="button" className="soc-btn soc-btn-secondary" onClick={() => setView('notifications')}>
              Notifications ({unreadCount} unread)
            </button>
            <button type="button" className="soc-btn soc-btn-secondary" onClick={loadAll} disabled={loading}>
              Refresh &amp; Sync
            </button>
            <button type="button" className="soc-btn soc-btn-primary" onClick={handleDownloadPdf} disabled={pdfLoading}>
              {pdfLoading ? 'Generating...' : 'Download PDF Report'}
            </button>
          </div>
        }
      />

      {error && (
        <div className="soc-banner soc-banner-error" role="alert">
          <span>{error}</span>
          <button type="button" className="soc-banner-close" onClick={() => setError('')}>✕</button>
        </div>
      )}
      {actionMsg && (
        <div className="soc-banner soc-banner-success" role="status">
          <span>{actionMsg}</span>
          <button type="button" className="soc-banner-close" onClick={() => setActionMsg('')}>✕</button>
        </div>
      )}

      {/* ── 8 Required KPI Cards ────────────────────────────────────────── */}
      <div className="soc-kpi-grid">
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#00d4ff' }}><div className="soc-kpi-top"><span className="soc-kpi-label">Total Alerts</span></div><div className="soc-kpi-value">{overview?.total_alerts ?? 0}</div><div className="soc-kpi-sub">Deduplicated across 5C–5I</div></div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#ff4444' }}><div className="soc-kpi-top"><span className="soc-kpi-label">Critical Alerts</span></div><div className="soc-kpi-value">{overview?.critical_alerts ?? 0}</div><div className="soc-kpi-sub">Immediate triage</div></div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#ff8c00' }}><div className="soc-kpi-top"><span className="soc-kpi-label">High Alerts</span></div><div className="soc-kpi-value">{overview?.high_alerts ?? 0}</div><div className="soc-kpi-sub">Elevated risk</div></div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#fbbf24' }}><div className="soc-kpi-top"><span className="soc-kpi-label">Medium Alerts</span></div><div className="soc-kpi-value">{overview?.medium_alerts ?? 0}</div><div className="soc-kpi-sub">Monitor &amp; correlate</div></div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#64748b' }}><div className="soc-kpi-top"><span className="soc-kpi-label">Low Alerts</span></div><div className="soc-kpi-value">{overview?.low_alerts ?? 0}</div><div className="soc-kpi-sub">Informational</div></div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#f43f5e' }}><div className="soc-kpi-top"><span className="soc-kpi-label">Unacknowledged</span></div><div className="soc-kpi-value">{overview?.unacknowledged_alerts ?? 0}</div><div className="soc-kpi-sub">Status: New</div></div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#a855f7' }}><div className="soc-kpi-top"><span className="soc-kpi-label">Under Investigation</span></div><div className="soc-kpi-value">{overview?.investigating_alerts ?? 0}</div><div className="soc-kpi-sub">Ack / Investigating / Escalated</div></div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#00ff88' }}><div className="soc-kpi-top"><span className="soc-kpi-label">Resolved Alerts</span></div><div className="soc-kpi-value">{overview?.resolved_alerts ?? 0}</div><div className="soc-kpi-sub">Resolved / False Positive</div></div>
      </div>

      {/* ── 6 Interactive Charts ────────────────────────────────────────── */}
      <div className="soc-charts-grid">
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Alerts by Severity</span></div><ReactECharts option={sevOpt} style={{ height: 190 }} /></div>
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Alerts by Source Module</span></div><ReactECharts option={modOpt} style={{ height: 190 }} /></div>
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Alert Trends Over Time</span></div><ReactECharts option={trendOpt} style={{ height: 190 }} /></div>
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Alert Status Distribution</span></div><ReactECharts option={statusOpt} style={{ height: 190 }} /></div>
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Top Alert Categories</span></div><ReactECharts option={catOpt} style={{ height: 190 }} /></div>
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Alert Resolution Trends</span></div><ReactECharts option={resTrendOpt} style={{ height: 190 }} /></div>
      </div>

      {/* ── Sub-views ───────────────────────────────────────────────────── */}
      <div className="soc-tabs" style={{ borderRadius: 10, border: '1px solid var(--border)' }}>
        {[
          ['alerts', `Alerts (${total})`],
          ['correlations', `Correlations (${correlations.length})`],
          ['workflows', `Automated Workflows (${workflows.length})`],
          ['notifications', `Notifications (${unreadCount} unread)`],
        ].map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={view === id}
            className={`soc-tab ${view === id ? 'active' : ''}`}
            onClick={() => setView(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {/* ── VIEW 1: ALERTS TABLE ────────────────────────────────────────── */}
      {view === 'alerts' && (
        <>
          <div className="soc-toolbar">
            <div className="soc-search-wrap">
              <input
                className="soc-input"
                placeholder="Search alert ID, title, asset, IP, or description..."
                value={search}
                onChange={(e) => { setSearch(e.target.value); setPage(1) }}
              />
            </div>
            <div className="soc-filter-group">
              <label className="soc-field-label">Severity</label>
              <select className="soc-select" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1) }}>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </div>
            <div className="soc-filter-group">
              <label className="soc-field-label">Source Module</label>
              <select className="soc-select" value={sourceModule} onChange={(e) => { setSourceModule(e.target.value); setPage(1) }}>
                {MODULES.map((m) => <option key={m} value={m}>{m}</option>)}
              </select>
            </div>
            <div className="soc-filter-group">
              <label className="soc-field-label">Status</label>
              <select className="soc-select" value={statusFilter} onChange={(e) => { setStatusFilter(e.target.value); setPage(1) }}>
                {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </div>
          </div>

          <div className="soc-table-card">
            {loading ? (
              <div style={{ padding: 18, display: 'grid', gap: 10 }}>
                {[0, 1, 2].map((i) => <div key={i} className="soc-skeleton" style={{ height: 36 }} />)}
              </div>
            ) : alerts.length === 0 ? (
              <div className="soc-empty">
                <div style={{ fontSize: 15, fontWeight: 600 }}>No SecOps alerts match the current filters</div>
                <div style={{ fontSize: 12.5 }}>Events from Steps 5C–5I are automatically collected and deduplicated here.</div>
              </div>
            ) : (
              <div className="soc-table-scroll">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Alert ID</th>
                      <th className="soc-th-sortable" onClick={() => handleSort('title')}>Title</th>
                      <th>Module</th>
                      <th>Asset / IP</th>
                      <th className="soc-th-sortable" onClick={() => handleSort('severity')}>Severity</th>
                      <th className="soc-th-sortable" onClick={() => handleSort('priority_score')}>Priority</th>
                      <th>Status</th>
                      <th>Incident</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alerts.map((a) => (
                      <tr key={a.alert_id} onClick={() => openAlert(a.alert_id)}>
                        <td><span className="soc-mono-id">{a.alert_id}</span></td>
                        <td style={{ fontWeight: 600 }}>{a.title}</td>
                        <td style={{ color: 'var(--text-2)' }}>{a.source_module}</td>
                        <td>{a.affected_asset}{a.related_ip ? ` (${a.related_ip})` : ''}</td>
                        <td><span className={`soc-pill ${sevClass(a.severity)}`}>{a.severity}</span></td>
                        <td><strong>{a.priority_score}</strong></td>
                        <td><span className={`soc-pill ${statusClass(a.status)}`}>{a.status}</span></td>
                        <td>{a.related_incident_id ? <code>{a.related_incident_id}</code> : '—'}</td>
                        <td onClick={(e) => e.stopPropagation()}>
                          {a.status === 'New' ? (
                            <button type="button" className="soc-btn soc-btn-secondary soc-btn-sm" onClick={() => handleAcknowledge(a.alert_id)}>
                              Acknowledge
                            </button>
                          ) : (
                            <button type="button" className="soc-btn soc-btn-secondary soc-btn-sm" onClick={() => openAlert(a.alert_id)}>
                              Triage
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {totalPages > 1 && (
              <div className="soc-pagination">
                <span>Page {page} of {totalPages} ({total} alerts)</span>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="button" className="soc-btn soc-btn-secondary soc-btn-sm" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>Previous</button>
                  <button type="button" className="soc-btn soc-btn-secondary soc-btn-sm" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>Next</button>
                </div>
              </div>
            )}
          </div>
        </>
      )}

      {/* ── VIEW 2: CORRELATIONS ────────────────────────────────────────── */}
      {view === 'correlations' && (
        <div style={{ display: 'grid', gap: 12 }}>
          {correlations.length === 0 ? (
            <div className="soc-card"><div className="soc-empty">No correlated alert groups detected yet.</div></div>
          ) : correlations.map((c) => (
            <div key={c.correlation_id} className="soc-card" style={{ display: 'grid', gap: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <span className="soc-mono-id">{c.correlation_id}</span>
                  <span className={`soc-pill ${sevClass(c.combined_severity)}`}>{c.combined_severity}</span>
                  <span className="soc-pill soc-st-investigating">Confidence: {c.confidence}</span>
                </div>
                <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{c.indicator_type}: <code>{c.indicator_value}</code></span>
              </div>
              <div style={{ fontSize: 12.5 }}>{c.reason}</div>
              <div style={{ fontSize: 12, color: 'var(--cyan)' }}>{c.recommended_investigation}</div>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                {c.alert_ids.map((aid) => (
                  <button key={aid} type="button" className="soc-btn soc-btn-secondary soc-btn-sm" onClick={() => openAlert(aid)}>
                    {aid}
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* ── VIEW 3: AUTOMATED WORKFLOWS ─────────────────────────────────── */}
      {view === 'workflows' && (
        <div style={{ display: 'grid', gap: 12 }}>
          <div className="soc-card" style={{ fontSize: 12.5, color: 'var(--text-2)' }}>
            Safe automation policy: Automated workflows only create/link incidents, group alerts, assign analysts, and send notifications. Destructive actions (IP blocking, process termination, firewall edits) are disabled.
          </div>
          {workflows.map((wf) => (
            <div key={wf.rule_id} className="soc-card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
              <div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <span className="soc-mono-id">{wf.rule_id}</span>
                  <strong>{wf.name}</strong>
                  <span className={`soc-pill ${wf.enabled ? 'soc-st-resolved' : 'soc-sev-low'}`}>{wf.enabled ? 'Enabled' : 'Disabled'}</span>
                </div>
                <div style={{ fontSize: 12.5, color: 'var(--text-2)', marginTop: 6 }}>{wf.action_summary}</div>
                <div style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 4 }}>
                  Executions: {wf.execution_count} · Trigger: {wf.trigger_type}
                </div>
              </div>
              <button type="button" className="soc-btn soc-btn-secondary" onClick={() => handleToggleWorkflow(wf)}>
                {wf.enabled ? 'Disable' : 'Enable'}
              </button>
            </div>
          ))}
        </div>
      )}

      {/* ── VIEW 4: NOTIFICATIONS ───────────────────────────────────────── */}
      {view === 'notifications' && (
        <div style={{ display: 'grid', gap: 10 }}>
          {notifications.length === 0 ? (
            <div className="soc-card"><div className="soc-empty">No analyst notifications yet.</div></div>
          ) : notifications.map((n) => (
            <div
              key={n.notification_id}
              className="soc-card"
              style={{
                cursor: 'pointer',
                borderColor: n.is_read ? 'var(--border)' : 'var(--cyan)',
                opacity: n.is_read ? 0.78 : 1,
              }}
              onClick={() => handleNotificationClick(n)}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <span className={`soc-pill ${sevClass(n.severity)}`}>{n.severity}</span>
                  <strong>{n.title}</strong>
                  {!n.is_read && <span className="soc-pill soc-st-open">Unread</span>}
                </div>
                <span style={{ fontSize: 11.5, color: 'var(--text-2)' }}>{new Date(n.created_at).toLocaleString()}</span>
              </div>
              <p style={{ fontSize: 12.5, marginTop: 6, color: 'var(--text-2)' }}>{n.message}</p>
            </div>
          ))}
        </div>
      )}

      {/* ── 6-TAB ALERT DETAILS WORKSPACE DRAWER ────────────────────────── */}
      {selected && (
        <div className="soc-backdrop" onClick={() => setSelected(null)}>
          <div className="soc-drawer soc-drawer-wide" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="SecOps Alert Details">
            <div className="soc-drawer-header">
              <div>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                  <span className="soc-mono-id">{selected.alert_id}</span>
                  <span className={`soc-pill ${sevClass(selected.severity)}`}>{selected.severity}</span>
                  <span className={`soc-pill ${statusClass(selected.status)}`}>{selected.status}</span>
                  <span className="soc-pill soc-sev-low">Priority {selected.priority_score}</span>
                </div>
                <h2 style={{ fontSize: 16, fontWeight: 700, marginTop: 8 }}>{selected.title}</h2>
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <button type="button" className="soc-btn soc-btn-secondary soc-btn-sm" onClick={handleExplain} disabled={aiLoading}>
                  {aiLoading ? 'Analyzing...' : 'AI Analysis'}
                </button>
                <button type="button" className="soc-btn soc-btn-primary soc-btn-sm" onClick={handleEscalate}>
                  Escalate to Incident
                </button>
                <button type="button" className="soc-btn soc-btn-ghost soc-btn-sm" onClick={() => setSelected(null)}>✕</button>
              </div>
            </div>

            <div className="soc-tabs" role="tablist">
              {[
                ['overview', 'Overview'],
                ['related', `Related Events (${selected.related_events?.length || 0})`],
                ['correlation', `Correlation (${selected.correlations?.length || 0})`],
                ['notes', `Investigation Notes (${selected.notes?.length || 0})`],
                ['ai', 'AI Analysis'],
                ['history', `Activity History (${selected.history?.length || 0})`],
              ].map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={detailTab === id}
                  className={`soc-tab ${detailTab === id ? 'active' : ''}`}
                  onClick={() => setDetailTab(id)}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="soc-drawer-body">
              {detailTab === 'overview' && (
                <>
                  <div className="soc-meta-grid">
                    <div className="soc-meta-box"><div className="soc-field-label">Source Module</div><div className="soc-meta-val">{selected.source_module}</div></div>
                    <div className="soc-meta-box"><div className="soc-field-label">Affected Asset</div><div className="soc-meta-val">{selected.affected_asset}</div></div>
                    <div className="soc-meta-box"><div className="soc-field-label">Related IP</div><div className="soc-meta-val">{selected.related_ip || 'N/A'}</div></div>
                    <div className="soc-meta-box"><div className="soc-field-label">Linked Incident</div><div className="soc-meta-val">{selected.related_incident_id || 'None'}</div></div>
                  </div>
                  <div className="soc-card">
                    <div className="soc-card-title">Description &amp; Priority Rationale</div>
                    <p style={{ fontSize: 13, marginTop: 6 }}>{selected.description}</p>
                    <p style={{ fontSize: 12, color: 'var(--cyan)', marginTop: 8 }}>{selected.priority_reason}</p>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12 }}>
                    <form className="soc-card" onSubmit={handleUpdateAlert} style={{ display: 'grid', gap: 10 }}>
                      <div className="soc-card-title">Lifecycle Status &amp; Resolution</div>
                      <select className="soc-select" value={editStatus} onChange={(e) => setEditStatus(e.target.value)}>
                        {ALERT_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
                      </select>
                      <textarea className="soc-textarea" rows={2} placeholder="Resolution notes..." value={editResolution} onChange={(e) => setEditResolution(e.target.value)} />
                      <button type="submit" className="soc-btn soc-btn-primary">Save Status</button>
                    </form>
                    <div style={{ display: 'grid', gap: 12 }}>
                      <form className="soc-card" onSubmit={handleAssign} style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                        <input className="soc-input" placeholder="Assign analyst..." value={assignName} onChange={(e) => setAssignName(e.target.value)} required />
                        <button type="submit" className="soc-btn soc-btn-secondary">Assign</button>
                      </form>
                      <form className="soc-card" onSubmit={handleLinkIncident} style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                        <input className="soc-input" placeholder="Link Incident ID (INC_...)" value={linkIncId} onChange={(e) => setLinkIncId(e.target.value)} required />
                        <button type="submit" className="soc-btn soc-btn-secondary">Link</button>
                      </form>
                    </div>
                  </div>
                </>
              )}

              {detailTab === 'related' && (
                (selected.related_events || []).length === 0 ? (
                  <div className="soc-empty">No correlated related events found for this alert.</div>
                ) : selected.related_events.map((re) => (
                  <div key={re.alert_id} className="soc-card" style={{ cursor: 'pointer' }} onClick={() => openAlert(re.alert_id)}>
                    <span className="soc-mono-id">{re.alert_id}</span> <strong>{re.title}</strong> ({re.source_module})
                  </div>
                ))
              )}

              {detailTab === 'correlation' && (
                (selected.correlations || []).length === 0 ? (
                  <div className="soc-empty">This alert is not part of a correlation group.</div>
                ) : selected.correlations.map((c) => (
                  <div key={c.correlation_id} className="soc-card">
                    <div><span className="soc-mono-id">{c.correlation_id}</span> · Confidence: <strong>{c.confidence}</strong></div>
                    <p style={{ marginTop: 6, fontSize: 12.5 }}>{c.reason}</p>
                    <p style={{ marginTop: 4, fontSize: 12, color: 'var(--cyan)' }}>{c.recommended_investigation}</p>
                  </div>
                ))
              )}

              {detailTab === 'notes' && (
                <>
                  <form className="soc-card" onSubmit={handleAddNote} style={{ display: 'grid', gap: 10 }}>
                    <input className="soc-input" placeholder="Author (optional)" value={noteAuthor} onChange={(e) => setNoteAuthor(e.target.value)} />
                    <textarea className="soc-textarea" rows={3} placeholder="Add investigation note..." value={noteContent} onChange={(e) => setNoteContent(e.target.value)} required />
                    <button type="submit" className="soc-btn soc-btn-primary">Add Note</button>
                  </form>
                  {(selected.notes || []).map((n) => (
                    <div key={n.id} className="soc-card" style={{ padding: 12 }}>
                      <div style={{ fontSize: 11.5, color: 'var(--text-2)' }}>{n.author || 'Analyst'} · {new Date(n.created_at).toLocaleString()}</div>
                      <p style={{ fontSize: 12.5, marginTop: 4 }}>{n.content}</p>
                    </div>
                  ))}
                </>
              )}

              {detailTab === 'ai' && (
                <div className="soc-card" style={{ display: 'grid', gap: 10 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span className="soc-card-title">Gemini AI Security Analysis</span>
                    <button type="button" className="soc-btn soc-btn-primary soc-btn-sm" onClick={handleExplain} disabled={aiLoading}>
                      {aiLoading ? 'Analyzing...' : 'Generate Analysis'}
                    </button>
                  </div>
                  {aiResult?.error && <div className="soc-banner soc-banner-error">{aiResult.error}</div>}
                  {aiResult?.explanation && (
                    <div style={{ display: 'grid', gap: 8, fontSize: 12.5 }}>
                      <div><strong>Summary:</strong> {aiResult.explanation.alert_summary}</div>
                      <div><strong>Correlated Context:</strong> {aiResult.explanation.correlated_context}</div>
                      <div><strong>Potential Impact:</strong> {aiResult.explanation.potential_impact}</div>
                      <div><strong>Incident Draft:</strong> {aiResult.explanation.incident_summary_draft}</div>
                      <div>
                        <strong>Recommended Steps:</strong>
                        <ol style={{ paddingLeft: 18, marginTop: 4 }}>{(aiResult.explanation.investigation_steps || []).map((s, i) => <li key={i}>{s}</li>)}</ol>
                      </div>
                      <div style={{ fontSize: 11.5, color: 'var(--text-2)' }}>{aiResult.explanation.ai_disclaimer}</div>
                    </div>
                  )}
                </div>
              )}

              {detailTab === 'history' && (
                <div className="soc-timeline">
                  {(selected.history || []).map((h) => (
                    <div key={h.id} className="soc-timeline-item">
                      <div style={{ fontSize: 11.5, color: 'var(--text-2)' }}>{new Date(h.timestamp).toLocaleString()} · {h.event_type}</div>
                      <div style={{ fontSize: 12.5, marginTop: 4 }}>{h.summary}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
