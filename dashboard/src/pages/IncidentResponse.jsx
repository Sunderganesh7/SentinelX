import { useState, useEffect, useCallback, useMemo } from 'react'
import ReactECharts from 'echarts-for-react'
import { Siren } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import { base, axisStyle, baseTooltip } from '../utils/echarts'
import {
  getIncidentStatistics,
  getIncidents,
  createIncident,
  getIncident,
  updateIncident,
  assignIncident,
  addIncidentNote,
  addIncidentEvidence,
  explainIncident,
  downloadIncidentReport,
} from '../api/client'
import './IncidentResponse.css'

const SEVERITIES = ['All', 'critical', 'high', 'medium', 'low']
const STATUSES = ['All', 'Open', 'Investigating', 'Contained', 'Resolved', 'Closed']
const INCIDENT_STATUSES = ['Open', 'Investigating', 'Contained', 'Resolved', 'Closed']
const CATEGORIES = [
  'All',
  'port_scan',
  'brute_force',
  'traffic_flood',
  'network_behavior',
  'ml_intrusion',
  'ioc_match',
  'manual',
]

const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 }

/* ── Crisp Inline SVG Icons (Enterprise SOC Aesthetic) ──────────────────── */
const Icon = {
  Shield: () => (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path d="M9 12l2 2 4-4" />
    </svg>
  ),
  Plus: () => (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round">
      <path d="M12 5v14M5 12h14" />
    </svg>
  ),
  Refresh: () => (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M23 4v6h-6" />
      <path d="M1 20v-6h6" />
      <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15" />
    </svg>
  ),
  Search: () => (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
      <circle cx="11" cy="11" r="8" />
      <path d="M21 21l-4.35-4.35" />
    </svg>
  ),
  Close: () => (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
      <path d="M18 6L6 18M6 6l12 12" />
    </svg>
  ),
  Download: () => (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <polyline points="7 10 12 15 17 10" />
      <line x1="12" y1="15" x2="12" y2="3" />
    </svg>
  ),
  Sparkles: () => (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 3l1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2z" />
    </svg>
  ),
  Alert: () => (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
      <line x1="12" y1="9" x2="12" y2="13" />
      <line x1="12" y1="17" x2="12.01" y2="17" />
    </svg>
  ),
  Activity: () => (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
    </svg>
  ),
  Layers: () => (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <polygon points="12 2 2 7 12 12 22 7 12 2" />
      <polyline points="2 17 12 22 22 17" />
      <polyline points="2 12 12 17 22 12" />
    </svg>
  ),
  Sort: ({ dir }) => (
    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round">
      {dir === 'asc' ? <path d="M12 19V5M5 12l7-7 7 7" /> : dir === 'desc' ? <path d="M12 5v14M5 12l7 7 7-7" /> : <path d="M7 15l5 5 5-5M7 9l5-5 5 5" />}
    </svg>
  ),
}

function sevClass(sev) {
  if (sev === 'critical') return 'soc-sev-critical'
  if (sev === 'high') return 'soc-sev-high'
  if (sev === 'medium') return 'soc-sev-medium'
  return 'soc-sev-low'
}

function statusClass(st) {
  if (st === 'Open') return 'soc-st-open'
  if (st === 'Investigating') return 'soc-st-investigating'
  if (st === 'Contained') return 'soc-st-contained'
  return 'soc-st-resolved'
}

function initials(name) {
  if (!name) return '?'
  return name
    .split(/[\s-_]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0].toUpperCase())
    .join('')
}

export default function IncidentResponse({ backendStatus }) {
  const [stats, setStats] = useState(null)
  const [incidents, setIncidents] = useState([])
  const [total, setTotal] = useState(0)
  const [totalPages, setTotalPages] = useState(0)
  const [page, setPage] = useState(1)

  // Filters & sorting
  const [severity, setSeverity] = useState('All')
  const [statusFilter, setStatusFilter] = useState('All')
  const [category, setCategory] = useState('All')
  const [search, setSearch] = useState('')
  const [sortBy, setSortBy] = useState('updated_at')
  const [sortDir, setSortDir] = useState('desc')

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [actionMsg, setActionMsg] = useState('')

  // Create incident slide-out drawer
  const [showCreate, setShowCreate] = useState(false)
  const [createForm, setCreateForm] = useState({
    source_type: 'manual',
    title: '',
    description: '',
    category: 'manual',
    severity: 'medium',
    assigned_to: '',
    ids_alert_id: '',
    inference_id: '',
  })
  const [creating, setCreating] = useState(false)

  // Investigation workspace drawer
  const [selected, setSelected] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [activeTab, setActiveTab] = useState('overview')

  const [editStatus, setEditStatus] = useState('Open')
  const [editSeverity, setEditSeverity] = useState('medium')
  const [editResolution, setEditResolution] = useState('')
  const [assignName, setAssignName] = useState('')
  const [noteAuthor, setNoteAuthor] = useState('')
  const [noteContent, setNoteContent] = useState('')
  const [evType, setEvType] = useState('ioc')
  const [evRef, setEvRef] = useState('')
  const [evSummary, setEvSummary] = useState('')
  const [evActor, setEvActor] = useState('')

  const [aiResult, setAiResult] = useState(null)
  const [aiLoading, setAiLoading] = useState(false)
  const [pdfLoading, setPdfLoading] = useState(false)

  const loadData = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const [stData, listData] = await Promise.all([
        getIncidentStatistics(),
        getIncidents({
          severity,
          status: statusFilter,
          category,
          search,
          page,
          perPage: 15,
        }),
      ])
      setStats(stData)
      setIncidents(listData.items || [])
      setTotal(listData.total || 0)
      setTotalPages(listData.total_pages || 0)
    } catch (err) {
      setError(err.message || 'Failed to load security incidents')
    } finally {
      setLoading(false)
    }
  }, [severity, statusFilter, category, search, page])

  useEffect(() => {
    loadData()
  }, [loadData])

  // Escape key closes active drawer
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') {
        if (showCreate) setShowCreate(false)
        else if (selected) setSelected(null)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [showCreate, selected])

  const openDetail = async (incidentId) => {
    setDetailLoading(true)
    setActiveTab('overview')
    setAiResult(null)
    setError('')
    try {
      const detail = await getIncident(incidentId)
      setSelected(detail)
      setEditStatus(detail.status)
      setEditSeverity(detail.severity)
      setEditResolution(detail.resolution_summary || '')
      setAssignName(detail.assigned_to || '')
    } catch (err) {
      setError(err.message || 'Failed to load incident details')
    } finally {
      setDetailLoading(false)
    }
  }

  const handleSort = (col) => {
    if (sortBy === col) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    } else {
      setSortBy(col)
      setSortDir('desc')
    }
  }

  const sortedIncidents = useMemo(() => {
    const copy = [...incidents]
    copy.sort((a, b) => {
      let va = a[sortBy] ?? ''
      let vb = b[sortBy] ?? ''
      if (sortBy === 'severity') {
        va = SEVERITY_ORDER[va] || 0
        vb = SEVERITY_ORDER[vb] || 0
      } else if (sortBy === 'updated_at' || sortBy === 'created_at') {
        va = new Date(va).getTime() || 0
        vb = new Date(vb).getTime() || 0
      } else {
        va = String(va).toLowerCase()
        vb = String(vb).toLowerCase()
      }
      if (va < vb) return sortDir === 'asc' ? -1 : 1
      if (va > vb) return sortDir === 'asc' ? 1 : -1
      return 0
    })
    return copy
  }, [incidents, sortBy, sortDir])

  const hasActiveFilters = severity !== 'All' || statusFilter !== 'All' || category !== 'All' || search.trim() !== ''

  const resetFilters = () => {
    setSeverity('All')
    setStatusFilter('All')
    setCategory('All')
    setSearch('')
    setPage(1)
  }

  const handleCreate = async (e) => {
    e.preventDefault()
    setCreating(true)
    setError('')
    setActionMsg('')
    try {
      const payload = {
        title: createForm.title.trim(),
        description: createForm.description.trim(),
        category: createForm.category,
        severity: createForm.severity,
        assigned_to: createForm.assigned_to.trim() || null,
      }
      if (createForm.source_type === 'ids_alert' && createForm.ids_alert_id.trim()) {
        payload.ids_alert_id = createForm.ids_alert_id.trim()
      }
      if (createForm.source_type === 'ml_inference' && createForm.inference_id.trim()) {
        payload.inference_id = Number(createForm.inference_id.trim())
      }
      const created = await createIncident(payload)
      setShowCreate(false)
      setCreateForm({
        source_type: 'manual',
        title: '',
        description: '',
        category: 'manual',
        severity: 'medium',
        assigned_to: '',
        ids_alert_id: '',
        inference_id: '',
      })
      setActionMsg(`Created incident ${created.incident_id}`)
      await loadData()
      await openDetail(created.incident_id)
    } catch (err) {
      setError(err.message || 'Failed to create incident')
    } finally {
      setCreating(false)
    }
  }

  const handleUpdateIncident = async (e) => {
    e.preventDefault()
    if (!selected) return
    setError('')
    setActionMsg('')
    try {
      const updated = await updateIncident(selected.incident_id, {
        status: editStatus,
        severity: editSeverity,
        resolution_summary: editResolution.trim() || null,
      })
      setSelected(updated)
      setActionMsg(`Updated ${updated.incident_id} → ${updated.status} (${updated.severity})`)
      await loadData()
    } catch (err) {
      setError(err.message || 'Failed to update incident')
    }
  }

  const handleAssign = async (e) => {
    e.preventDefault()
    if (!selected || !assignName.trim()) return
    setError('')
    setActionMsg('')
    try {
      const updated = await assignIncident(selected.incident_id, {
        assigned_to: assignName.trim(),
      })
      setSelected(updated)
      setActionMsg(`Assigned ${updated.incident_id} to ${assignName.trim()}`)
      await loadData()
    } catch (err) {
      setError(err.message || 'Failed to assign incident')
    }
  }

  const handleAddNote = async (e) => {
    e.preventDefault()
    if (!selected || !noteContent.trim()) return
    setError('')
    try {
      const updated = await addIncidentNote(selected.incident_id, {
        author: noteAuthor.trim() || null,
        content: noteContent.trim(),
      })
      setSelected(updated)
      setNoteContent('')
      setActionMsg('Investigation note recorded')
    } catch (err) {
      setError(err.message || 'Failed to add note')
    }
  }

  const handleAddEvidence = async (e) => {
    e.preventDefault()
    if (!selected || !evRef.trim() || !evSummary.trim()) return
    setError('')
    try {
      const updated = await addIncidentEvidence(selected.incident_id, {
        evidence_type: evType,
        reference_id: evRef.trim(),
        summary: evSummary.trim(),
        added_by: evActor.trim() || null,
      })
      setSelected(updated)
      setEvRef('')
      setEvSummary('')
      setActionMsg('Evidence reference attached')
    } catch (err) {
      setError(err.message || 'Failed to attach evidence')
    }
  }

  const handleExplain = async () => {
    if (!selected) return
    setAiLoading(true)
    setActiveTab('gemini')
    setError('')
    try {
      const res = await explainIncident(selected.incident_id)
      setAiResult(res)
    } catch (err) {
      setError(err.message || 'Failed to generate Gemini explanation')
    } finally {
      setAiLoading(false)
    }
  }

  const handleDownloadPdf = async () => {
    if (!selected) return
    setPdfLoading(true)
    setError('')
    try {
      await downloadIncidentReport(selected.incident_id)
      setActionMsg(`Downloaded ${selected.incident_id}_report.pdf`)
    } catch (err) {
      setError(err.message || 'Failed to download PDF report')
    } finally {
      setPdfLoading(false)
    }
  }

  // Real metrics derived strictly from backend statistics
  const sevCounts = stats?.severity_counts || { critical: 0, high: 0, medium: 0, low: 0 }
  const statusCounts = stats?.status_counts || { Open: 0, Investigating: 0, Contained: 0, Resolved: 0, Closed: 0 }
  const catCounts = stats?.category_counts || {}
  const trends = stats?.trends || []

  const severityOption = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 26 },
    xAxis: { ...axisStyle, type: 'category', data: ['critical', 'high', 'medium', 'low'] },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [
      {
        type: 'bar',
        barWidth: '46%',
        data: [
          { value: sevCounts.critical || 0, itemStyle: { color: '#ff4444', borderRadius: [5, 5, 0, 0] } },
          { value: sevCounts.high || 0, itemStyle: { color: '#ff8c00', borderRadius: [5, 5, 0, 0] } },
          { value: sevCounts.medium || 0, itemStyle: { color: '#fbbf24', borderRadius: [5, 5, 0, 0] } },
          { value: sevCounts.low || 0, itemStyle: { color: '#64748b', borderRadius: [5, 5, 0, 0] } },
        ],
      },
    ],
  })

  const catKeys = Object.keys(catCounts)
  const categoryOption = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 14, right: 16, top: 18, bottom: 14, containLabel: true },
    xAxis: {
      ...axisStyle,
      type: 'category',
      data: catKeys.length ? catKeys : ['none'],
      axisLabel: { ...axisStyle.axisLabel, rotate: 0, interval: 0, width: 72, overflow: 'truncate' },
    },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [
      {
        type: 'bar',
        barWidth: '46%',
        data: catKeys.length ? catKeys.map((k) => catCounts[k]) : [0],
        itemStyle: { color: '#00d4ff', borderRadius: [5, 5, 0, 0] },
      },
    ],
  })

  const trendOption = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 26 },
    xAxis: {
      ...axisStyle,
      type: 'category',
      data: trends.length ? trends.map((t) => t.date) : ['No data'],
    },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [
      {
        type: 'line',
        smooth: true,
        symbolSize: 6,
        data: trends.length ? trends.map((t) => t.count) : [0],
        lineStyle: { color: '#00ff88', width: 2 },
        itemStyle: { color: '#00ff88' },
        areaStyle: { color: 'rgba(0, 255, 136, 0.12)' },
      },
    ],
  })

  return (
    <div className="soc-page">
      {/* ── Header ──────────────────────────────────────────────────────── */}
      <PageHeader
        moduleId="incidents"
        eyebrow="Command Center"
        title="Incident Response & Case Management"
        subtitle="Enterprise SOC Case Triage · IDS/ML Escalation · Gemini Advisory · Audit & PDF"
        icon={Siren}
        statusText={backendStatus === 'offline' ? 'Backend Offline' : 'SOC Engine Connected'}
        statusTone={backendStatus === 'offline' ? 'offline' : 'online'}
        actions={
          <div className="soc-header-actions">
            <button
              type="button"
              className="soc-btn soc-btn-secondary"
              onClick={loadData}
              disabled={loading}
            >
              <Icon.Refresh />
              Refresh
            </button>
            <button
              type="button"
              className="soc-btn soc-btn-primary"
              onClick={() => setShowCreate(true)}
              data-testid="toggle-create-incident"
            >
              <Icon.Plus />
              New Incident
            </button>
          </div>
        }
      />

      {/* ── Notifications ───────────────────────────────────────────────── */}
      {error && (
        <div className="soc-banner soc-banner-error" role="alert">
          <span>{error}</span>
          <button type="button" className="soc-banner-close" onClick={() => setError('')} aria-label="Dismiss error">
            <Icon.Close />
          </button>
        </div>
      )}

      {actionMsg && (
        <div className="soc-banner soc-banner-success" role="status">
          <span>{actionMsg}</span>
          <button type="button" className="soc-banner-close" onClick={() => setActionMsg('')} aria-label="Dismiss message">
            <Icon.Close />
          </button>
        </div>
      )}

      {/* ── KPI Cards (Total, Open, Investigating, Critical) ────────────── */}
      <div className="soc-kpi-grid">
        {loading && !stats ? (
          [0, 1, 2, 3].map((idx) => (
            <div className="soc-kpi-card" key={idx}>
              <div className="soc-skeleton" style={{ height: 14, width: '55%' }} />
              <div className="soc-skeleton" style={{ height: 32, width: '38%' }} />
              <div className="soc-skeleton" style={{ height: 12, width: '75%' }} />
            </div>
          ))
        ) : (
          <>
            <div className="soc-kpi-card" style={{ '--kpi-accent': '#00d4ff' }}>
              <div className="soc-kpi-top">
                <span className="soc-kpi-label">Total Incidents</span>
                <span className="soc-kpi-icon"><Icon.Layers /></span>
              </div>
              <div className="soc-kpi-value">{stats?.total_incidents ?? 0}</div>
              <div className="soc-kpi-sub">
                {(statusCounts.Resolved || 0) + (statusCounts.Closed || 0)} resolved / closed
              </div>
            </div>

            <div className="soc-kpi-card" style={{ '--kpi-accent': '#ff8c00' }}>
              <div className="soc-kpi-top">
                <span className="soc-kpi-label">Open Incidents</span>
                <span className="soc-kpi-icon"><Icon.Alert /></span>
              </div>
              <div className="soc-kpi-value">{statusCounts.Open ?? 0}</div>
              <div className="soc-kpi-sub">{stats?.open_count ?? 0} total active cases</div>
            </div>

            <div className="soc-kpi-card" style={{ '--kpi-accent': '#a855f7' }}>
              <div className="soc-kpi-top">
                <span className="soc-kpi-label">Investigating</span>
                <span className="soc-kpi-icon"><Icon.Activity /></span>
              </div>
              <div className="soc-kpi-value">{statusCounts.Investigating ?? 0}</div>
              <div className="soc-kpi-sub">{statusCounts.Contained ?? 0} contained</div>
            </div>

            <div className="soc-kpi-card" style={{ '--kpi-accent': '#ff4444' }}>
              <div className="soc-kpi-top">
                <span className="soc-kpi-label">Critical Severity</span>
                <span className="soc-kpi-icon"><Icon.Shield /></span>
              </div>
              <div className="soc-kpi-value">{sevCounts.critical ?? 0}</div>
              <div className="soc-kpi-sub">{sevCounts.high ?? 0} high severity</div>
            </div>
          </>
        )}
      </div>

      {/* ── Interactive Charts ──────────────────────────────────────────── */}
      <div className="soc-charts-grid">
        <div className="soc-card">
          <div className="soc-card-header">
            <span className="soc-card-title">Severity Breakdown</span>
            <span className="soc-card-hint">Click bar to filter</span>
          </div>
          <ReactECharts
            option={severityOption}
            style={{ height: 210 }}
            onEvents={{
              click: (params) => {
                if (params?.name && SEVERITIES.includes(params.name)) {
                  setSeverity((prev) => (prev === params.name ? 'All' : params.name))
                  setPage(1)
                }
              },
            }}
          />
        </div>

        <div className="soc-card">
          <div className="soc-card-header">
            <span className="soc-card-title">Category Distribution</span>
            <span className="soc-card-hint">Click bar to filter</span>
          </div>
          <ReactECharts
            option={categoryOption}
            style={{ height: 210 }}
            onEvents={{
              click: (params) => {
                if (params?.name && params.name !== 'none') {
                  setCategory((prev) => (prev === params.name ? 'All' : params.name))
                  setPage(1)
                }
              },
            }}
          />
        </div>

        <div className="soc-card">
          <div className="soc-card-header">
            <span className="soc-card-title">Incident Velocity (Daily)</span>
            <span className="soc-card-hint">Last 14 active days</span>
          </div>
          <ReactECharts option={trendOption} style={{ height: 210 }} />
        </div>
      </div>

      {/* ── Filter & Search Toolbar ─────────────────────────────────────── */}
      <div className="soc-toolbar">
        <div className="soc-search-wrap">
          <span className="soc-search-icon"><Icon.Search /></span>
          <input
            className="soc-input soc-search-input"
            placeholder="Search by incident ID, title, description, or source reference..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value)
              setPage(1)
            }}
          />
        </div>

        <div className="soc-filter-group">
          <label className="soc-field-label" htmlFor="soc-filter-sev">Severity</label>
          <select
            id="soc-filter-sev"
            className="soc-select"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value)
              setPage(1)
            }}
          >
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>

        <div className="soc-filter-group">
          <label className="soc-field-label" htmlFor="soc-filter-st">Status</label>
          <select
            id="soc-filter-st"
            className="soc-select"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value)
              setPage(1)
            }}
          >
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>

        <div className="soc-filter-group">
          <label className="soc-field-label" htmlFor="soc-filter-cat">Category</label>
          <select
            id="soc-filter-cat"
            className="soc-select"
            value={category}
            onChange={(e) => {
              setCategory(e.target.value)
              setPage(1)
            }}
          >
            {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </div>

        {hasActiveFilters && (
          <button type="button" className="soc-btn soc-btn-ghost" onClick={resetFilters}>
            Clear Filters
          </button>
        )}
      </div>

      {/* ── Sortable Incident Table ─────────────────────────────────────── */}
      <div className="soc-table-card">
        {loading ? (
          <div style={{ padding: 18, display: 'grid', gap: 10 }}>
            {[0, 1, 2, 3, 4].map((r) => (
              <div key={r} className="soc-skeleton" style={{ height: 38, width: '100%' }} />
            ))}
          </div>
        ) : sortedIncidents.length === 0 ? (
          <div className="soc-empty">
            <div className="soc-empty-icon"><Icon.Shield /></div>
            <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text)' }}>
              {hasActiveFilters ? 'No incidents match your active filters' : 'No security incidents recorded yet'}
            </div>
            <div style={{ fontSize: 12.5, maxWidth: 460 }}>
              {hasActiveFilters
                ? 'Try clearing one or more filters or broadening your search query.'
                : 'Create a manual incident case or escalate an alert directly from Intrusion Detection.'}
            </div>
            <div style={{ display: 'flex', gap: 10, marginTop: 6 }}>
              {hasActiveFilters && (
                <button type="button" className="soc-btn soc-btn-secondary" onClick={resetFilters}>
                  Reset Filters
                </button>
              )}
              <button type="button" className="soc-btn soc-btn-primary" onClick={() => setShowCreate(true)}>
                <Icon.Plus />
                Create Incident
              </button>
            </div>
          </div>
        ) : (
          <div className="soc-table-scroll">
            <table className="soc-table">
              <thead>
                <tr>
                  {[
                    ['incident_id', 'Incident ID'],
                    ['title', 'Title'],
                    ['category', 'Category'],
                    ['severity', 'Severity'],
                    ['status', 'Status'],
                    ['source_type', 'Source'],
                    ['assigned_to', 'Assigned To'],
                    ['updated_at', 'Last Updated'],
                  ].map(([col, label]) => (
                    <th key={col} className="soc-th-sortable" onClick={() => handleSort(col)}>
                      <span className="soc-th-inner">
                        {label}
                        <Icon.Sort dir={sortBy === col ? sortDir : null} />
                      </span>
                    </th>
                  ))}
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {sortedIncidents.map((inc) => (
                  <tr
                    key={inc.incident_id}
                    className={selected?.incident_id === inc.incident_id ? 'selected' : ''}
                    onClick={() => openDetail(inc.incident_id)}
                  >
                    <td><span className="soc-mono-id">{inc.incident_id}</span></td>
                    <td style={{ fontWeight: 600 }}>{inc.title}</td>
                    <td style={{ color: 'var(--text-2)' }}>{inc.category}</td>
                    <td><span className={`soc-pill ${sevClass(inc.severity)}`}>{inc.severity}</span></td>
                    <td><span className={`soc-pill ${statusClass(inc.status)}`}>{inc.status}</span></td>
                    <td style={{ color: 'var(--text-2)', fontSize: 12 }}>
                      {inc.source_type}
                      {inc.source_ref ? ` (${inc.source_ref})` : ''}
                    </td>
                    <td>
                      {inc.assigned_to ? (
                        <span className="soc-assignee">
                          <span className="soc-avatar">{initials(inc.assigned_to)}</span>
                          {inc.assigned_to}
                        </span>
                      ) : (
                        <span style={{ color: 'var(--text-3)' }}>Unassigned</span>
                      )}
                    </td>
                    <td style={{ color: 'var(--text-2)', fontSize: 12, whiteSpace: 'nowrap' }}>
                      {new Date(inc.updated_at).toLocaleString()}
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        className="soc-btn soc-btn-secondary soc-btn-sm"
                        onClick={() => openDetail(inc.incident_id)}
                      >
                        Investigate
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {totalPages > 1 && (
          <div className="soc-pagination">
            <span>
              Showing page <strong>{page}</strong> of <strong>{totalPages}</strong> ({total} total incidents)
            </span>
            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                className="soc-btn soc-btn-secondary soc-btn-sm"
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
              >
                Previous
              </button>
              <button
                type="button"
                className="soc-btn soc-btn-secondary soc-btn-sm"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {/* ── Slide-out Drawer: Create Security Incident ──────────────────── */}
      {showCreate && (
        <div className="soc-backdrop" onClick={() => setShowCreate(false)}>
          <div className="soc-drawer" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Create Security Incident">
            <div className="soc-drawer-header">
              <div>
                <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text)' }}>Create Security Incident</h2>
                <p style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 3 }}>
                  Open a manual SOC case or escalate an existing IDS alert or ML inference
                </p>
              </div>
              <button type="button" className="soc-btn soc-btn-ghost soc-btn-sm" onClick={() => setShowCreate(false)}>
                <Icon.Close />
              </button>
            </div>

            <form id="soc-create-form" className="soc-drawer-body" onSubmit={handleCreate}>
              <div>
                <span className="soc-field-label" style={{ display: 'block', marginBottom: 6 }}>Incident Source</span>
                <div className="soc-segmented">
                  {[
                    ['manual', 'Manual Case'],
                    ['ids_alert', 'Link IDS Alert'],
                    ['ml_inference', 'Link ML Inference'],
                  ].map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      className={`soc-seg-btn ${createForm.source_type === val ? 'active' : ''}`}
                      onClick={() => setCreateForm({ ...createForm, source_type: val })}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {createForm.source_type === 'ids_alert' && (
                <div>
                  <label className="soc-field-label">IDS Alert ID</label>
                  <input
                    className="soc-input"
                    style={{ marginTop: 5 }}
                    placeholder="e.g. IDS_..."
                    value={createForm.ids_alert_id}
                    onChange={(e) => setCreateForm({ ...createForm, ids_alert_id: e.target.value })}
                    required
                  />
                </div>
              )}

              {createForm.source_type === 'ml_inference' && (
                <div>
                  <label className="soc-field-label">ML Inference ID</label>
                  <input
                    className="soc-input"
                    style={{ marginTop: 5 }}
                    type="number"
                    min={1}
                    placeholder="e.g. 1"
                    value={createForm.inference_id}
                    onChange={(e) => setCreateForm({ ...createForm, inference_id: e.target.value })}
                    required
                  />
                </div>
              )}

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                <div>
                  <label className="soc-field-label">Severity</label>
                  <select
                    className="soc-select"
                    style={{ marginTop: 5 }}
                    value={createForm.severity}
                    onChange={(e) => setCreateForm({ ...createForm, severity: e.target.value })}
                  >
                    <option value="low">low</option>
                    <option value="medium">medium</option>
                    <option value="high">high</option>
                    <option value="critical">critical</option>
                  </select>
                </div>

                <div>
                  <label className="soc-field-label">Category</label>
                  <select
                    className="soc-select"
                    style={{ marginTop: 5 }}
                    value={createForm.category}
                    onChange={(e) => setCreateForm({ ...createForm, category: e.target.value })}
                  >
                    {CATEGORIES.filter((c) => c !== 'All').map((c) => (
                      <option key={c} value={c}>{c}</option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="soc-field-label">Assign Analyst (Optional)</label>
                <input
                  className="soc-input"
                  style={{ marginTop: 5 }}
                  placeholder="e.g. Tier2-Analyst"
                  value={createForm.assigned_to}
                  onChange={(e) => setCreateForm({ ...createForm, assigned_to: e.target.value })}
                />
              </div>

              <div>
                <label className="soc-field-label">Incident Title</label>
                <input
                  className="soc-input"
                  style={{ marginTop: 5 }}
                  placeholder="Brief, factual incident title (min 3 chars)"
                  value={createForm.title}
                  onChange={(e) => setCreateForm({ ...createForm, title: e.target.value })}
                  required
                  minLength={3}
                />
              </div>

              <div>
                <label className="soc-field-label">Description &amp; Initial Evidence</label>
                <textarea
                  className="soc-textarea"
                  style={{ marginTop: 5 }}
                  rows={4}
                  placeholder="Describe observed indicators, affected hosts, and context (min 5 chars)"
                  value={createForm.description}
                  onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })}
                  required
                  minLength={5}
                />
              </div>
            </form>

            <div className="soc-drawer-footer">
              <button type="button" className="soc-btn soc-btn-ghost" onClick={() => setShowCreate(false)}>
                Cancel
              </button>
              <button type="submit" form="soc-create-form" className="soc-btn soc-btn-primary" disabled={creating}>
                {creating ? 'Creating...' : 'Create Incident'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── Slide-out Investigation Workspace (5 Tabs) ──────────────────── */}
      {(detailLoading || selected) && (
        <div className="soc-backdrop" onClick={() => setSelected(null)}>
          <div className="soc-drawer soc-drawer-wide" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Incident Investigation Workspace">
            {detailLoading && !selected ? (
              <div className="soc-drawer-body">
                <div className="soc-skeleton" style={{ height: 42, width: '65%' }} />
                <div className="soc-skeleton" style={{ height: 120, width: '100%' }} />
                <div className="soc-skeleton" style={{ height: 220, width: '100%' }} />
              </div>
            ) : (
              selected && (
                <>
                  <div className="soc-drawer-header">
                    <div style={{ minWidth: 0 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span className="soc-mono-id">{selected.incident_id}</span>
                        <span className={`soc-pill ${sevClass(selected.severity)}`}>{selected.severity}</span>
                        <span className={`soc-pill ${statusClass(selected.status)}`}>{selected.status}</span>
                        <span className="soc-pill soc-sev-low">{selected.category}</span>
                      </div>
                      <h2 style={{ fontSize: 17, fontWeight: 700, color: 'var(--text)', marginTop: 8 }}>
                        {selected.title}
                      </h2>
                    </div>

                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', flexShrink: 0 }}>
                      <button
                        type="button"
                        className="soc-btn soc-btn-secondary soc-btn-sm"
                        onClick={handleExplain}
                        disabled={aiLoading}
                      >
                        <Icon.Sparkles />
                        {aiLoading ? 'Analyzing...' : 'Explain Incident'}
                      </button>
                      <button
                        type="button"
                        className="soc-btn soc-btn-primary soc-btn-sm"
                        onClick={handleDownloadPdf}
                        disabled={pdfLoading}
                      >
                        <Icon.Download />
                        {pdfLoading ? 'Generating...' : 'Download PDF Report'}
                      </button>
                      <button
                        type="button"
                        className="soc-btn soc-btn-ghost soc-btn-sm"
                        onClick={() => setSelected(null)}
                        aria-label="Close workspace"
                      >
                        <Icon.Close />
                      </button>
                    </div>
                  </div>

                  {/* ── 5 Workspace Tabs ───────────────────────────────── */}
                  <div className="soc-tabs" role="tablist">
                    {[
                      ['overview', 'Overview', null],
                      ['evidence', 'Evidence', selected.evidence?.length || 0],
                      ['timeline', 'Timeline', selected.timeline?.length || 0],
                      ['notes', 'Notes', selected.notes?.length || 0],
                      ['gemini', 'Gemini Explanation', null],
                    ].map(([id, label, count]) => (
                      <button
                        key={id}
                        type="button"
                        role="tab"
                        aria-selected={activeTab === id}
                        className={`soc-tab ${activeTab === id ? 'active' : ''}`}
                        onClick={() => setActiveTab(id)}
                      >
                        {label}
                        {count !== null && <span className="soc-tab-count">{count}</span>}
                      </button>
                    ))}
                  </div>

                  <div className="soc-drawer-body">
                    {/* TAB 1: OVERVIEW */}
                    {activeTab === 'overview' && (
                      <>
                        <div className="soc-meta-grid">
                          <div className="soc-meta-box">
                            <div className="soc-field-label">Source</div>
                            <div className="soc-meta-val">{selected.source_type}</div>
                          </div>
                          <div className="soc-meta-box">
                            <div className="soc-field-label">Source Ref</div>
                            <div className="soc-meta-val">{selected.source_ref || 'Manual'}</div>
                          </div>
                          <div className="soc-meta-box">
                            <div className="soc-field-label">Assigned Analyst</div>
                            <div className="soc-meta-val">{selected.assigned_to || 'Unassigned'}</div>
                          </div>
                          <div className="soc-meta-box">
                            <div className="soc-field-label">Created</div>
                            <div className="soc-meta-val">{new Date(selected.created_at).toLocaleString()}</div>
                          </div>
                        </div>

                        <div className="soc-card">
                          <div className="soc-card-header">
                            <span className="soc-card-title">Incident Description</span>
                          </div>
                          <p style={{ fontSize: 13, lineHeight: 1.6, color: 'var(--text)' }}>{selected.description}</p>
                        </div>

                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 14 }}>
                          <form className="soc-card" onSubmit={handleUpdateIncident} style={{ display: 'grid', gap: 10 }}>
                            <div className="soc-card-title">Triage Status &amp; Resolution</div>
                            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                              <div>
                                <label className="soc-field-label">Status</label>
                                <select
                                  className="soc-select"
                                  style={{ marginTop: 4 }}
                                  value={editStatus}
                                  onChange={(e) => setEditStatus(e.target.value)}
                                >
                                  {INCIDENT_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
                                </select>
                              </div>
                              <div>
                                <label className="soc-field-label">Severity</label>
                                <select
                                  className="soc-select"
                                  style={{ marginTop: 4 }}
                                  value={editSeverity}
                                  onChange={(e) => setEditSeverity(e.target.value)}
                                >
                                  <option value="low">low</option>
                                  <option value="medium">medium</option>
                                  <option value="high">high</option>
                                  <option value="critical">critical</option>
                                </select>
                              </div>
                            </div>
                            <div>
                              <label className="soc-field-label">Resolution Summary</label>
                              <textarea
                                className="soc-textarea"
                                style={{ marginTop: 4 }}
                                rows={3}
                                placeholder="Document containment, root cause, and remediation steps..."
                                value={editResolution}
                                onChange={(e) => setEditResolution(e.target.value)}
                              />
                            </div>
                            <button type="submit" className="soc-btn soc-btn-primary">
                              Save Status / Resolution
                            </button>
                          </form>

                          <form className="soc-card" onSubmit={handleAssign} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                            <div className="soc-card-title">Analyst Assignment</div>
                            <p style={{ fontSize: 12.5, color: 'var(--text-2)' }}>
                              Current assignee: <strong style={{ color: 'var(--text)' }}>{selected.assigned_to || 'Unassigned'}</strong>
                            </p>
                            <div>
                              <label className="soc-field-label">Analyst Handle / Name</label>
                              <input
                                className="soc-input"
                                style={{ marginTop: 4 }}
                                placeholder="Enter analyst name..."
                                value={assignName}
                                onChange={(e) => setAssignName(e.target.value)}
                                required
                              />
                            </div>
                            <button type="submit" className="soc-btn soc-btn-secondary" style={{ marginTop: 'auto' }}>
                              Assign Incident
                            </button>
                          </form>
                        </div>
                      </>
                    )}

                    {/* TAB 2: EVIDENCE */}
                    {activeTab === 'evidence' && (
                      <>
                        <form className="soc-card" onSubmit={handleAddEvidence} style={{ display: 'grid', gap: 10 }}>
                          <div className="soc-card-title">Attach Evidence Reference</div>
                          <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: 10 }}>
                            <select className="soc-select" value={evType} onChange={(e) => setEvType(e.target.value)}>
                              <option value="ioc">ioc</option>
                              <option value="ids_alert">ids_alert</option>
                              <option value="ml_inference">ml_inference</option>
                              <option value="network_event">network_event</option>
                              <option value="external_ref">external_ref</option>
                            </select>
                            <input
                              className="soc-input"
                              placeholder="Reference ID (e.g. IP, Alert ID, Hash)"
                              value={evRef}
                              onChange={(e) => setEvRef(e.target.value)}
                              required
                            />
                          </div>
                          <input
                            className="soc-input"
                            placeholder="Factual evidence summary..."
                            value={evSummary}
                            onChange={(e) => setEvSummary(e.target.value)}
                            required
                          />
                          <div style={{ display: 'flex', gap: 10 }}>
                            <input
                              className="soc-input"
                              placeholder="Added by (optional)"
                              value={evActor}
                              onChange={(e) => setEvActor(e.target.value)}
                            />
                            <button type="submit" className="soc-btn soc-btn-primary">
                              Attach Evidence
                            </button>
                          </div>
                        </form>

                        {(selected.evidence || []).length === 0 ? (
                          <div className="soc-empty">
                            <div style={{ fontWeight: 600, color: 'var(--text)' }}>No evidence attached yet</div>
                            <div style={{ fontSize: 12 }}>Attach IOCs, log references, IDS alerts, or ML inference IDs above.</div>
                          </div>
                        ) : (
                          <div style={{ display: 'grid', gap: 10 }}>
                            {selected.evidence.map((ev) => (
                              <div key={ev.id} className="soc-card" style={{ padding: '12px 14px' }}>
                                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                    <span className="soc-pill soc-st-investigating">{ev.evidence_type}</span>
                                    <span className="soc-mono-id">{ev.reference_id}</span>
                                  </div>
                                  <span style={{ fontSize: 11, color: 'var(--text-2)' }}>
                                    {new Date(ev.created_at).toLocaleString()}
                                  </span>
                                </div>
                                <p style={{ fontSize: 12.5, marginTop: 8, color: 'var(--text)' }}>{ev.summary}</p>
                              </div>
                            ))}
                          </div>
                        )}
                      </>
                    )}

                    {/* TAB 3: TIMELINE */}
                    {activeTab === 'timeline' && (
                      <div className="soc-timeline">
                        {(selected.timeline || []).map((t) => (
                          <div key={t.id} className="soc-timeline-item">
                            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                              <span className="soc-pill soc-st-contained">{t.event_type}</span>
                              <span style={{ fontSize: 11, color: 'var(--text-2)' }}>
                                {new Date(t.timestamp).toLocaleString()}
                                {t.actor ? ` · ${t.actor}` : ''}
                              </span>
                            </div>
                            <div style={{ fontSize: 12.5, color: 'var(--text)', marginTop: 6 }}>{t.summary}</div>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* TAB 4: NOTES */}
                    {activeTab === 'notes' && (
                      <>
                        <form className="soc-card" onSubmit={handleAddNote} style={{ display: 'grid', gap: 10 }}>
                          <div className="soc-card-title">Add Investigation Note</div>
                          <input
                            className="soc-input"
                            placeholder="Author (optional)"
                            value={noteAuthor}
                            onChange={(e) => setNoteAuthor(e.target.value)}
                          />
                          <textarea
                            className="soc-textarea"
                            rows={3}
                            placeholder="Add investigation note..."
                            value={noteContent}
                            onChange={(e) => setNoteContent(e.target.value)}
                            required
                          />
                          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                            <button type="submit" className="soc-btn soc-btn-primary">
                              Add Note
                            </button>
                          </div>
                        </form>

                        {(selected.notes || []).length === 0 ? (
                          <div className="soc-empty">
                            <div style={{ fontWeight: 600, color: 'var(--text)' }}>No analyst notes yet</div>
                            <div style={{ fontSize: 12 }}>Record triage observations and containment actions above.</div>
                          </div>
                        ) : (
                          <div style={{ display: 'grid', gap: 10 }}>
                            {selected.notes.map((n) => (
                              <div key={n.id} className="soc-card" style={{ padding: '12px 14px' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, color: 'var(--text-2)' }}>
                                  <strong style={{ color: 'var(--cyan)' }}>{n.author || 'SOC Analyst'}</strong>
                                  <span>{new Date(n.created_at).toLocaleString()}</span>
                                </div>
                                <p style={{ fontSize: 12.5, marginTop: 6, color: 'var(--text)', lineHeight: 1.5 }}>{n.content}</p>
                              </div>
                            ))}
                          </div>
                        )}
                      </>
                    )}

                    {/* TAB 5: GEMINI EXPLANATION */}
                    {activeTab === 'gemini' && (
                      <div style={{ display: 'grid', gap: 14 }}>
                        <div className="soc-card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
                          <div>
                            <div className="soc-card-title">Gemini AI Case Advisor (Step 5D)</div>
                            <div style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 3 }}>
                              Generates advisory analysis strictly from recorded case evidence. Cannot alter severity or status.
                            </div>
                          </div>
                          <button
                            type="button"
                            className="soc-btn soc-btn-primary"
                            onClick={handleExplain}
                            disabled={aiLoading}
                          >
                            <Icon.Sparkles />
                            {aiLoading ? 'Analyzing...' : aiResult ? 'Regenerate' : 'Generate Explanation'}
                          </button>
                        </div>

                        {aiLoading && (
                          <div className="soc-card" style={{ display: 'grid', gap: 10 }}>
                            <div className="soc-skeleton" style={{ height: 18, width: '45%' }} />
                            <div className="soc-skeleton" style={{ height: 64, width: '100%' }} />
                            <div className="soc-skeleton" style={{ height: 64, width: '100%' }} />
                          </div>
                        )}

                        {!aiLoading && aiResult?.error && (
                          <div className="soc-banner soc-banner-error">
                            <span>Gemini status ({aiResult.request_status}): {aiResult.error}</span>
                          </div>
                        )}

                        {!aiLoading && aiResult?.explanation && (
                          <div className="soc-card" style={{ display: 'grid', gap: 14, borderColor: 'rgba(0, 212, 255, 0.3)' }}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, color: 'var(--text-2)' }}>
                              <span>Model: <strong style={{ color: 'var(--cyan)' }}>{aiResult.model_used}</strong></span>
                              <span>Status: <strong>{aiResult.request_status}</strong></span>
                            </div>

                            <div>
                              <div className="soc-field-label">Observed Facts Cited</div>
                              <ul style={{ marginTop: 6, paddingLeft: 18, display: 'grid', gap: 4, fontSize: 12.5 }}>
                                {(aiResult.explanation.observed_facts_summary || []).map((item, i) => (
                                  <li key={i}>{item}</li>
                                ))}
                              </ul>
                            </div>

                            <div>
                              <div className="soc-field-label">AI Interpretation</div>
                              <p style={{ marginTop: 5, fontSize: 13, lineHeight: 1.55 }}>{aiResult.explanation.incident_meaning}</p>
                            </div>

                            <div>
                              <div className="soc-field-label">Potential Impact</div>
                              <p style={{ marginTop: 5, fontSize: 13, lineHeight: 1.55 }}>{aiResult.explanation.potential_impact}</p>
                            </div>

                            <div>
                              <div className="soc-field-label">Recommended Response Steps (Advisory)</div>
                              <ol style={{ marginTop: 6, paddingLeft: 18, display: 'grid', gap: 4, fontSize: 12.5 }}>
                                {(aiResult.explanation.recommended_response_steps || []).map((step, i) => (
                                  <li key={i}>{step}</li>
                                ))}
                              </ol>
                            </div>

                            <div style={{ fontSize: 11.5, color: 'var(--text-2)', borderTop: '1px solid var(--border)', paddingTop: 10 }}>
                              {aiResult.explanation.ai_disclaimer}
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </>
              )
            )}
          </div>
        </div>
      )}
    </div>
  )
}
