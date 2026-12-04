import { useState, useEffect, useCallback, useRef } from 'react'
import ReactECharts from 'echarts-for-react'
import { Gauge, Activity } from 'lucide-react'
import PageHeader from '../components/PageHeader'
import { base, axisStyle, baseTooltip } from '../utils/echarts'
import {
  getSecurityPostureOverview,
  getSecurityPostureRisks,
  getSecurityPostureAssets,
  getSecurityPostureRecommendations,
  getSecurityPostureHistory,
  createSecurityPostureSnapshot,
  explainSecurityPosture,
  downloadSecurityPostureReport,
} from '../api/client'
import './IncidentResponse.css'
import soundManager from '../utils/soundManager'

const SEVERITIES = ['All', 'Critical', 'High', 'Medium', 'Low']
const STATUSES = ['All', 'Open', 'Resolved']
const MODULES = ['All', 'Vulnerability', 'Incident', 'Intrusion Detection', 'Network', 'ML Threat', 'Threat Intelligence']

function sevClass(sev) {
  if (sev === 'Critical') return 'soc-sev-critical'
  if (sev === 'High') return 'soc-sev-high'
  if (sev === 'Medium') return 'soc-sev-medium'
  return 'soc-sev-low'
}

function scoreColor(score) {
  if (score >= 90) return '#00ff88'
  if (score >= 75) return '#00d4ff'
  if (score >= 60) return '#fbbf24'
  if (score >= 40) return '#ff8c00'
  return '#ff4444'
}

export default function SecurityPosture({ backendStatus, onOpenNetworkMonitoring }) {
  const [view, setView] = useState('risks')
  const [overview, setOverview] = useState(null)
  const [risks, setRisks] = useState([])
  const [totalRisks, setTotalRisks] = useState(0)
  const [totalPages, setTotalPages] = useState(0)
  const [page, setPage] = useState(1)

  const [severity, setSeverity] = useState('All')
  const [moduleFilter, setModuleFilter] = useState('All')
  const [statusFilter, setStatusFilter] = useState('All')
  const [search, setSearch] = useState('')
  const [sortBy, setSortBy] = useState('risk_score')
  const [sortDir, setSortDir] = useState('desc')

  const [assets, setAssets] = useState([])
  const [recs, setRecs] = useState([])
  const [history, setHistory] = useState([])

  const [selectedRisk, setSelectedRisk] = useState(null)
  const [selectedAsset, setSelectedAsset] = useState(null)
  const [aiResult, setAiResult] = useState(null)
  const [aiLoading, setAiLoading] = useState(false)
  const [snapLoading, setSnapLoading] = useState(false)
  const [pdfLoading, setPdfLoading] = useState(false)

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [actionMsg, setActionMsg] = useState('')
  const snapInFlightRef = useRef(false)
  const aiInFlightRef = useRef(false)

  const loadAll = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const [ov, rk, ast, rc, hist] = await Promise.all([
        getSecurityPostureOverview(),
        getSecurityPostureRisks({
          severity,
          module: moduleFilter,
          status: statusFilter,
          search,
          sortBy,
          sortDir,
          page,
          perPage: 15,
        }),
        getSecurityPostureAssets(),
        getSecurityPostureRecommendations(),
        getSecurityPostureHistory(),
      ])
      setOverview(ov)
      setRisks(rk.items || [])
      setTotalRisks(rk.total || 0)
      setTotalPages(rk.total_pages || 0)
      setAssets(ast || [])
      setRecs(rc || [])
      setHistory(hist || [])
    } catch (err) {
      setError(err.message || 'Failed to load security posture data')
    } finally {
      setLoading(false)
    }
  }, [severity, moduleFilter, statusFilter, search, sortBy, sortDir, page])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') {
        if (selectedRisk) setSelectedRisk(null)
        else if (selectedAsset) setSelectedAsset(null)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [selectedRisk, selectedAsset])

  const handleSort = (col) => {
    if (sortBy === col) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    else {
      setSortBy(col)
      setSortDir('desc')
    }
    setPage(1)
  }

  const handleSnapshot = async () => {
    if (snapInFlightRef.current || snapLoading) return
    snapInFlightRef.current = true
    setSnapLoading(true)
    setError('')
    setActionMsg('')
    try {
      const snap = await createSecurityPostureSnapshot()
      const ts = snap.created_at ? new Date(snap.created_at).toLocaleString() : 'just now'
      setActionMsg(
        `Snapshot ${snap.snapshot_id} captured at ${ts} — Score: ${snap.security_score}/100 (${snap.score_category}), Open: ${snap.open_risks}, Resolved: ${snap.resolved_risks}.`
      )
      soundManager.play('success')
      setView('history')
      await loadAll()
    } catch (err) {
      soundManager.play('error')
      setError(err.message || 'Failed to capture snapshot')
    } finally {
      snapInFlightRef.current = false
      setSnapLoading(false)
    }
  }

  const handleExplain = async () => {
    if (aiInFlightRef.current || aiLoading) return
    aiInFlightRef.current = true
    setAiLoading(true)
    setError('')
    setActionMsg('')
    setAiResult(null)
    try {
      const res = await explainSecurityPosture()
      setAiResult(res)
      if (res.request_status !== 'ok' || !res.explanation) {
        soundManager.play('error')
        setError(res.error || `AI Posture Summary unavailable (status: ${res.request_status}).`)
      } else {
        soundManager.play('success')
        setActionMsg(`AI Posture Summary generated using ${res.model_used} (Observed Score: ${res.observed_score}/100).`)
      }
    } catch (err) {
      soundManager.play('error')
      setError(err.message || 'Gemini security summary failed')
    } finally {
      aiInFlightRef.current = false
      setAiLoading(false)
    }
  }

  const handleDownloadPdf = async () => {
    setPdfLoading(true)
    setError('')
    try {
      await downloadSecurityPostureReport()
      setActionMsg('Downloaded security_posture_report.pdf')
    } catch (err) {
      setError(err.message || 'Failed to download PDF report')
    } finally {
      setPdfLoading(false)
    }
  }

  const scoreVal = overview?.score?.security_score ?? 0
  const scoreCat = overview?.score?.score_category ?? '—'
  const trends = overview?.trends || []

  const gaugeOpt = {
    backgroundColor: 'transparent',
    series: [
      {
        type: 'gauge',
        startAngle: 200,
        endAngle: -20,
        min: 0,
        max: 100,
        radius: '92%',
        progress: { show: true, width: 14, itemStyle: { color: scoreColor(scoreVal) } },
        axisLine: { lineStyle: { width: 14, color: [[1, 'rgba(255,255,255,0.08)']] } },
        axisTick: { show: false },
        splitLine: { show: false },
        axisLabel: { show: false },
        pointer: { show: false },
        detail: {
          valueAnimation: true,
          offsetCenter: [0, '8%'],
          fontSize: 30,
          fontWeight: 700,
          color: '#e2e8f0',
          formatter: '{value}',
        },
        data: [{ value: scoreVal }],
      },
    ],
  }

  const riskDist = overview?.risk_distribution || { Critical: 0, High: 0, Medium: 0, Low: 0 }
  const riskDistOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 26 },
    xAxis: { ...axisStyle, type: 'category', data: ['Critical', 'High', 'Medium', 'Low'] },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [{
      type: 'bar',
      barWidth: '46%',
      data: [
        { value: riskDist.Critical || 0, itemStyle: { color: '#ff4444', borderRadius: [5, 5, 0, 0] } },
        { value: riskDist.High || 0, itemStyle: { color: '#ff8c00', borderRadius: [5, 5, 0, 0] } },
        { value: riskDist.Medium || 0, itemStyle: { color: '#fbbf24', borderRadius: [5, 5, 0, 0] } },
        { value: riskDist.Low || 0, itemStyle: { color: '#64748b', borderRadius: [5, 5, 0, 0] } },
      ],
    }],
  })

  const byMod = overview?.issues_by_module || {}
  const modKeys = Object.keys(byMod)
  const modOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 14, right: 16, top: 18, bottom: 14, containLabel: true },
    xAxis: { ...axisStyle, type: 'category', data: modKeys.length ? modKeys : ['None'], axisLabel: { ...axisStyle.axisLabel, rotate: 0, interval: 0, width: 74, overflow: 'truncate' } },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [{ type: 'bar', barWidth: '46%', data: modKeys.length ? modKeys.map((k) => byMod[k]) : [0], itemStyle: { color: '#00d4ff', borderRadius: [5, 5, 0, 0] } }],
  })

  const trendOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 26 },
    xAxis: { ...axisStyle, type: 'category', data: trends.length ? trends.map((t) => t.timestamp) : ['No snapshots'] },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [
      { name: 'Security Score', type: 'line', smooth: true, data: trends.length ? trends.map((t) => t.security_score) : [0], itemStyle: { color: '#00ff88' } },
      { name: 'Critical+High', type: 'line', smooth: true, data: trends.length ? trends.map((t) => t.critical_high) : [0], itemStyle: { color: '#ff4444' } },
    ],
  })

  const vulnDist = overview?.vulnerability_severity_dist || { Critical: 0, High: 0, Medium: 0, Low: 0 }
  const vulnOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 26 },
    xAxis: { ...axisStyle, type: 'category', data: ['Critical', 'High', 'Medium', 'Low'] },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [{ type: 'bar', barWidth: '46%', data: [vulnDist.Critical || 0, vulnDist.High || 0, vulnDist.Medium || 0, vulnDist.Low || 0], itemStyle: { color: '#a855f7', borderRadius: [5, 5, 0, 0] } }],
  })

  const incDist = overview?.incident_status_dist || { Open: 0, Investigating: 0, Contained: 0, Resolved: 0, Closed: 0 }
  const incOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 26 },
    xAxis: { ...axisStyle, type: 'category', data: Object.keys(incDist) },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [{ type: 'bar', barWidth: '46%', data: Object.values(incDist), itemStyle: { color: '#38bdf8', borderRadius: [5, 5, 0, 0] } }],
  })

  const assetDist = overview?.asset_risk_dist || { Critical: 0, High: 0, Medium: 0, Low: 0 }
  const assetOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    grid: { left: 36, right: 16, top: 18, bottom: 26 },
    xAxis: { ...axisStyle, type: 'category', data: ['Critical', 'High', 'Medium', 'Low'] },
    yAxis: { ...axisStyle, type: 'value', minInterval: 1 },
    series: [{ type: 'bar', barWidth: '46%', data: [assetDist.Critical || 0, assetDist.High || 0, assetDist.Medium || 0, assetDist.Low || 0], itemStyle: { color: '#ff8c00', borderRadius: [5, 5, 0, 0] } }],
  })

  return (
    <div className="soc-page">
      <PageHeader
        moduleId="posture"
        eyebrow="Posture & SOAR"
        title="Security Posture & Risk Management"
        subtitle="Unified Risk Register (5B–5H) · Transparent 0–100 Scoring · Asset Posture · Executive PDF"
        icon={Gauge}
        statusText={backendStatus === 'offline' ? 'Backend Offline' : 'Posture Engine Active'}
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
            <button type="button" className="soc-btn soc-btn-secondary" onClick={handleSnapshot} disabled={snapLoading}>
              {snapLoading ? 'Saving...' : 'Capture Snapshot'}
            </button>
            <button type="button" className="soc-btn soc-btn-secondary" onClick={handleExplain} disabled={aiLoading}>
              {aiLoading ? 'Analyzing...' : 'AI Posture Summary'}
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

      {/* ── AI Posture Summary Panel (Visible at Top on Demand) ─────────── */}
      {(aiLoading || aiResult) && (
        <div className="soc-card" style={{ borderColor: 'rgba(0, 212, 255, 0.35)', display: 'grid', gap: 12 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
            <div className="soc-card-title">
              AI Posture Summary
              {aiResult ? ` (${aiResult.model_used} · ${aiResult.request_status})` : ' — Analyzing live telemetry...'}
            </div>
            {!aiLoading && (
              <button
                type="button"
                className="soc-btn soc-btn-ghost soc-btn-sm"
                onClick={() => setAiResult(null)}
                aria-label="Close AI Posture Summary"
              >
                ✕ Close
              </button>
            )}
          </div>

          {aiLoading && (
            <div style={{ fontSize: 13, color: 'var(--cyan)', padding: '8px 0' }}>
              Generating executive posture analysis from current Security Score, risk register, vulnerabilities, and asset posture...
            </div>
          )}

          {!aiLoading && aiResult?.request_status !== 'ok' && (
            <div className="soc-banner soc-banner-error" role="alert" style={{ marginBottom: 0 }}>
              <span>{aiResult?.error || `Gemini AI analysis unavailable (${aiResult?.request_status || 'error'}). No synthetic summary generated.`}</span>
            </div>
          )}

          {!aiLoading && aiResult?.request_status === 'ok' && aiResult?.explanation && (
            <div style={{ display: 'grid', gap: 10, fontSize: 13, lineHeight: 1.55 }}>
              <div>
                <strong style={{ color: 'var(--cyan)' }}>1. Executive Security Summary</strong>
                <p style={{ marginTop: 4 }}>{aiResult.explanation.executive_summary}</p>
              </div>
              <div>
                <strong style={{ color: 'var(--cyan)' }}>2. Current Security Posture Assessment</strong>
                <p style={{ marginTop: 4 }}>{aiResult.explanation.posture_assessment || `Observed Score: ${aiResult.observed_score}/100 (${aiResult.observed_category}).`}</p>
              </div>
              <div>
                <strong style={{ color: 'var(--cyan)' }}>3. Most Important Risks</strong>
                <ul style={{ paddingLeft: 18, marginTop: 4 }}>
                  {(aiResult.explanation.top_risks_explained || []).length > 0
                    ? aiResult.explanation.top_risks_explained.map((x, i) => <li key={i}>{x}</li>)
                    : <li>No open risks reported in current dataset.</li>}
                </ul>
              </div>
              <div>
                <strong style={{ color: 'var(--cyan)' }}>4. Areas Requiring Immediate Attention</strong>
                <ul style={{ paddingLeft: 18, marginTop: 4 }}>
                  {(aiResult.explanation.immediate_attention_areas || []).length > 0
                    ? aiResult.explanation.immediate_attention_areas.map((x, i) => <li key={i}>{x}</li>)
                    : <li>See top open Critical/High risks and open vulnerabilities above.</li>}
                </ul>
              </div>
              <div>
                <strong style={{ color: 'var(--cyan)' }}>5. Recommended Remediation Actions</strong>
                <ol style={{ paddingLeft: 18, marginTop: 4 }}>
                  {(aiResult.explanation.remediation_priorities || []).map((x, i) => <li key={i}>{x}</li>)}
                </ol>
              </div>
              <div>
                <strong style={{ color: 'var(--cyan)' }}>6. Overall Risk Outlook</strong>
                <p style={{ marginTop: 4 }}>{aiResult.explanation.risk_outlook || aiResult.explanation.management_summary}</p>
              </div>
              <div style={{ fontSize: 11.5, color: 'var(--text-2)', borderTop: '1px solid var(--border)', paddingTop: 8 }}>
                {aiResult.explanation.ai_disclaimer}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ── Score Gauge & Formula Explanation ───────────────────────────── */}
      <div className="soc-card" style={{ display: 'grid', gridTemplateColumns: 'minmax(220px, 280px) 1fr', gap: 18, alignItems: 'center' }}>
        <div style={{ textAlign: 'center' }}>
          <ReactECharts option={gaugeOpt} style={{ height: 185 }} />
          <div style={{ marginTop: -12 }}>
            <span className="soc-pill soc-st-investigating" style={{ fontSize: 12.5 }}>{scoreCat}</span>
          </div>
        </div>
        <div style={{ display: 'grid', gap: 10 }}>
          <div className="soc-card-title">Transparent Security Score Methodology</div>
          <p style={{ fontSize: 12.5, color: 'var(--text-2)', lineHeight: 1.5 }}>
            {overview?.score?.formula_explanation || 'Loading score methodology...'}
          </p>
          <p style={{ fontSize: 12, color: 'var(--cyan)' }}>
            {overview?.score?.coverage_note}
          </p>
          {overview?.score?.unavailable_modules?.length > 0 && (
            <div style={{ fontSize: 11.5, color: 'var(--text-2)' }}>
              <strong>Unavailable / Empty Modules:</strong> {overview.score.unavailable_modules.join(' · ')}
            </div>
          )}
        </div>
      </div>

      {/* ── 8 Required KPI Cards ────────────────────────────────────────── */}
      <div className="soc-kpi-grid">
        <div className="soc-kpi-card" style={{ '--kpi-accent': scoreColor(scoreVal) }}>
          <div className="soc-kpi-top"><span className="soc-kpi-label">Overall Security Score</span></div>
          <div className="soc-kpi-value">{scoreVal}</div>
          <div className="soc-kpi-sub">Category: {scoreCat} (0–100)</div>
        </div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#00d4ff' }}>
          <div className="soc-kpi-top"><span className="soc-kpi-label">Total Security Risks</span></div>
          <div className="soc-kpi-value">{overview?.total_risks ?? 0}</div>
          <div className="soc-kpi-sub">Deduplicated across 5C–5H</div>
        </div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#ff4444' }}>
          <div className="soc-kpi-top"><span className="soc-kpi-label">Critical Risks</span></div>
          <div className="soc-kpi-value">{overview?.critical_risks ?? 0}</div>
          <div className="soc-kpi-sub">Immediate P1 attention</div>
        </div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#ff8c00' }}>
          <div className="soc-kpi-top"><span className="soc-kpi-label">High Risks</span></div>
          <div className="soc-kpi-value">{overview?.high_risks ?? 0}</div>
          <div className="soc-kpi-sub">Medium: {overview?.medium_risks ?? 0}</div>
        </div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#fbbf24' }}>
          <div className="soc-kpi-top"><span className="soc-kpi-label">Medium Risks</span></div>
          <div className="soc-kpi-value">{overview?.medium_risks ?? 0}</div>
          <div className="soc-kpi-sub">Low: {overview?.low_risks ?? 0}</div>
        </div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#f43f5e' }}>
          <div className="soc-kpi-top"><span className="soc-kpi-label">Open Security Issues</span></div>
          <div className="soc-kpi-value">{overview?.open_issues ?? 0}</div>
          <div className="soc-kpi-sub">Actively impacting score</div>
        </div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#00ff88' }}>
          <div className="soc-kpi-top"><span className="soc-kpi-label">Resolved Security Issues</span></div>
          <div className="soc-kpi-value">{overview?.resolved_issues ?? 0}</div>
          <div className="soc-kpi-sub">Excluded from active risk</div>
        </div>
        <div className="soc-kpi-card" style={{ '--kpi-accent': '#a855f7' }}>
          <div className="soc-kpi-top"><span className="soc-kpi-label">Assets Requiring Attention</span></div>
          <div className="soc-kpi-value">{overview?.assets_requiring_attention ?? 0}</div>
          <div className="soc-kpi-sub">Total registered: {assets.length}</div>
        </div>
      </div>

      {/* ── 6 Interactive Charts ────────────────────────────────────────── */}
      <div className="soc-charts-grid">
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Overall Risk Distribution</span></div><ReactECharts option={riskDistOpt} style={{ height: 195 }} /></div>
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Security Issues by Module</span></div><ReactECharts option={modOpt} style={{ height: 195 }} /></div>
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Score &amp; Critical/High Trends</span></div><ReactECharts option={trendOpt} style={{ height: 195 }} /></div>
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Vulnerability Severity (5H)</span></div><ReactECharts option={vulnOpt} style={{ height: 195 }} /></div>
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Incident Status (5G)</span></div><ReactECharts option={incOpt} style={{ height: 195 }} /></div>
        <div className="soc-card"><div className="soc-card-header"><span className="soc-card-title">Asset Risk Distribution</span></div><ReactECharts option={assetOpt} style={{ height: 195 }} /></div>
      </div>

      {/* ── Navigation Tabs ─────────────────────────────────────────────── */}
      <div className="soc-tabs" style={{ borderRadius: 10, border: '1px solid var(--border)' }}>
        {[
          ['risks', `Risk Register (${totalRisks})`],
          ['assets', `Asset Posture (${assets.length})`],
          ['recommendations', `Recommendations & AI (${recs.length})`],
          ['history', `Posture History (${history.length})`],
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

      {/* ── VIEW 1: UNIFIED RISK REGISTER ───────────────────────────────── */}
      {view === 'risks' && (
        <>
          <div className="soc-toolbar">
            <div className="soc-search-wrap">
              <input
                className="soc-input"
                placeholder="Search risk ID, title, asset, or description..."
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
              <label className="soc-field-label">Module</label>
              <select className="soc-select" value={moduleFilter} onChange={(e) => { setModuleFilter(e.target.value); setPage(1) }}>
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
            ) : risks.length === 0 ? (
              <div className="soc-empty">
                <div style={{ fontSize: 15, fontWeight: 600 }}>No risks match the current filters</div>
                <div style={{ fontSize: 12.5 }}>Telemetry from Steps 5C–5H will automatically appear here.</div>
              </div>
            ) : (
              <div className="soc-table-scroll">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Risk ID</th>
                      <th className="soc-th-sortable" onClick={() => handleSort('title')}>Title</th>
                      <th>Source Module</th>
                      <th>Affected Asset</th>
                      <th className="soc-th-sortable" onClick={() => handleSort('severity')}>Severity</th>
                      <th className="soc-th-sortable" onClick={() => handleSort('risk_score')}>Score</th>
                      <th>Status</th>
                      <th className="soc-th-sortable" onClick={() => handleSort('detected_at')}>Detected</th>
                    </tr>
                  </thead>
                  <tbody>
                    {risks.map((r) => (
                      <tr key={r.risk_id} onClick={() => setSelectedRisk(r)}>
                        <td><span className="soc-mono-id">{r.risk_id}</span></td>
                        <td style={{ fontWeight: 600 }}>{r.title}</td>
                        <td style={{ color: 'var(--text-2)' }}>{r.source_module}</td>
                        <td>{r.affected_asset}</td>
                        <td><span className={`soc-pill ${sevClass(r.severity)}`}>{r.severity}</span></td>
                        <td><strong>{r.risk_score}</strong></td>
                        <td>{r.status}</td>
                        <td style={{ fontSize: 12, color: 'var(--text-2)' }}>{new Date(r.detected_at).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {totalPages > 1 && (
              <div className="soc-pagination">
                <span>Page {page} of {totalPages} ({totalRisks} risks)</span>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="button" className="soc-btn soc-btn-secondary soc-btn-sm" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>Previous</button>
                  <button type="button" className="soc-btn soc-btn-secondary soc-btn-sm" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)}>Next</button>
                </div>
              </div>
            )}
          </div>
        </>
      )}

      {/* ── VIEW 2: ASSET SECURITY POSTURE ──────────────────────────────── */}
      {view === 'assets' && (
        <div className="soc-table-card">
          <div className="soc-table-scroll">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Type</th>
                  <th>Software</th>
                  <th>Criticality</th>
                  <th>Exposure</th>
                  <th>Open Vulns</th>
                  <th>Incidents</th>
                  <th>Risk Level</th>
                  <th>Score</th>
                </tr>
              </thead>
              <tbody>
                {assets.length === 0 ? (
                  <tr><td colSpan={9} style={{ textAlign: 'center', padding: 24, color: 'var(--text-2)' }}>No assets registered in Step 5H inventory yet.</td></tr>
                ) : assets.map((a) => (
                  <tr key={a.asset_id} onClick={() => setSelectedAsset(a)}>
                    <td style={{ fontWeight: 600 }}>{a.asset_name}</td>
                    <td>{a.asset_type}</td>
                    <td>{a.software_name} <code>{a.software_version}</code></td>
                    <td>{a.criticality}</td>
                    <td>{a.exposure}</td>
                    <td>{a.open_vulnerability_count}</td>
                    <td>{a.incident_count}</td>
                    <td><span className={`soc-pill ${sevClass(a.risk_level)}`}>{a.risk_level}</span></td>
                    <td><strong>{a.security_score}</strong>/100</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ── VIEW 3: RECOMMENDATIONS & GEMINI AI ─────────────────────────── */}
      {view === 'recommendations' && (
        <div style={{ display: 'grid', gap: 14 }}>
          {recs.length === 0 ? (
            <div className="soc-card"><div className="soc-empty">No urgent remediation recommendations triggered from current data.</div></div>
          ) : recs.map((rc) => (
            <div key={rc.rec_id} className="soc-card" style={{ display: 'grid', gap: 6 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <span className={`soc-pill ${sevClass(rc.priority)}`}>{rc.priority}</span>
                  <strong>{rc.title}</strong>
                </div>
                <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{rc.category} · {rc.related_count} item(s)</span>
              </div>
              <div style={{ fontSize: 12.5, color: 'var(--text-2)' }}>{rc.rationale}</div>
              <div style={{ fontSize: 12.5, color: 'var(--cyan)' }}>Action: {rc.recommended_action}</div>
            </div>
          ))}
        </div>
      )}

      {/* ── VIEW 4: POSTURE HISTORY ─────────────────────────────────────── */}
      {view === 'history' && (
        <div className="soc-table-card">
          <div className="soc-table-scroll">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Snapshot ID</th>
                  <th>Score</th>
                  <th>Category</th>
                  <th>Total Risks</th>
                  <th>Critical</th>
                  <th>High</th>
                  <th>Open</th>
                  <th>Resolved</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {history.length === 0 ? (
                  <tr><td colSpan={9} style={{ textAlign: 'center', padding: 24, color: 'var(--text-2)' }}>No historical snapshots captured yet. Click Capture Snapshot above.</td></tr>
                ) : history.map((h) => (
                  <tr key={h.snapshot_id}>
                    <td><span className="soc-mono-id">{h.snapshot_id}</span></td>
                    <td><strong>{h.security_score}</strong>/100</td>
                    <td>{h.score_category}</td>
                    <td>{h.total_risks}</td>
                    <td>{h.critical_risks}</td>
                    <td>{h.high_risks}</td>
                    <td>{h.open_risks}</td>
                    <td>{h.resolved_risks}</td>
                    <td>{new Date(h.created_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ── RISK DETAILS DRAWER ─────────────────────────────────────────── */}
      {selectedRisk && (
        <div className="soc-backdrop" onClick={() => setSelectedRisk(null)}>
          <div className="soc-drawer" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Risk Details">
            <div className="soc-drawer-header">
              <div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <span className="soc-mono-id">{selectedRisk.risk_id}</span>
                  <span className={`soc-pill ${sevClass(selectedRisk.severity)}`}>{selectedRisk.severity}</span>
                  <span className="soc-pill soc-st-investigating">{selectedRisk.priority_level}</span>
                </div>
                <h2 style={{ fontSize: 16, fontWeight: 700, marginTop: 8 }}>{selectedRisk.title}</h2>
              </div>
              <button type="button" className="soc-btn soc-btn-ghost soc-btn-sm" onClick={() => setSelectedRisk(null)}>✕</button>
            </div>
            <div className="soc-drawer-body">
              <div className="soc-card"><div className="soc-field-label">Source Module &amp; Ref</div><div style={{ marginTop: 4 }}>{selectedRisk.source_module} · <code>{selectedRisk.source_ref}</code></div></div>
              <div className="soc-card"><div className="soc-field-label">Why Prioritized</div><p style={{ marginTop: 4, fontSize: 12.5 }}>{selectedRisk.priority_reason}</p></div>
              <div className="soc-card"><div className="soc-field-label">Potential Impact</div><p style={{ marginTop: 4, fontSize: 12.5 }}>{selectedRisk.potential_impact}</p></div>
              <div className="soc-card"><div className="soc-field-label">Description</div><p style={{ marginTop: 4, fontSize: 12.5 }}>{selectedRisk.description}</p></div>
              <div className="soc-card"><div className="soc-field-label">Recommended Action</div><p style={{ marginTop: 4, fontSize: 12.5, color: 'var(--cyan)' }}>{selectedRisk.recommended_action}</p></div>
            </div>
          </div>
        </div>
      )}

      {/* ── ASSET DETAILS DRAWER ────────────────────────────────────────── */}
      {selectedAsset && (
        <div className="soc-backdrop" onClick={() => setSelectedAsset(null)}>
          <div className="soc-drawer" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Asset Posture Details">
            <div className="soc-drawer-header">
              <div>
                <span className="soc-mono-id">{selectedAsset.asset_id}</span>
                <h2 style={{ fontSize: 16, fontWeight: 700, marginTop: 8 }}>{selectedAsset.asset_name}</h2>
              </div>
              <button type="button" className="soc-btn soc-btn-ghost soc-btn-sm" onClick={() => setSelectedAsset(null)}>✕</button>
            </div>
            <div className="soc-drawer-body">
              <div className="soc-card">
                <div><strong>Software:</strong> {selectedAsset.software_name} {selectedAsset.software_version}</div>
                <div style={{ marginTop: 6 }}><strong>Criticality / Exposure:</strong> {selectedAsset.criticality} / {selectedAsset.exposure}</div>
                <div style={{ marginTop: 6 }}><strong>Security Score:</strong> {selectedAsset.security_score}/100 ({selectedAsset.risk_level})</div>
                <div style={{ marginTop: 6 }}><strong>Monitoring Coverage:</strong> {selectedAsset.coverage_status}</div>
                <div style={{ marginTop: 6 }}><strong>Open Vulnerabilities:</strong> {selectedAsset.open_vulnerability_count} (Total: {selectedAsset.vulnerability_count})</div>
                <div style={{ marginTop: 6 }}><strong>Associated Incidents:</strong> {selectedAsset.incident_count}</div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
