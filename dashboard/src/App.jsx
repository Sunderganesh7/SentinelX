import { lazy, Suspense, useState, useEffect, useCallback } from 'react'
import { Menu, ShieldCheck } from 'lucide-react'
import Sidebar from './components/Sidebar'
import DatasetBar from './components/DatasetBar'
import GlobalSoundControl from './components/GlobalSoundControl'
import soundManager from './utils/soundManager'
import {
  getHealth,
  getOverview,
  listUserDatasets,
  getDatasetOverview,
  getDatasetAnalytics,
  deleteUserDataset,
} from './api/client'
import './App.css'

const Overview = lazy(() => import('./pages/Overview'))
const RiskAnalysis = lazy(() => import('./pages/RiskAnalysis'))
const MLModels = lazy(() => import('./pages/MLModels'))
const AnomalyDetection = lazy(() => import('./pages/AnomalyDetection'))
const SessionInspector = lazy(() => import('./pages/SessionInspector'))
const LiveThreatDetection = lazy(() => import('./pages/LiveThreatDetection'))
const ThreatIntelligence = lazy(() => import('./pages/ThreatIntelligence'))
const AISecurityAnalyst = lazy(() => import('./pages/AISecurityAnalyst'))
const NetworkMonitoring = lazy(() => import('./pages/NetworkMonitoring'))
const IntrusionDetection = lazy(() => import('./pages/IntrusionDetection'))
const IncidentResponse = lazy(() => import('./pages/IncidentResponse'))
const VulnerabilityAssessment = lazy(() => import('./pages/VulnerabilityAssessment'))
const SecurityPosture = lazy(() => import('./pages/SecurityPosture'))
const SecurityOperations = lazy(() => import('./pages/SecurityOperations'))
const HowItWorks = lazy(() => import('./pages/HowItWorks'))

function Loader() {
  return (
    <div className="loader-screen">
      <div className="loader-inner">
        <div className="loader-hex">⬡</div>
        <div className="loader-title">Sentinel<span>X</span></div>
        <div className="loader-bar"><div className="loader-bar-fill" /></div>
        <div className="loader-sub">Intelligent Cyber Defense Platform — Loading telemetry...</div>
      </div>
    </div>
  )
}

const VALID_PAGES = new Set([
  'overview', 'risk', 'models', 'anomaly', 'sessions', 'live',
  'intel', 'ai', 'network', 'ids', 'incidents', 'vulnerabilities',
  'posture', 'secops', 'how-it-works',
])

function readPageFromUrl() {
  const hash = window.location.hash.replace(/^#\/?/, '').trim().toLowerCase()
  if (VALID_PAGES.has(hash)) return hash
  const path = window.location.pathname.replace(/^\/+/, '').split('/')[0].toLowerCase()
  if (VALID_PAGES.has(path)) return path
  const qp = new URLSearchParams(window.location.search).get('page')?.toLowerCase()
  if (qp && VALID_PAGES.has(qp)) return qp
  return 'overview'
}

export default function App() {
  const [page, setPage] = useState(readPageFromUrl)
  const [aiContext, setAiContext] = useState(null)
  const [sessionFilter, setSessionFilter] = useState(null)
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)

  const navigateTo = useCallback((targetPage, opts = {}) => {
    const next = VALID_PAGES.has(targetPage) ? targetPage : 'overview'
    if (opts.sessionFilter) {
      setSessionFilter({ ...opts.sessionFilter, _ts: Date.now() })
    } else if (targetPage === 'sessions' && opts.clearFilter) {
      setSessionFilter(null)
    }
    if (opts.aiContext) {
      setAiContext(opts.aiContext)
    }
    if (window.location.hash !== `#/${next}`) {
      window.location.hash = `#/${next}`
    }
    if (!opts.fromSidebar) {
      soundManager.play('navigate')
    }
    setPage(next)
  }, [])

  useEffect(() => {
    const onHashOrPop = () => setPage(readPageFromUrl())
    window.addEventListener('hashchange', onHashOrPop)
    window.addEventListener('popstate', onHashOrPop)
    return () => {
      window.removeEventListener('hashchange', onHashOrPop)
      window.removeEventListener('popstate', onHashOrPop)
    }
  }, [])
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const [backendStatus, setBackendStatus] = useState('checking')
  const [health, setHealth] = useState(null)
  const [overviewData, setOverviewData] = useState(null)
  const [overviewLoading, setOverviewLoading] = useState(true)
  const [overviewError, setOverviewError] = useState(null)
  const [sampleData, setSampleData] = useState(null)
  const [userDatasets, setUserDatasets] = useState([])
  const [activeDatasetId, setActiveDatasetId] = useState('sample')

  const checkHealth = useCallback(async () => {
    try {
      const h = await getHealth()
      setHealth(h)
      setBackendStatus(h?.status === 'ok' ? 'online' : 'offline')
    } catch {
      setHealth(null)
      setBackendStatus('offline')
    }
  }, [])

  const fetchOverview = useCallback(async () => {
    setOverviewLoading(true)
    setOverviewError(null)
    try {
      const res = await getOverview()
      setOverviewData(res)
    } catch (e) {
      setOverviewData(null)
      setOverviewError(e.message || 'Failed to load overview from backend')
    } finally {
      setOverviewLoading(false)
    }
  }, [])

  const refreshDatasets = useCallback(async () => {
    try {
      const res = await listUserDatasets()
      setUserDatasets(res.datasets || [])
    } catch {
      // ignore if backend offline
    }
  }, [])

  const selectDataset = useCallback(async (datasetId) => {
    setActiveDatasetId(datasetId)
    if (datasetId === 'sample') {
      if (sampleData) setData(sampleData)
      fetchOverview()
      return
    }
    setOverviewLoading(true)
    try {
      const [ov, an] = await Promise.all([
        getDatasetOverview(datasetId),
        getDatasetAnalytics(datasetId),
      ])
      setOverviewData(ov)
      setData(an)
    } catch (e) {
      setOverviewError(e.message || 'Failed to load uploaded dataset')
    } finally {
      setOverviewLoading(false)
    }
  }, [sampleData, fetchOverview])

  const handleDatasetUploaded = useCallback(async (ds) => {
    await refreshDatasets()
    await selectDataset(ds.dataset_id)
  }, [refreshDatasets, selectDataset])

  const handleDeleteDataset = useCallback(async (datasetId) => {
    try {
      await deleteUserDataset(datasetId)
      await refreshDatasets()
      if (activeDatasetId === datasetId) {
        await selectDataset('sample')
      }
    } catch {
      // ignore
    }
  }, [activeDatasetId, refreshDatasets, selectDataset])

  useEffect(() => {
    fetch('/data/platform_data.json')
      .then(r => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`)
        return r.json()
      })
      .then(d => { setSampleData(d); setData(d); setLoading(false) })
      .catch(e => { setError(e.message); setLoading(false) })

    checkHealth()
    fetchOverview()
    refreshDatasets()

    const timer = setInterval(checkHealth, 30000)
    return () => clearInterval(timer)
  }, [checkHealth, fetchOverview, refreshDatasets])

  if (loading) return <Loader />

  if (error) return (
    <div className="loader-screen">
      <div className="loader-inner">
        <div style={{ fontSize: 40, color: '#ff4444' }}>⚠</div>
        <div className="loader-title" style={{ color: '#ff4444' }}>Data Error</div>
        <div className="loader-sub">{error}</div>
        <div className="loader-sub" style={{ marginTop: 12, opacity: 0.6 }}>
          Run: python src/export_data.py
        </div>
      </div>
    </div>
  )

  const sidebarKpis = overviewData?.kpis || data?.kpis

  return (
    <div className="app">
      <div className="mobile-topbar">
        <div className="brand-left">
          <div className="brand-icon" aria-hidden="true">
            <ShieldCheck size={18} strokeWidth={2.2} />
          </div>
          <div>
            <div className="brand-title">Sentinel<span>X</span></div>
            <div className="brand-sub">Intelligent Cyber Defense</div>
          </div>
        </div>
        <button
          type="button"
          className="sidebar-toggle"
          onClick={() => setMobileOpen(true)}
          aria-label="Open navigation menu"
        >
          <Menu size={18} />
        </button>
      </div>

      <Sidebar
        active={page}
        onSelect={(p) => navigateTo(p, { fromSidebar: true })}
        kpis={sidebarKpis}
        backendStatus={backendStatus}
        health={health}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />
      <main className="main-content">
        <div className="app-top-utility">
          <GlobalSoundControl />
        </div>
        <DatasetBar
          datasets={userDatasets}
          activeDatasetId={activeDatasetId}
          onSelectDataset={selectDataset}
          onUploaded={handleDatasetUploaded}
          onDeleteDataset={handleDeleteDataset}
          backendOnline={backendStatus === 'online'}
        />
        <Suspense fallback={<div style={{ padding: 24, color: '#8098b8' }}>Loading module...</div>}>
        {page === 'overview' && (
          <Overview
            data={overviewData}
            platformData={data}
            loading={overviewLoading}
            error={overviewError}
            backendStatus={backendStatus}
            onRetry={() => { checkHealth(); fetchOverview() }}
            onNavigate={navigateTo}
          />
        )}
        {page === 'risk' && <RiskAnalysis data={data} onNavigate={navigateTo} />}
        {page === 'models' && <MLModels data={data} onNavigate={navigateTo} />}
        {page === 'anomaly' && <AnomalyDetection data={data} onNavigate={navigateTo} />}
        {page === 'sessions' && (
          <SessionInspector
            backendStatus={backendStatus}
            activeDatasetId={activeDatasetId}
            initialFilter={sessionFilter}
            onHealthCheck={checkHealth}
            onOpenThreatIntel={() => setPage('intel')}
            onOpenAiAnalyst={(ctx) => { setAiContext(ctx); setPage('ai') }}
          />
        )}
        {page === 'live' && (
          <LiveThreatDetection
            backendStatus={backendStatus}
            onHealthCheck={checkHealth}
            onOpenThreatIntel={() => setPage('intel')}
            onOpenAiAnalyst={(ctx) => { setAiContext(ctx); setPage('ai') }}
          />
        )}
        {page === 'intel' && (
          <ThreatIntelligence
            backendStatus={backendStatus}
            onHealthCheck={checkHealth}
            onOpenNetworkMonitoring={() => navigateTo('network')}
          />
        )}
        {page === 'ai' && (
          <AISecurityAnalyst
            backendStatus={backendStatus}
            activeDatasetId={activeDatasetId}
            onHealthCheck={checkHealth}
            initialContext={aiContext}
          />
        )}
        {page === 'network' && (
          <NetworkMonitoring backendStatus={backendStatus} onHealthCheck={checkHealth} />
        )}
        {page === 'ids' && (
          <IntrusionDetection
            backendStatus={backendStatus}
            onHealthCheck={checkHealth}
            onOpenNetworkMonitoring={() => navigateTo('network')}
          />
        )}
        {page === 'incidents' && (
          <IncidentResponse backendStatus={backendStatus} onHealthCheck={checkHealth} />
        )}
        {page === 'vulnerabilities' && (
          <VulnerabilityAssessment
            backendStatus={backendStatus}
            onHealthCheck={checkHealth}
            onOpenNetworkMonitoring={() => navigateTo('network')}
          />
        )}
        {page === 'posture' && (
          <SecurityPosture
            backendStatus={backendStatus}
            onHealthCheck={checkHealth}
            onOpenNetworkMonitoring={() => navigateTo('network')}
          />
        )}
        {page === 'secops' && (
          <SecurityOperations
            backendStatus={backendStatus}
            onHealthCheck={checkHealth}
            onOpenNetworkMonitoring={() => navigateTo('network')}
          />
        )}
        {page === 'how-it-works' && (
          <HowItWorks onNavigate={navigateTo} />
        )}
        </Suspense>
      </main>
    </div>
  )
}
