import { useState, useEffect, useCallback } from 'react'
import { GlobeLock, ShieldCheck, Radar, Database, Activity } from 'lucide-react'
import KPICard from '../components/KPICard'
import ChartCard from '../components/ChartCard'
import PageHeader from '../components/PageHeader'
import { safeExternalUrl } from '../utils/url'
import soundManager from '../utils/soundManager'
import {
  getThreatIntelStatus,
  getIntegrationsStatus,
  getThreatIntelHistory,
  lookupThreatIntelIp,
  lookupThreatIntelDomain,
  lookupThreatIntelHash,
} from '../api/client'

const MODES = [
  { id: 'ip', label: 'IP Address Lookup', placeholder: 'e.g. 8.8.8.8 or 2001:4860:4860::8888' },
  { id: 'domain', label: 'Domain Lookup', placeholder: 'e.g. example.com' },
  { id: 'hash', label: 'File Hash Lookup', placeholder: 'MD5 (32), SHA-1 (40), or SHA-256 (64) hex' },
]

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i
const HASH_RE = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

function validateIoc(mode, raw) {
  const val = raw.trim()
  if (!val) return 'Please enter an indicator value.'
  if (mode === 'ip') {
    if (val.includes('://') || val.includes('/')) return 'Enter a raw IP address, not a URL.'
    const isV4 = IPV4_RE.test(val)
    const isV6 = val.includes(':') && /^[0-9a-f:]+$/i.test(val)
    if (!isV4 && !isV6) return 'Invalid IPv4 or IPv6 address format.'
    if (
      val === '127.0.0.1' ||
      val === '0.0.0.0' ||
      val.startsWith('10.') ||
      val.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(val)
    ) {
      return 'Private or loopback IP addresses are blocked; enter a public IP.'
    }
    return null
  }
  if (mode === 'domain') {
    const clean = val.toLowerCase().replace(/\.$/, '')
    if (!DOMAIN_RE.test(clean)) return 'Invalid domain format (e.g. example.com; no URLs or ports).'
    return null
  }
  if (mode === 'hash') {
    if (!HASH_RE.test(val)) return 'Invalid file hash (expected 32-char MD5, 40-char SHA-1, or 64-char SHA-256).'
    return null
  }
  return null
}

function getProviderDisplay(res) {
  if (res.provider_status === 'unconfigured') {
    return { text: 'Provider Unavailable', badgeClass: 'badge-amber', color: '#fbbf24' }
  }
  if (['timeout', 'rate_limited', 'error'].includes(res.provider_status)) {
    return {
      text: res.provider_status === 'rate_limited' ? 'Lookup Failed (429)' : res.provider_status === 'timeout' ? 'Lookup Failed (Timeout)' : 'Lookup Failed',
      badgeClass: 'badge-red',
      color: '#ff4444',
    }
  }
  if (res.provider_status === 'not_found') {
    return { text: 'Unknown (Not Found)', badgeClass: 'badge-gray', color: '#8098b8' }
  }
  if (res.verdict === 'malicious') {
    return { text: 'Malicious', badgeClass: 'badge-red', color: '#ff4444' }
  }
  if (res.verdict === 'suspicious') {
    return { text: 'Suspicious', badgeClass: 'badge-amber', color: '#fbbf24' }
  }
  if (res.verdict === 'clean') {
    return { text: 'Clean / No Known Detections', badgeClass: 'badge-green', color: '#00ff88' }
  }
  return { text: 'Unknown', badgeClass: 'badge-gray', color: '#8098b8' }
}

export default function ThreatIntelligence({ backendStatus, onHealthCheck, onOpenNetworkMonitoring }) {
  const [mode, setMode] = useState('ip')
  const [indicator, setIndicator] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [result, setResult] = useState(null)
  const [statusInfo, setStatusInfo] = useState(null)
  const [liveHealth, setLiveHealth] = useState(null)
  const [history, setHistory] = useState([])

  const loadMeta = useCallback(async () => {
    try {
      const [st, hist, health] = await Promise.all([
        getThreatIntelStatus(),
        getThreatIntelHistory(15),
        getIntegrationsStatus().catch(() => null),
      ])
      setStatusInfo(st)
      setHistory(Array.isArray(hist) ? hist : [])
      if (health) setLiveHealth(health)
    } catch {
      // handled by backendStatus / error states
    }
  }, [])

  useEffect(() => {
    loadMeta()
  }, [loadMeta])

  const runLookup = async (targetMode = mode, targetVal = indicator) => {
    const valErr = validateIoc(targetMode, targetVal)
    if (valErr) {
      soundManager.play('error')
      setError(valErr)
      return
    }
    setLoading(true)
    setError(null)
    try {
      const res =
        targetMode === 'ip'
          ? await lookupThreatIntelIp(targetVal)
          : targetMode === 'domain'
            ? await lookupThreatIntelDomain(targetVal)
            : await lookupThreatIntelHash(targetVal)
      setResult(res)
      if (res.overall_verdict === 'malicious') soundManager.play('critical')
      else if (res.overall_verdict === 'suspicious') soundManager.play('warning')
      else soundManager.play('success')
      loadMeta()
    } catch (err) {
      soundManager.play('error')
      setError(err.message || 'Threat intelligence lookup failed')
      if (onHealthCheck) onHealthCheck()
    } finally {
      setLoading(false)
    }
  }

  const handleSubmit = (e) => {
    e.preventDefault()
    runLookup(mode, indicator)
  }

  const activeModeMeta = MODES.find(m => m.id === mode)
  const vtConfigured = statusInfo?.providers?.virustotal?.configured
  const abConfigured = statusInfo?.providers?.abuseipdb?.configured

  return (
    <div className="page-shell">
      <PageHeader
        moduleId="intel"
        eyebrow="Network & Telemetry"
        title="Threat Intelligence"
        subtitle="External IOC enrichment via VirusTotal v3 & AbuseIPDB v2 with SQLite TTL caching"
        icon={GlobeLock}
        statusText={backendStatus === 'online' ? 'TI READY' : 'API OFFLINE'}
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
          <span><strong>Backend API is offline.</strong> Start FastAPI on port 8000 to query threat intelligence.</span>
          {onHealthCheck && <button className="page-btn" onClick={onHealthCheck}>Retry Connection</button>}
        </div>
      )}

      {statusInfo && (
        <div className="kpi-grid" style={{ gridTemplateColumns: 'repeat(3, 1fr)', marginBottom: 18 }}>
          <KPICard
            label="VirusTotal v3"
            value={liveHealth?.virustotal?.label || (vtConfigured ? 'Configured' : 'API key missing')}
            sub={liveHealth?.virustotal?.detail ? `${liveHealth.virustotal.detail} · IP · Domain · Hash` : 'IP · Domain · File Hash'}
            color={
              liveHealth?.virustotal
                ? (liveHealth.virustotal.status === 'working' ? '#10b981' : liveHealth.virustotal.status === 'auth_failed' ? '#ef4444' : '#f59e0b')
                : (vtConfigured ? '#10b981' : '#f59e0b')
            }
            icon={<ShieldCheck size={15} />}
          />
          <KPICard
            label="AbuseIPDB v2"
            value={liveHealth?.abuseipdb?.label || (abConfigured ? 'Configured' : 'API key missing')}
            sub={liveHealth?.abuseipdb?.detail ? `${liveHealth.abuseipdb.detail} · IP Reputation` : 'IP Reputation'}
            color={
              liveHealth?.abuseipdb
                ? (liveHealth.abuseipdb.status === 'working' ? '#10b981' : liveHealth.abuseipdb.status === 'auth_failed' ? '#ef4444' : '#f59e0b')
                : (abConfigured ? '#10b981' : '#f59e0b')
            }
            icon={<Radar size={15} />}
          />
          <KPICard
            label="Cache & Rate Limit"
            value={`${Math.round((statusInfo.cache_ttl_seconds || 3600) / 60)}m TTL`}
            sub={`Limit: ${statusInfo.rate_limit_requests}/${statusInfo.rate_limit_window_seconds}s`}
            color="#00d4ff"
            icon={<Database size={15} />}
          />
        </div>
      )}

      <div className="live-tabs">
        {MODES.map(m => (
          <button
            key={m.id}
            type="button"
            className={`live-tab ${mode === m.id ? 'active' : ''}`}
            onClick={() => { soundManager.play('tab'); setMode(m.id); setError(null) }}
          >
            {m.label}
          </button>
        ))}
      </div>

      <ChartCard title={activeModeMeta.label} subtitle="Validated on backend · API keys never leave the server" height="auto">
        <form onSubmit={handleSubmit} noValidate>
          <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
            <input
              id="ioc-input"
              type="text"
              autoComplete="off"
              className="live-input"
              style={{ flex: 1, minWidth: 260 }}
              placeholder={activeModeMeta.placeholder}
              value={indicator}
              onChange={e => { setIndicator(e.target.value); if (error) setError(null) }}
            />
            <button type="submit" className="live-btn-primary" disabled={loading}>
              {loading ? 'Looking up...' : 'Lookup IOC'}
            </button>
            {result && (
              <button
                type="button"
                className="page-btn"
                onClick={() => { setIndicator(''); setResult(null); setError(null) }}
                disabled={loading}
              >
                Clear
              </button>
            )}
          </div>
          {error && (
            <div className="live-alert live-alert-error" style={{ marginTop: 12, marginBottom: 0 }}>
              <span>⚠ {error}</span>
              <button type="button" className="page-btn" onClick={() => runLookup(mode, indicator)} disabled={loading}>
                Retry
              </button>
            </div>
          )}
        </form>
      </ChartCard>

      {!result && !loading && (
        <div className="chart-card" style={{ marginTop: 18, padding: 28, textAlign: 'center', color: '#8098b8' }}>
          Enter a public IP address, domain name, or MD5/SHA-1/SHA-256 hash above to query configured threat intelligence providers.
          <div style={{ fontSize: 11, marginTop: 6, opacity: 0.8 }}>
            Unavailable or timed-out providers are never reported as Clean.
          </div>
        </div>
      )}

      {result && (
        <div className="live-results">
          <div className="section-label">
            Results for <span className="mono" style={{ color: '#00d4ff' }}>{result.indicator}</span> ({result.indicator_type.toUpperCase()})
          </div>
          <div className="chart-grid col-2">
            {result.results.map(r => {
              const disp = getProviderDisplay(r)
              return (
                <ChartCard
                  key={r.provider}
                  title={r.provider === 'virustotal' ? 'VirusTotal v3' : 'AbuseIPDB v2'}
                  subtitle={`Checked: ${new Date(r.lookup_timestamp).toLocaleString()}`}
                  height="auto"
                >
                  <div className="live-consensus-bar">
                    <span className={`badge ${disp.badgeClass}`}>{disp.text}</span>
                    <span className={`badge ${r.cached ? 'badge-gray' : 'badge-green'}`}>
                      {r.cached ? 'Cached' : 'Live Query'}
                    </span>
                    <span className="badge badge-gray">Status: {r.provider_status}</span>
                  </div>

                  {r.error && (
                    <div className="live-alert live-alert-warn" style={{ marginBottom: 12 }}>
                      <span>{r.error}</span>
                    </div>
                  )}

                  <div className="detail-grid">
                    <div className="detail-stat">
                      <div className="detail-stat-label">
                        {r.provider === 'abuseipdb' ? 'Abuse Confidence' : 'Reputation Score'}
                      </div>
                      <div className="detail-stat-val mono">
                        {r.reputation_or_abuse_score != null
                          ? r.provider === 'abuseipdb'
                            ? `${r.reputation_or_abuse_score}%`
                            : r.reputation_or_abuse_score
                          : 'Unavailable'}
                      </div>
                    </div>

                    {r.detection_counts &&
                      Object.entries(r.detection_counts).map(([k, v]) => (
                        <div key={k} className="detail-stat">
                          <div className="detail-stat-label">{k.replace(/_/g, ' ')}</div>
                          <div className="detail-stat-val mono">{v}</div>
                        </div>
                      ))}

                    {r.last_analysis_info &&
                      Object.entries(r.last_analysis_info).map(([k, v]) => (
                        <div key={k} className="detail-stat">
                          <div className="detail-stat-label">{k.replace(/([A-Z])/g, ' $1').replace(/_/g, ' ')}</div>
                          <div className="detail-stat-val mono">{String(v)}</div>
                        </div>
                      ))}
                  </div>

                  {safeExternalUrl(r.report_url) && (
                    <div style={{ marginTop: 12 }}>
                      <a
                        href={safeExternalUrl(r.report_url)}
                        target="_blank"
                        rel="noopener noreferrer"
                        style={{ color: '#00d4ff', fontSize: 12, textDecoration: 'none' }}
                      >
                        View Provider Report ↗
                      </a>
                    </div>
                  )}
                </ChartCard>
              )
            })}
          </div>
        </div>
      )}

      {history.length > 0 && (
        <div className="table-section" style={{ marginTop: 24 }}>
          <div className="section-label">Recent Cached Lookups</div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Indicator</th>
                  <th>Type</th>
                  <th>Provider</th>
                  <th>Verdict</th>
                  <th>Score</th>
                  <th>Checked</th>
                </tr>
              </thead>
              <tbody>
                {history.map((h, i) => (
                  <tr
                    key={`${h.indicator}-${h.provider}-${i}`}
                    className="clickable-row"
                    onClick={() => {
                      setMode(h.indicator_type)
                      setIndicator(h.indicator)
                      runLookup(h.indicator_type, h.indicator)
                    }}
                  >
                    <td className="mono">{h.indicator}</td>
                    <td><span className="badge badge-gray">{h.indicator_type.toUpperCase()}</span></td>
                    <td>{h.provider}</td>
                    <td>
                      <span
                        className={`badge ${
                          h.verdict === 'malicious'
                            ? 'badge-red'
                            : h.verdict === 'suspicious'
                              ? 'badge-amber'
                              : h.verdict === 'clean'
                                ? 'badge-green'
                                : 'badge-gray'
                        }`}
                      >
                        {h.verdict}
                      </span>
                    </td>
                    <td className="mono">{h.score != null ? h.score : '—'}</td>
                    <td className="muted">{new Date(h.lookup_timestamp).toLocaleString()}</td>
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
