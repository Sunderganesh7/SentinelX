import { useState, useMemo, useRef } from 'react'
import { Radio, AlertTriangle, Radar, Cpu } from 'lucide-react'
import KPICard from '../components/KPICard'
import ChartCard from '../components/ChartCard'
import PageHeader from '../components/PageHeader'
import { TIER_COLORS } from '../utils/echarts'
import { predictSession, predictCsv } from '../api/client'

const MODEL_ORDER = ['XGBoost', 'RandomForest', 'Ensemble', 'LogisticRegression']
const MODEL_COLORS = {
  RandomForest: '#00d4ff',
  XGBoost: '#00ff88',
  LogisticRegression: '#a855f7',
  Ensemble: '#ff8c00',
}

const INITIAL_FORM = {
  session_id: '',
  network_packet_size: '512',
  protocol_type: 'TCP',
  login_attempts: '3',
  session_duration: '240.0',
  encryption_used: 'AES',
  ip_reputation_score: '0.75',
  failed_logins: '0',
  browser_type: 'Chrome',
  unusual_time_access: '0',
}

const REQUIRED_CSV_COLS = [
  'network_packet_size',
  'protocol_type',
  'login_attempts',
  'session_duration',
  'encryption_used',
  'ip_reputation_score',
  'failed_logins',
  'browser_type',
  'unusual_time_access',
]

function classifyOutcome(result) {
  const isAttack = result?.best_model?.prediction === 1
  const isSuspicious =
    !isAttack &&
    (result?.anomaly?.consensus_anomaly ||
      result?.anomaly?.iso_anomaly ||
      result?.risk?.risk_tier === 'High' ||
      result?.risk?.risk_tier === 'Critical')
  if (isAttack) return { label: 'Malicious (Attack)', tone: 'red', color: '#ff4444' }
  if (isSuspicious) return { label: 'Suspicious', tone: 'amber', color: '#fbbf24' }
  return { label: 'Normal', tone: 'green', color: '#00ff88' }
}

function validateManualForm(form) {
  const pktRaw = String(form.network_packet_size).trim()
  const loginsRaw = String(form.login_attempts).trim()
  const durRaw = String(form.session_duration).trim()
  const ipRepRaw = String(form.ip_reputation_score).trim()
  const failedRaw = String(form.failed_logins).trim()

  if (!pktRaw || !loginsRaw || !durRaw || !ipRepRaw || !failedRaw) {
    return 'All numeric telemetry fields are required.'
  }

  const pkt = Number(pktRaw)
  const logins = Number(loginsRaw)
  const dur = Number(durRaw)
  const ipRep = Number(ipRepRaw)
  const failed = Number(failedRaw)

  if (!Number.isInteger(pkt) || pkt < 1 || pkt > 65535) {
    return 'Packet size must be an integer between 1 and 65535.'
  }
  if (!Number.isInteger(logins) || logins < 1 || logins > 10000) {
    return 'Login attempts must be an integer between 1 and 10000.'
  }
  if (Number.isNaN(dur) || dur < 0 || dur > 86400) {
    return 'Session duration must be between 0 and 86400 seconds.'
  }
  if (Number.isNaN(ipRep) || ipRep < 0 || ipRep > 1) {
    return 'IP reputation score must be between 0.0 and 1.0.'
  }
  if (!Number.isInteger(failed) || failed < 0 || failed > 10000) {
    return 'Failed logins must be a non-negative integer.'
  }
  if (failed > logins) {
    return 'Failed logins cannot exceed total login attempts.'
  }
  return null
}

function computeConsensusFallback(predictions) {
  const entries = Object.values(predictions || {}).filter(
    m => m && (m.prediction === 0 || m.prediction === 1)
  )
  const total = entries.length
  if (total === 0) {
    return {
      attack_votes: 0,
      normal_votes: 0,
      total_models: 0,
      status: 'unavailable',
      summary: 'Model outputs unavailable',
    }
  }
  const attackVotes = entries.filter(m => m.prediction === 1).length
  const normalVotes = total - attackVotes
  if (attackVotes === total) {
    return {
      attack_votes: attackVotes,
      normal_votes: normalVotes,
      total_models: total,
      status: 'unanimous_attack',
      summary: `Unanimous Attack (${attackVotes}/${total} models)`,
    }
  }
  if (normalVotes === total) {
    return {
      attack_votes: attackVotes,
      normal_votes: normalVotes,
      total_models: total,
      status: 'unanimous_normal',
      summary: `Unanimous Normal (${normalVotes}/${total} models)`,
    }
  }
  return {
    attack_votes: attackVotes,
    normal_votes: normalVotes,
    total_models: total,
    status: 'split_disagreement',
    summary: `Model Disagreement (${attackVotes}/${total} Attack, ${normalVotes}/${total} Normal)`,
  }
}

function AnalysisResultPanel({ result, inputSummary, onOpenThreatIntel, onOpenAiAnalyst }) {
  if (!result) return null
  const outcome = classifyOutcome(result)
  const { best_model: best, predictions, risk, anomaly } = result
  const modelKeys = MODEL_ORDER.filter(k => predictions?.[k])
  const consensus = result.model_consensus || computeConsensusFallback(predictions)

  const isMlAttack = best?.prediction === 1
  const isLowRisk = risk?.risk_tier === 'Low' || risk?.risk_tier === 'Medium'
  const isAnomNormal = !anomaly?.iso_anomaly && !anomaly?.lof_novelty_anomaly
  const isAnomFlagged = Boolean(anomaly?.consensus_anomaly || anomaly?.iso_anomaly || anomaly?.lof_novelty_anomaly)

  const consensusBadgeClass =
    consensus.status === 'unanimous_attack'
      ? 'badge-red'
      : consensus.status === 'split_disagreement'
        ? 'badge-amber'
        : consensus.status === 'unanimous_normal'
          ? 'badge-green'
          : 'badge-gray'

  return (
    <div className="live-results">
      <div className="kpi-grid" style={{ gridTemplateColumns: 'repeat(4, 1fr)' }}>
        <KPICard
          label="Supervised ML Verdict"
          value={best?.label ? (isMlAttack ? 'Malicious (Attack)' : 'Normal') : 'Unavailable'}
          sub={
            best?.name
              ? `${best.name}: ${(best.probability * 100).toFixed(2)}% attack prob · ${consensus.attack_votes}/${consensus.total_models} Attack`
              : 'No primary model output'
          }
          color={best?.label ? outcome.color : '#8098b8'}
          icon={outcome.tone === 'red' ? '⚠' : outcome.tone === 'amber' ? '◉' : '✓'}
        />
        <KPICard
          label="Heuristic Risk Score"
          value={risk?.risk_score != null ? `${risk.risk_score.toFixed(1)}/100` : 'N/A'}
          sub={`Tier: ${risk?.risk_tier || 'N/A'} · Static 6-signal rule`}
          color={TIER_COLORS[risk?.risk_tier] || '#00d4ff'}
          icon={<AlertTriangle size={15} />}
        />
        <KPICard
          label="Anomaly Detection"
          value={anomaly?.consensus_anomaly ? 'Consensus Anomaly' : isAnomFlagged ? 'Single-Detector Flag' : 'Normal'}
          sub={`IF: ${anomaly?.iso_anomaly ? 'Anomaly' : 'Normal'} · LOF: ${anomaly?.lof_novelty_anomaly ? 'Anomaly' : 'Normal'} (unsupervised)`}
          color={anomaly?.consensus_anomaly ? '#ef4444' : isAnomFlagged ? '#f59e0b' : '#10b981'}
          icon={<Radar size={15} />}
        />
        <KPICard
          label="Inference Metadata"
          value={`#${result.inference_id ?? '—'}`}
          sub={`${result.session_id} · ${result.latency_ms} ms`}
          color="#00d4ff"
          icon={<Cpu size={15} />}
        />
      </div>

      {isMlAttack && isLowRisk && (
        <div className="live-alert live-alert-warn">
          <span>
            <strong>Why ML says Attack while Heuristic Risk is {risk?.risk_tier}:</strong>{' '}
            The Heuristic Risk Score ({risk?.risk_score?.toFixed(1)}/100) only weights 6 static rules (IP reputation, failed logins, login attempts, unusual time, encryption, protocol). Supervised ML models also evaluate packet size, session duration, packet rate, and non-linear interactions. <strong>A low heuristic risk score does not prove a session is safe.</strong>
          </span>
        </div>
      )}

      {isMlAttack && isAnomNormal && (
        <div className="live-alert live-alert-info">
          <span>
            <strong>Why Anomaly Detection says Normal:</strong>{' '}
            Isolation Forest and LOF are unsupervised detectors that measure statistical rarity—not attack labels. A session can match a common known attack pattern in the training data without being a statistical outlier.
          </span>
        </div>
      )}

      {!isMlAttack && (risk?.risk_tier === 'High' || risk?.risk_tier === 'Critical') && (
        <div className="live-alert live-alert-warn">
          <span>
            <strong>Why Heuristic Risk is {risk?.risk_tier} while ML predicts Normal:</strong>{' '}
            The session triggered static risk rules (such as weak/no encryption, risky protocol, or poor IP reputation), while supervised ML models did not find strong attack-class feature patterns. Treat as suspicious and review.
          </span>
        </div>
      )}

      {!isMlAttack && isAnomFlagged && (
        <div className="live-alert live-alert-warn">
          <span>
            <strong>Unsupervised Anomaly Flagged with Normal ML Verdict:</strong>{' '}
            Supervised classifiers predicted Normal, but anomaly detectors flagged this session as statistically unusual. Review for potential novel or edge-case behavior.
          </span>
        </div>
      )}

      <div className="chart-grid col-2">
        <ChartCard
          title="Supervised ML Classification"
          subtitle="Classifier attack probabilities (independent of heuristic risk score)"
          height="auto"
        >
          <div className="live-consensus-bar">
            <span className={`badge ${consensusBadgeClass}`}>{consensus.summary}</span>
            {consensus.status === 'split_disagreement' && (
              <span className="live-consensus-hint">Models disagree — inspect individual probabilities below</span>
            )}
          </div>
          {modelKeys.length === 0 ? (
            <div style={{ color: '#8098b8', fontSize: 13, padding: '12px 0' }}>
              No ML model predictions were returned for this session.
            </div>
          ) : (
            <div className="live-model-list">
              {modelKeys.map(name => {
                const m = predictions[name]
                const pct = (m.probability * 100).toFixed(2)
                const isBest = name === best?.name
                return (
                  <div key={name} className="live-model-row">
                    <div className="live-model-head">
                      <span style={{ color: MODEL_COLORS[name], fontWeight: 600 }}>
                        {isBest ? '★ ' : ''}{name}
                      </span>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                        <span className={`badge ${m.prediction === 1 ? 'badge-red' : 'badge-green'}`}>
                          {m.label}
                        </span>
                        <span className="mono" style={{ minWidth: 64, textAlign: 'right' }}>{pct}%</span>
                      </div>
                    </div>
                    <div className="live-prob-track">
                      <div
                        className="live-prob-fill"
                        style={{
                          width: `${Math.min(100, Math.max(0, m.probability * 100))}%`,
                          background: m.prediction === 1 ? '#ff4444' : MODEL_COLORS[name],
                        }}
                      />
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </ChartCard>

        <ChartCard
          title="Heuristic Risk Factors & Anomaly Scores"
          subtitle="6-signal rule breakdown (0–100) + unsupervised outlier scores"
          height="auto"
        >
          {risk?.factors?.length > 0 && (
            <div className="live-factor-list">
              {risk.factors.map(f => (
                <div key={f.key} className="live-factor-row">
                  <div className="live-factor-head">
                    <span>{f.label} <span className="muted">({f.weight_pct}%)</span></span>
                    <span className="mono">+{f.contribution_points.toFixed(1)} pts</span>
                  </div>
                  <div className="live-prob-track" style={{ height: 5 }}>
                    <div
                      className="live-prob-fill"
                      style={{
                        width: `${Math.min(100, Math.max(0, f.normalized_value * 100))}%`,
                        background: TIER_COLORS[risk?.risk_tier] || '#00d4ff',
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="detail-grid" style={{ marginTop: 14 }}>
            <div className="detail-stat">
              <div className="detail-stat-label">Session ID</div>
              <div className="detail-stat-val mono">{result.session_id}</div>
            </div>
            <div className="detail-stat">
              <div className="detail-stat-label">Isolation Forest</div>
              <div className="detail-stat-val mono">
                {anomaly?.iso_anomaly ? 'Anomaly' : 'Normal'} ({anomaly?.iso_anomaly_score?.toFixed(4)})
              </div>
            </div>
            <div className="detail-stat">
              <div className="detail-stat-label">LOF (Novelty)</div>
              <div className="detail-stat-val mono">
                {anomaly?.lof_novelty_anomaly ? 'Anomaly' : 'Normal'} ({anomaly?.lof_novelty_score?.toFixed(4)})
              </div>
            </div>
            <div className="detail-stat">
              <div className="detail-stat-label">Login Bounds (Train)</div>
              <div className="detail-stat-val mono">
                {risk?.login_attempts_bounds?.min}–{risk?.login_attempts_bounds?.max}
              </div>
            </div>
            {inputSummary && Object.entries(inputSummary).map(([k, v]) => (
              <div key={k} className="detail-stat">
                <div className="detail-stat-label">{k.replace(/_/g, ' ')}</div>
                <div className="detail-stat-val mono">{String(v)}</div>
              </div>
            ))}
          </div>
          <div className="live-note" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span>
              Session telemetry provides <span className="mono">ip_reputation_score</span> (0–1), not a raw IP/domain/hash.
            </span>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {onOpenAiAnalyst && (
                <button
                  type="button"
                  className="page-btn"
                  onClick={() => onOpenAiAnalyst({ session_id: result.session_id, inference_id: result.inference_id })}
                >
                  Ask AI Analyst →
                </button>
              )}
              {onOpenThreatIntel && (
                <button type="button" className="page-btn" onClick={onOpenThreatIntel}>
                  Investigate External IOC →
                </button>
              )}
            </div>
          </div>
        </ChartCard>
      </div>
    </div>
  )
}

export default function LiveThreatDetection({ backendStatus, onHealthCheck, onOpenThreatIntel, onOpenAiAnalyst }) {
  const [mode, setMode] = useState('manual')
  const [form, setForm] = useState(INITIAL_FORM)
  const [manualLoading, setManualLoading] = useState(false)
  const [manualError, setManualError] = useState(null)
  const [manualResult, setManualResult] = useState(null)
  const [manualSummary, setManualSummary] = useState(null)

  const fileInputRef = useRef(null)
  const [csvFile, setCsvFile] = useState(null)
  const [csvLoading, setCsvLoading] = useState(false)
  const [csvError, setCsvError] = useState(null)
  const [csvResponse, setCsvResponse] = useState(null)
  const [selectedCsvRow, setSelectedCsvRow] = useState(null)

  const [csvSearch, setCsvSearch] = useState('')
  const [csvClassFilter, setCsvClassFilter] = useState('All')
  const [csvTierFilter, setCsvTierFilter] = useState('All')
  const [csvPage, setCsvPage] = useState(1)
  const CSV_PER_PAGE = 10

  const updateField = (key, val) => {
    setForm(prev => ({ ...prev, [key]: val }))
    if (manualError) setManualError(null)
  }

  const submitManual = async (e) => {
    e?.preventDefault()
    const validationErr = validateManualForm(form)
    if (validationErr) {
      setManualError(validationErr)
      return
    }
    setManualLoading(true)
    setManualError(null)
    const payload = {
      session_id: form.session_id.trim() || null,
      network_packet_size: Number(form.network_packet_size),
      protocol_type: form.protocol_type,
      login_attempts: Number(form.login_attempts),
      session_duration: Number(form.session_duration),
      encryption_used: form.encryption_used,
      ip_reputation_score: Number(form.ip_reputation_score),
      failed_logins: Number(form.failed_logins),
      browser_type: form.browser_type,
      unusual_time_access: Number(form.unusual_time_access),
      source: 'manual',
    }
    try {
      const res = await predictSession(payload)
      setManualResult(res)
      setManualSummary({
        protocol_type: payload.protocol_type,
        encryption_used: payload.encryption_used,
        ip_reputation_score: payload.ip_reputation_score,
        failed_logins: `${payload.failed_logins}/${payload.login_attempts}`,
      })
    } catch (err) {
      setManualError(err.message || 'Prediction request failed')
      if (onHealthCheck) onHealthCheck()
    } finally {
      setManualLoading(false)
    }
  }

  const handleFileSelect = (e) => {
    const file = e.target.files?.[0] || null
    setCsvError(null)
    if (!file) {
      setCsvFile(null)
      return
    }
    if (!file.name.toLowerCase().endsWith('.csv')) {
      setCsvError('Invalid file type. Please select a .csv file.')
      setCsvFile(null)
      return
    }
    if (file.size === 0) {
      setCsvError('Selected CSV file is empty.')
      setCsvFile(null)
      return
    }
    if (file.size > 2 * 1024 * 1024) {
      setCsvError('File exceeds the 2 MB upload limit.')
      setCsvFile(null)
      return
    }
    setCsvFile(file)
  }

  const submitCsv = async () => {
    if (!csvFile) {
      setCsvError('Please select a valid .csv file first.')
      return
    }
    setCsvLoading(true)
    setCsvError(null)
    setSelectedCsvRow(null)
    setCsvPage(1)
    try {
      const res = await predictCsv(csvFile)
      setCsvResponse(res)
      if (res.results?.length > 0) setSelectedCsvRow(res.results[0])
    } catch (err) {
      setCsvError(err.message || 'CSV upload failed')
      if (onHealthCheck) onHealthCheck()
    } finally {
      setCsvLoading(false)
    }
  }

  const resetCsvUpload = () => {
    setCsvFile(null)
    setCsvError(null)
    setCsvResponse(null)
    setSelectedCsvRow(null)
    setCsvSearch('')
    setCsvClassFilter('All')
    setCsvTierFilter('All')
    setCsvPage(1)
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  const duplicateCount = useMemo(() => {
    if (!csvResponse) return 0
    if (typeof csvResponse.duplicate_rows === 'number') return csvResponse.duplicate_rows
    return (csvResponse.errors || []).filter(e => e.error_type === 'duplicate').length
  }, [csvResponse])

  const invalidCount = useMemo(() => {
    if (!csvResponse) return 0
    if (typeof csvResponse.invalid_rows === 'number') return csvResponse.invalid_rows
    return (csvResponse.errors || []).filter(e => e.error_type !== 'duplicate').length
  }, [csvResponse])

  const filteredCsvResults = useMemo(() => {
    const list = csvResponse?.results || []
    return list.filter(item => {
      const r = item.result
      if (csvSearch.trim() && !r.session_id.toLowerCase().includes(csvSearch.trim().toLowerCase())) {
        return false
      }
      if (csvClassFilter === 'Attack' && r.best_model.prediction !== 1) return false
      if (csvClassFilter === 'Normal' && r.best_model.prediction !== 0) return false
      if (csvTierFilter !== 'All' && r.risk.risk_tier !== csvTierFilter) return false
      return true
    })
  }, [csvResponse, csvSearch, csvClassFilter, csvTierFilter])

  const csvTotalPages = Math.ceil(filteredCsvResults.length / CSV_PER_PAGE)
  const pagedCsvResults = filteredCsvResults.slice(
    (csvPage - 1) * CSV_PER_PAGE,
    csvPage * CSV_PER_PAGE
  )

  return (
    <div className="page-shell">
      <PageHeader
        moduleId="live"
        eyebrow="Command Center"
        title="Live Threat Detection"
        subtitle="Real-time ML classification, composite risk scoring & anomaly detection"
        icon={Radio}
        statusText={backendStatus === 'online' ? 'ML READY' : 'API OFFLINE'}
        statusTone={backendStatus === 'online' ? 'online' : 'offline'}
      />

      {backendStatus === 'offline' && (
        <div className="live-alert live-alert-error">
          <div>
            <strong>Backend API is offline.</strong> Start FastAPI on port 8000 to run live ML predictions.
          </div>
          {onHealthCheck && (
            <button className="page-btn" onClick={onHealthCheck}>Retry Connection</button>
          )}
        </div>
      )}

      <div className="live-tabs">
        <button
          type="button"
          className={`live-tab ${mode === 'manual' ? 'active' : ''}`}
          onClick={() => setMode('manual')}
        >
          Manual Session Analysis
        </button>
        <button
          type="button"
          className={`live-tab ${mode === 'csv' ? 'active' : ''}`}
          onClick={() => setMode('csv')}
        >
          CSV Batch Upload
        </button>
      </div>

      {mode === 'manual' ? (
        <>
          <ChartCard title="Session Telemetry Input" subtitle="All 9 model features required — validated against training schema" height="auto">
            <form onSubmit={submitManual} className="live-form" noValidate>
              <div className="live-form-grid">
                <div className="live-field">
                  <label className="filter-label" htmlFor="field-session-id">Session ID (optional)</label>
                  <input
                    id="field-session-id"
                    name="session_id"
                    type="text"
                    autoComplete="off"
                    className="live-input"
                    placeholder="Auto-generated if blank"
                    value={form.session_id}
                    onChange={e => updateField('session_id', e.target.value)}
                    maxLength={64}
                  />
                </div>
                <div className="live-field">
                  <label className="filter-label" htmlFor="field-packet-size">Packet Size (bytes, 1–65535)</label>
                  <input
                    id="field-packet-size"
                    name="network_packet_size"
                    type="text"
                    inputMode="numeric"
                    autoComplete="off"
                    className="live-input"
                    value={form.network_packet_size}
                    onChange={e => updateField('network_packet_size', e.target.value)}
                    required
                  />
                </div>
                <div className="live-field">
                  <label className="filter-label" htmlFor="field-protocol">Protocol Type</label>
                  <select id="field-protocol" name="protocol_type" className="filter-select" value={form.protocol_type} onChange={e => updateField('protocol_type', e.target.value)}>
                    <option value="TCP">TCP</option>
                    <option value="UDP">UDP</option>
                    <option value="ICMP">ICMP</option>
                  </select>
                </div>
                <div className="live-field">
                  <label className="filter-label" htmlFor="field-encryption">Encryption Used</label>
                  <select id="field-encryption" name="encryption_used" className="filter-select" value={form.encryption_used} onChange={e => updateField('encryption_used', e.target.value)}>
                    <option value="AES">AES</option>
                    <option value="DES">DES</option>
                    <option value="None">None</option>
                  </select>
                </div>
                <div className="live-field">
                  <label className="filter-label" htmlFor="field-login-attempts">Login Attempts (1–10000)</label>
                  <input
                    id="field-login-attempts"
                    name="login_attempts"
                    type="text"
                    inputMode="numeric"
                    autoComplete="off"
                    className="live-input"
                    value={form.login_attempts}
                    onChange={e => updateField('login_attempts', e.target.value)}
                    required
                  />
                </div>
                <div className="live-field">
                  <label className="filter-label" htmlFor="field-failed-logins">Failed Logins (≤ attempts)</label>
                  <input
                    id="field-failed-logins"
                    name="failed_logins"
                    type="text"
                    inputMode="numeric"
                    autoComplete="off"
                    className="live-input"
                    value={form.failed_logins}
                    onChange={e => updateField('failed_logins', e.target.value)}
                    required
                  />
                </div>
                <div className="live-field">
                  <label className="filter-label" htmlFor="field-session-duration">Session Duration (sec)</label>
                  <input
                    id="field-session-duration"
                    name="session_duration"
                    type="text"
                    inputMode="decimal"
                    autoComplete="off"
                    className="live-input"
                    value={form.session_duration}
                    onChange={e => updateField('session_duration', e.target.value)}
                    required
                  />
                </div>
                <div className="live-field">
                  <label className="filter-label" htmlFor="field-ip-rep">IP Reputation Score (0.0–1.0)</label>
                  <input
                    id="field-ip-rep"
                    name="ip_reputation_score"
                    type="text"
                    inputMode="decimal"
                    autoComplete="off"
                    className="live-input"
                    value={form.ip_reputation_score}
                    onChange={e => updateField('ip_reputation_score', e.target.value)}
                    required
                  />
                </div>
                <div className="live-field">
                  <label className="filter-label" htmlFor="field-browser">Browser Type</label>
                  <select id="field-browser" name="browser_type" className="filter-select" value={form.browser_type} onChange={e => updateField('browser_type', e.target.value)}>
                    <option value="Chrome">Chrome</option>
                    <option value="Firefox">Firefox</option>
                    <option value="Edge">Edge</option>
                    <option value="Safari">Safari</option>
                    <option value="Unknown">Unknown</option>
                  </select>
                </div>
                <div className="live-field">
                  <label className="filter-label" htmlFor="field-unusual-time">Unusual Time Access</label>
                  <select id="field-unusual-time" name="unusual_time_access" className="filter-select" value={form.unusual_time_access} onChange={e => updateField('unusual_time_access', e.target.value)}>
                    <option value="0">0 (Normal Hours)</option>
                    <option value="1">1 (Unusual Hours)</option>
                  </select>
                </div>
              </div>

              {manualError && (
                <div className="live-alert live-alert-error" style={{ marginTop: 12 }}>
                  <span>⚠ {manualError}</span>
                  <button type="button" className="page-btn" onClick={submitManual} disabled={manualLoading}>
                    Retry
                  </button>
                </div>
              )}

              <div className="live-actions">
                <button type="submit" className="live-btn-primary" disabled={manualLoading}>
                  {manualLoading ? 'Analyzing Session...' : 'Analyze Session'}
                </button>
                <button
                  type="button"
                  className="page-btn"
                  onClick={() => { setForm(INITIAL_FORM); setManualError(null) }}
                  disabled={manualLoading}
                >
                  Reset Form
                </button>
              </div>
            </form>
          </ChartCard>

          <AnalysisResultPanel result={manualResult} inputSummary={manualSummary} onOpenThreatIntel={onOpenThreatIntel} onOpenAiAnalyst={onOpenAiAnalyst} />
        </>
      ) : (
        <>
          <ChartCard title="CSV Batch Upload" subtitle="Upload up to 500 sessions (.csv, max 2 MB)" height="auto">
            <div className="live-csv-box">
              <div className="live-csv-info">
                <div style={{ fontWeight: 600, fontSize: 13, color: '#f1f5f9', marginBottom: 4 }}>
                  Supported CSV Schema
                </div>
                <div style={{ fontSize: 12, color: '#94a3b8' }}>
                  Required columns:
                </div>
                <div className="csv-col-chips">
                  {REQUIRED_CSV_COLS.map((col) => (
                    <span key={col} className="csv-col-chip">{col}</span>
                  ))}
                  <span className="csv-col-chip optional">session_id (optional)</span>
                </div>
              </div>
              <div className="live-csv-controls">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".csv,text/csv"
                  onChange={handleFileSelect}
                  className="live-file-input"
                />
                <button
                  type="button"
                  className="live-btn-primary"
                  onClick={submitCsv}
                  disabled={csvLoading || !csvFile}
                >
                  {csvLoading ? 'Processing CSV...' : 'Analyze CSV'}
                </button>
                {(csvFile || csvResponse) && (
                  <button
                    type="button"
                    className="page-btn"
                    onClick={resetCsvUpload}
                    disabled={csvLoading}
                  >
                    Upload Another CSV
                  </button>
                )}
              </div>
              {csvFile && (
                <div style={{ fontSize: 12.5, color: '#00d4ff', display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span>Selected file:</span>
                  <span className="mono" style={{ fontWeight: 600 }}>{csvFile.name}</span>
                  <span style={{ color: '#94a3b8' }}>({(csvFile.size / 1024).toFixed(1)} KB)</span>
                </div>
              )}
              {csvError && (
                <div className="live-alert live-alert-error" style={{ marginTop: 12 }}>
                  <span>⚠ {csvError}</span>
                  {csvFile && (
                    <button type="button" className="page-btn" onClick={submitCsv} disabled={csvLoading}>
                      Retry
                    </button>
                  )}
                </div>
              )}
            </div>
          </ChartCard>

          {csvResponse && (
            <div className="live-results">
              <div className="kpi-grid" style={{ gridTemplateColumns: 'repeat(4, 1fr)' }}>
                <KPICard label="Total Rows" value={csvResponse.total_rows} sub={csvResponse.filename} color="#00d4ff" icon="▤" />
                <KPICard label="Successfully Saved" value={csvResponse.successful_rows} sub="New sessions persisted" color="#00ff88" icon="✓" />
                <KPICard label="Duplicate Rows" value={duplicateCount} sub="Already in database / file" color={duplicateCount > 0 ? '#fbbf24' : '#8098b8'} icon="◈" />
                <KPICard label="Invalid Rows" value={invalidCount} sub="Validation / format errors" color={invalidCount > 0 ? '#ff4444' : '#8098b8'} icon="⚠" />
              </div>

              {csvResponse.successful_rows === 0 && duplicateCount > 0 && invalidCount === 0 && (
                <div className="live-alert live-alert-warn">
                  <div>
                    <strong>All records were already processed. No new sessions were saved.</strong>
                    <div style={{ fontSize: 12, marginTop: 4, opacity: 0.9 }}>
                      Existing database records were preserved without modification. Upload a CSV with new unique <span className="mono">session_id</span> values (or leave <span className="mono">session_id</span> blank to auto-generate) to test fresh records.
                    </div>
                  </div>
                </div>
              )}

              {csvResponse.successful_rows === 0 && (duplicateCount === 0 || invalidCount > 0) && (
                <div className="live-alert live-alert-info">
                  <div>
                    <strong>No new sessions were saved from this upload.</strong>
                    {duplicateCount > 0 && ' Duplicate session IDs were skipped to preserve existing records; '}
                    {invalidCount > 0 && 'fix the invalid rows listed below or '}
                    upload a CSV with new unique <span className="mono">session_id</span> values to test fresh records.
                  </div>
                </div>
              )}

              {csvResponse.errors?.length > 0 && (
                <div className="table-section" style={{ marginBottom: 20 }}>
                  <div className="section-label" style={{ color: '#ff8c00' }}>
                    Skipped / Failed Rows ({csvResponse.errors.length})
                  </div>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Row #</th>
                          <th>Session ID</th>
                          <th>Type</th>
                          <th>Reason</th>
                        </tr>
                      </thead>
                      <tbody>
                        {csvResponse.errors.map((err, i) => (
                          <tr key={i}>
                            <td className="mono">{err.row_number}</td>
                            <td className="mono">{err.session_id || '—'}</td>
                            <td>
                              <span className={`badge ${err.error_type === 'duplicate' ? 'badge-amber' : 'badge-red'}`}>
                                {err.error_type === 'duplicate' ? 'Duplicate' : 'Validation'}
                              </span>
                            </td>
                            <td style={{ color: err.error_type === 'duplicate' ? '#fde68a' : '#fca5a5' }}>{err.error}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              <div className="filter-bar">
                <div className="search-wrap">
                  <span className="search-icon">⌕</span>
                  <input
                    className="search-input"
                    placeholder="Search uploaded session ID..."
                    value={csvSearch}
                    onChange={e => { setCsvSearch(e.target.value); setCsvPage(1) }}
                  />
                </div>
                <div className="filter-select-wrap">
                  <label className="filter-label">Classification</label>
                  <select
                    className="filter-select"
                    value={csvClassFilter}
                    onChange={e => { setCsvClassFilter(e.target.value); setCsvPage(1) }}
                  >
                    <option value="All">All</option>
                    <option value="Attack">Attack</option>
                    <option value="Normal">Normal</option>
                  </select>
                </div>
                <div className="filter-select-wrap">
                  <label className="filter-label">Risk Tier</label>
                  <select
                    className="filter-select"
                    value={csvTierFilter}
                    onChange={e => { setCsvTierFilter(e.target.value); setCsvPage(1) }}
                  >
                    <option value="All">All</option>
                    <option value="Low">Low</option>
                    <option value="Medium">Medium</option>
                    <option value="High">High</option>
                    <option value="Critical">Critical</option>
                  </select>
                </div>
              </div>

              <div className="table-section">
                {csvResponse.successful_rows === 0 ? (
                  <div className="chart-card" style={{ padding: 32, textAlign: 'center', color: '#8098b8' }}>
                    No new sessions were saved from this upload.
                  </div>
                ) : pagedCsvResults.length === 0 ? (
                  <div className="chart-card" style={{ padding: 32, textAlign: 'center', color: '#8098b8' }}>
                    No uploaded results match the current filters.
                  </div>
                ) : (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Row #</th>
                          <th>Session ID</th>
                          <th>Verdict</th>
                          <th>Best Prob</th>
                          <th>Risk Score</th>
                          <th>Risk Tier</th>
                          <th>Anomaly</th>
                        </tr>
                      </thead>
                      <tbody>
                        {pagedCsvResults.map(item => {
                          const r = item.result
                          const outcome = classifyOutcome(r)
                          const isSel = selectedCsvRow?.result?.session_id === r.session_id
                          return (
                            <tr
                              key={r.session_id}
                              className={`clickable-row ${isSel ? 'row-selected' : ''}`}
                              onClick={() => setSelectedCsvRow(item)}
                            >
                              <td className="mono">{item.row_number}</td>
                              <td className="mono">{r.session_id}</td>
                              <td><span className={`badge badge-${outcome.tone === 'red' ? 'red' : outcome.tone === 'amber' ? 'gray' : 'green'}`}>{outcome.label}</span></td>
                              <td className="mono">{(r.best_model.probability * 100).toFixed(2)}%</td>
                              <td className="mono">{r.risk.risk_score.toFixed(1)}</td>
                              <td><span className={`badge badge-tier-${r.risk.risk_tier.toLowerCase()}`}>{r.risk.risk_tier}</span></td>
                              <td><span className={`badge ${r.anomaly.consensus_anomaly ? 'badge-red' : 'badge-gray'}`}>{r.anomaly.consensus_anomaly ? 'Consensus' : 'Normal'}</span></td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
                <div className="pagination">
                  <button className="page-btn" disabled={csvPage <= 1} onClick={() => setCsvPage(p => p - 1)}>← Prev</button>
                  <span className="page-info">
                    Page {csvTotalPages === 0 ? 0 : csvPage} of {csvTotalPages} · {filteredCsvResults.length} matching
                  </span>
                  <button className="page-btn" disabled={csvPage >= csvTotalPages} onClick={() => setCsvPage(p => p + 1)}>Next →</button>
                </div>
              </div>

              {selectedCsvRow && (
                <AnalysisResultPanel
                  result={selectedCsvRow.result}
                  inputSummary={selectedCsvRow.input_summary}
                  onOpenThreatIntel={onOpenThreatIntel}
                  onOpenAiAnalyst={onOpenAiAnalyst}
                />
              )}
            </div>
          )}
        </>
      )}
    </div>
  )
}
