import { useState, useEffect, useCallback } from 'react'
import { Bot, Sparkles, Cpu, ShieldCheck } from 'lucide-react'
import KPICard from '../components/KPICard'
import ChartCard from '../components/ChartCard'
import PageHeader from '../components/PageHeader'
import {
  getAiStatus,
  getIntegrationsStatus,
  aiChat,
  aiExplainSession,
  aiInvestigationReport,
  downloadInvestigationPdf,
} from '../api/client'

const SUGGESTED_QUESTIONS = [
  'Why did the ML models classify this session as Attack or Normal?',
  'Why might the heuristic risk score differ from the ML verdict?',
  'What do the Isolation Forest and LOF anomaly scores indicate?',
  'What immediate containment and investigation steps should I take?',
]

function downloadFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

function reportToMarkdown(resp) {
  const r = resp.report
  if (!r) return ''
  const sec = (title, items) =>
    `### ${title}\n${(items || []).map(x => `- ${x}`).join('\n') || '- None'}\n`
  return [
    `# SentinelX Investigation Report`,
    `- **Session ID:** ${resp.session_id || 'N/A'}`,
    `- **Inference ID:** ${resp.inference_id ?? 'N/A'}`,
    `- **Model Used:** ${resp.model_used}`,
    `- **Generated At:** ${resp.created_at}`,
    '',
    `## Incident Summary\n${r.incident_summary}\n`,
    sec('Observed Evidence', r.evidence),
    `## Risk Assessment\n${r.risk_assessment}\n`,
    `## ML & Anomaly Analysis\n${r.ml_and_anomaly_analysis}\n`,
    `## Threat Intelligence Findings\n${r.ioc_findings}\n`,
    `## Recommendations (Advisory Only)`,
    sec('Immediate Actions', r.recommendations?.immediate_actions),
    sec('Investigation', r.recommendations?.investigation),
    sec('Mitigation', r.recommendations?.mitigation),
    sec('Prevention', r.recommendations?.prevention),
    `## Limitations\n${r.limitations}\n`,
    `> ${r.ai_disclaimer}`,
  ].join('\n')
}

function RecommendationsGrid({ rec }) {
  if (!rec) return null
  const sections = [
    ['Immediate Actions', rec.immediate_actions, '#ff4444'],
    ['Investigation', rec.investigation, '#00d4ff'],
    ['Mitigation', rec.mitigation, '#fbbf24'],
    ['Prevention', rec.prevention, '#00ff88'],
  ]
  return (
    <div className="chart-grid col-2" style={{ marginTop: 10 }}>
      {sections.map(([title, items, color]) => (
        <div key={title} className="detail-stat" style={{ padding: 12 }}>
          <div className="detail-stat-label" style={{ color, marginBottom: 6 }}>{title}</div>
          {items?.length ? (
            <ul style={{ paddingLeft: 16, margin: 0, fontSize: 12, color: '#e2e8f0', lineHeight: 1.55 }}>
              {items.map((it, idx) => <li key={idx}>{it}</li>)}
            </ul>
          ) : (
            <div style={{ fontSize: 12, color: '#8098b8' }}>None specified.</div>
          )}
        </div>
      ))}
    </div>
  )
}

export default function AISecurityAnalyst({ backendStatus, activeDatasetId = 'sample', onHealthCheck, initialContext }) {
  const [aiStatus, setAiStatus] = useState(null)
  const [liveHealth, setLiveHealth] = useState(null)
  const [sessionId, setSessionId] = useState(initialContext?.session_id || '')
  const [inferenceId, setInferenceId] = useState(initialContext?.inference_id ? String(initialContext.inference_id) : '')
  const [iocType, setIocType] = useState('')
  const [iocIndicator, setIocIndicator] = useState('')

  const [inputMsg, setInputMsg] = useState('')
  const [messages, setMessages] = useState([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const [reportLoading, setReportLoading] = useState(false)
  const [reportResp, setReportResp] = useState(null)
  const [reportNotice, setReportNotice] = useState(null)

  useEffect(() => {
    if (initialContext?.session_id) setSessionId(initialContext.session_id)
    if (initialContext?.inference_id) setInferenceId(String(initialContext.inference_id))
  }, [initialContext])

  const loadStatus = useCallback(async () => {
    try {
      const [st, health] = await Promise.all([
        getAiStatus(),
        getIntegrationsStatus().catch(() => null),
      ])
      setAiStatus(st)
      if (health?.gemini) setLiveHealth(health.gemini)
    } catch {
      // handled by backendStatus
    }
  }, [])

  useEffect(() => {
    loadStatus()
  }, [loadStatus])

  const buildContextPayload = () => ({
    session_id: sessionId.trim() || null,
    inference_id: inferenceId.trim() ? Number(inferenceId.trim()) : null,
    ioc_type: iocType || null,
    ioc_indicator: iocIndicator.trim() || null,
  })

  const sendChat = async (textOverride) => {
    const msg = (textOverride ?? inputMsg).trim()
    if (!msg) {
      setError('Please enter a security question.')
      return
    }
    if (iocIndicator.trim() && !iocType) {
      setError('Please select an IOC Type (IP, Domain, or Hash) for the entered indicator.')
      return
    }
    setLoading(true)
    setError(null)
    const historyPayload = messages
      .filter(m => m.role === 'user' || m.role === 'assistant')
      .slice(-10)
      .map(m => ({ role: m.role, content: m.text.slice(0, 1000) }))

    setMessages(prev => [...prev, { role: 'user', text: msg }])
    if (!textOverride) setInputMsg('')

    try {
      const res = await aiChat({
        message: msg,
        ...buildContextPayload(),
        history: historyPayload,
      })
      if (res.request_status !== 'ok' || !res.reply) {
        setError(res.error || `Gemini returned status: ${res.request_status}`)
        setMessages(prev => [
          ...prev,
          { role: 'assistant', text: res.error || `Unavailable (${res.request_status})`, status: res.request_status, observed_facts: res.observed_facts },
        ])
      } else {
        setMessages(prev => [
          ...prev,
          {
            role: 'assistant',
            text: res.reply.answer,
            status: 'ok',
            reply: res.reply,
            observed_facts: res.observed_facts,
            model_used: res.model_used,
          },
        ])
      }
    } catch (err) {
      setError(err.message || 'AI chat request failed')
      if (onHealthCheck) onHealthCheck()
    } finally {
      setLoading(false)
    }
  }

  const handleExplainSession = async () => {
    if (!sessionId.trim() && !inferenceId.trim()) {
      setError('Enter a Session ID or Inference ID first to explain a session.')
      return
    }
    setLoading(true)
    setError(null)
    setMessages(prev => [...prev, { role: 'user', text: `Explain session ${sessionId.trim() || `#${inferenceId}`}` }])
    try {
      const res = await aiExplainSession(buildContextPayload())
      if (res.request_status !== 'ok' || !res.reply) {
        setError(res.error || `Gemini returned status: ${res.request_status}`)
        setMessages(prev => [
          ...prev,
          { role: 'assistant', text: res.error || `Unavailable (${res.request_status})`, status: res.request_status, observed_facts: res.observed_facts },
        ])
      } else {
        setMessages(prev => [
          ...prev,
          {
            role: 'assistant',
            text: res.reply.answer,
            status: 'ok',
            reply: res.reply,
            observed_facts: res.observed_facts,
            model_used: res.model_used,
          },
        ])
      }
    } catch (err) {
      setError(err.message || 'Explain session failed')
      if (onHealthCheck) onHealthCheck()
    } finally {
      setLoading(false)
    }
  }

  const handleGenerateReport = async () => {
    if (iocIndicator.trim() && !iocType) {
      setError('Please select an IOC Type (IP, Domain, or Hash) for the entered indicator.')
      return
    }
    setReportLoading(true)
    setError(null)
    setReportNotice(null)
    try {
      const filename = await downloadInvestigationPdf(activeDatasetId)
      setReportNotice(`Downloaded ${filename}`)
      if (sessionId.trim() || inferenceId.trim() || iocIndicator.trim()) {
        const res = await aiInvestigationReport(buildContextPayload())
        setReportResp(res)
      }
    } catch (err) {
      setError(err.message || 'Investigation report generation failed')
      if (onHealthCheck) onHealthCheck()
    } finally {
      setReportLoading(false)
    }
  }

  const clearConversation = () => {
    setMessages([])
    setError(null)
  }

  return (
    <div className="page-shell">
      <PageHeader
        moduleId="ai"
        eyebrow="AI & Risk Analytics"
        title="AI Security Analyst"
        subtitle="Gemini copilot grounded in SQLite ML predictions, risk factors & Threat Intelligence"
        icon={Bot}
        statusText={
          backendStatus === 'online'
            ? (liveHealth?.label || (aiStatus?.configured ? 'GEMINI READY' : 'API KEY MISSING'))
            : 'API OFFLINE'
        }
        statusTone={backendStatus === 'online' ? 'online' : 'offline'}
      />

      {backendStatus === 'offline' && (
        <div className="live-alert live-alert-error">
          <span><strong>Backend API is offline.</strong> Start FastAPI on port 8000 to use AI Security Analyst.</span>
          {onHealthCheck && <button className="page-btn" onClick={onHealthCheck}>Retry Connection</button>}
        </div>
      )}

      {aiStatus && (
        <div className="kpi-grid" style={{ marginBottom: 18 }}>
          <KPICard
            label="Gemini API Status"
            value={liveHealth?.label || (aiStatus.configured ? 'Configured' : 'API key missing')}
            sub={liveHealth?.detail ? `${liveHealth.detail} · Keys backend-only` : 'Keys remain backend-only'}
            color={
              liveHealth
                ? (liveHealth.status === 'working' ? '#10b981' : liveHealth.status === 'auth_failed' ? '#ef4444' : '#f59e0b')
                : (aiStatus.configured ? '#10b981' : '#f59e0b')
            }
            icon={<Sparkles size={15} />}
          />
          <KPICard
            label="Configured Model"
            value={aiStatus.model}
            sub={`Timeout: ${aiStatus.timeout_seconds}s`}
            color="#00d4ff"
            icon={<Cpu size={15} />}
          />
          <KPICard
            label="Execution Guardrail"
            value="Advisory Only"
            sub="Never overrides ML or auto-acts"
            color="#a855f7"
            icon={<ShieldCheck size={15} />}
          />
        </div>
      )}

      <ChartCard title="Authoritative Investigation Context" subtitle="Backend fetches real session, ML, and IOC records from SQLite" height="auto">
        <div className="live-form-grid">
          <div className="live-field">
            <label className="filter-label" htmlFor="ai-session-id">Session ID (optional)</label>
            <input
              id="ai-session-id"
              type="text"
              className="live-input"
              placeholder="e.g. SID_00001 or live session ID"
              value={sessionId}
              onChange={e => setSessionId(e.target.value)}
              maxLength={64}
            />
          </div>
          <div className="live-field">
            <label className="filter-label" htmlFor="ai-inference-id">Inference ID (optional)</label>
            <input
              id="ai-inference-id"
              type="text"
              inputMode="numeric"
              className="live-input"
              placeholder="Auto-resolved from Session ID if blank"
              value={inferenceId}
              onChange={e => setInferenceId(e.target.value)}
            />
          </div>
          <div className="live-field">
            <label className="filter-label" htmlFor="ai-ioc-type">External IOC Type (optional)</label>
            <select id="ai-ioc-type" className="filter-select" value={iocType} onChange={e => setIocType(e.target.value)}>
              <option value="">None</option>
              <option value="ip">Public IP</option>
              <option value="domain">Domain</option>
              <option value="hash">File Hash</option>
            </select>
          </div>
          <div className="live-field">
            <label className="filter-label" htmlFor="ai-ioc-val">External IOC Value (optional)</label>
            <input
              id="ai-ioc-val"
              type="text"
              className="live-input"
              placeholder="e.g. 8.8.8.8 or example.com"
              value={iocIndicator}
              onChange={e => setIocIndicator(e.target.value)}
              maxLength={255}
            />
          </div>
        </div>
        <div className="live-actions" style={{ flexWrap: 'wrap' }}>
          <button type="button" className="live-btn-primary" onClick={handleExplainSession} disabled={loading || reportLoading}>
            {loading ? 'Working...' : 'Explain Session'}
          </button>
          <button type="button" className="page-btn" onClick={handleGenerateReport} disabled={loading || reportLoading}>
            {reportLoading ? 'Generating Report...' : 'Generate Investigation Report'}
          </button>
          {messages.length > 0 && (
            <button type="button" className="page-btn" onClick={clearConversation} disabled={loading}>
              Clear Conversation
            </button>
          )}
        </div>
      </ChartCard>

      {error && (
        <div className="live-alert live-alert-error" style={{ marginTop: 14 }}>
          <span>⚠ {error}</span>
        </div>
      )}

      {reportNotice && (
        <div className="live-alert" style={{ marginTop: 14, borderColor: 'rgba(16,185,129,0.35)', background: 'rgba(16,185,129,0.1)', color: '#34d399' }}>
          <span>✓ {reportNotice}</span>
        </div>
      )}

      <div style={{ marginTop: 18 }}>
        <ChartCard title="AI Analyst Chat" subtitle="Ask questions about ML verdicts, risk signals, anomalies, or IOC findings" height="auto">
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 14 }}>
            {SUGGESTED_QUESTIONS.map((q, i) => (
              <button
                key={i}
                type="button"
                className="page-btn"
                style={{ fontSize: 11 }}
                onClick={() => sendChat(q)}
                disabled={loading}
              >
                {q}
              </button>
            ))}
          </div>

          <div className="ai-chat-thread">
            {messages.length === 0 ? (
              <div style={{ padding: 24, textAlign: 'center', color: '#8098b8', fontSize: 13 }}>
                No messages yet. Select a suggested question or ask your own below.
              </div>
            ) : (
              messages.map((m, idx) => (
                <div key={idx} className={`ai-msg ai-msg-${m.role}`}>
                  <div className="ai-msg-meta">
                    <span>{m.role === 'user' ? 'Analyst' : `Gemini (${m.model_used || aiStatus?.model || 'AI'})`}</span>
                    {m.status && m.status !== 'ok' && <span className="badge badge-amber">{m.status}</span>}
                  </div>
                  <div className="ai-msg-body">{m.text}</div>
                  {m.reply && (
                    <div style={{ marginTop: 10 }}>
                      {m.reply.observed_evidence_used?.length > 0 && (
                        <div style={{ fontSize: 12, color: '#8098b8', marginBottom: 8 }}>
                          <strong style={{ color: '#00d4ff' }}>Observed Evidence:</strong>{' '}
                          {m.reply.observed_evidence_used.join(' · ')}
                        </div>
                      )}
                      <RecommendationsGrid rec={m.reply.recommendations} />
                      <div className="live-note" style={{ marginTop: 10 }}>
                        <strong>Confidence &amp; Limitations:</strong> {m.reply.confidence_and_limitations}
                        <br />
                        <em>{m.reply.ai_disclaimer}</em>
                      </div>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>

          <form
            onSubmit={e => { e.preventDefault(); sendChat() }}
            style={{ display: 'flex', gap: 10, marginTop: 14 }}
          >
            <input
              id="ai-chat-input"
              type="text"
              className="live-input"
              placeholder="Ask a security question (max 500 chars)..."
              value={inputMsg}
              onChange={e => setInputMsg(e.target.value)}
              maxLength={500}
            />
            <button type="submit" className="live-btn-primary" disabled={loading}>
              {loading ? 'Sending...' : 'Send'}
            </button>
          </form>
        </ChartCard>
      </div>

      {reportResp?.report && (
        <div style={{ marginTop: 18 }}>
          <ChartCard
            title="AI Investigation Report"
            subtitle={`Session: ${reportResp.session_id || 'General'} · Model: ${reportResp.model_used}`}
            height="auto"
          >
            <div style={{ display: 'flex', gap: 10, marginBottom: 14, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="page-btn"
                onClick={() =>
                  downloadFile(
                    `investigation_${reportResp.session_id || 'report'}.json`,
                    JSON.stringify(reportResp, null, 2),
                    'application/json'
                  )
                }
              >
                Export JSON
              </button>
              <button
                type="button"
                className="page-btn"
                onClick={() =>
                  downloadFile(
                    `investigation_${reportResp.session_id || 'report'}.md`,
                    reportToMarkdown(reportResp),
                    'text/markdown'
                  )
                }
              >
                Export Markdown
              </button>
            </div>

            <div className="detail-stat" style={{ marginBottom: 10, padding: 12 }}>
              <div className="detail-stat-label">Incident Summary</div>
              <div style={{ fontSize: 13, color: '#e2e8f0', marginTop: 4 }}>{reportResp.report.incident_summary}</div>
            </div>
            <div className="chart-grid col-2">
              <div className="detail-stat" style={{ padding: 12 }}>
                <div className="detail-stat-label">Risk Assessment</div>
                <div style={{ fontSize: 12.5, color: '#e2e8f0', marginTop: 4 }}>{reportResp.report.risk_assessment}</div>
              </div>
              <div className="detail-stat" style={{ padding: 12 }}>
                <div className="detail-stat-label">ML &amp; Anomaly Analysis</div>
                <div style={{ fontSize: 12.5, color: '#e2e8f0', marginTop: 4 }}>{reportResp.report.ml_and_anomaly_analysis}</div>
              </div>
            </div>
            <div className="detail-stat" style={{ marginTop: 10, padding: 12 }}>
              <div className="detail-stat-label">IOC / Threat Intelligence Findings</div>
              <div style={{ fontSize: 12.5, color: '#e2e8f0', marginTop: 4 }}>{reportResp.report.ioc_findings}</div>
            </div>
            <RecommendationsGrid rec={reportResp.report.recommendations} />
            <div className="live-note" style={{ marginTop: 12 }}>
              <strong>Limitations:</strong> {reportResp.report.limitations}
              <br />
              <em>{reportResp.report.ai_disclaimer}</em>
            </div>
          </ChartCard>
        </div>
      )}
    </div>
  )
}
