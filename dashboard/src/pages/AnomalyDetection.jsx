import { useState, useMemo } from 'react'
import ReactECharts from 'echarts-for-react'
import { Radar, Search, ChevronRight, X } from 'lucide-react'
import ChartCard from '../components/ChartCard'
import PageHeader from '../components/PageHeader'
import { base, axisStyle, baseTooltip } from '../utils/echarts'

export default function AnomalyDetection({ data, onNavigate }) {
  const { anomaly } = data
  const { summary, anomalyScatter, topAnomalies } = anomaly

  const [query, setQuery] = useState('')
  const [consensusOnly, setConsensusOnly] = useState(false)
  const [attackOnly, setAttackOnly] = useState(false)
  const [selectedSession, setSelectedSession] = useState(null)

  const filteredAnomalies = useMemo(() => {
    return (topAnomalies || []).filter((row) => {
      if (consensusOnly && !row.consensus_anomaly) return false
      if (attackOnly && !row.attack_detected) return false
      if (query.trim() && !String(row.session_id).toLowerCase().includes(query.trim().toLowerCase())) {
        return false
      }
      return true
    })
  }, [topAnomalies, consensusOnly, attackOnly, query])

  const vennOpt = base({
    tooltip: { ...baseTooltip, trigger: 'item', formatter: '{b}: {c} sessions ({d}%)' },
    legend: { bottom: 8, textStyle: { color: '#94a3b8' }, itemWidth: 12 },
    series: [{
      type: 'pie',
      radius: ['38%', '66%'],
      center: ['50%', '44%'],
      data: [
        { name: 'Isolation Forest Only', value: summary.isoOnly, itemStyle: { color: '#00d4ff', borderRadius: 4, borderColor: '#060913', borderWidth: 3 } },
        { name: 'LOF Only', value: summary.lofOnly, itemStyle: { color: '#a855f7', borderRadius: 4, borderColor: '#060913', borderWidth: 3 } },
        { name: 'Consensus (Both)', value: summary.consensusAnomalies, itemStyle: { color: '#ef4444', borderRadius: 4, borderColor: '#060913', borderWidth: 3 } },
        { name: 'Normal Sessions', value: summary.neither, itemStyle: { color: 'rgba(16,185,129,0.32)', borderRadius: 4, borderColor: '#060913', borderWidth: 3 } },
      ],
      label: { show: true, color: '#e2e8f0', fontSize: 10, formatter: '{b}\n{d}%' },
      emphasis: { scale: true, scaleSize: 5 },
    }],
  })

  const normalScatter = anomalyScatter.filter((d) => !d.consensus)
  const anomScatter = anomalyScatter.filter((d) => d.consensus)
  const scatterOpt = base({
    tooltip: {
      ...baseTooltip,
      trigger: 'item',
      formatter: (p) => `IF Score: ${p.value[0].toFixed(3)}<br/>LOF Score: ${p.value[1].toFixed(3)}<br/>Risk: ${p.value[2]}<br/>Attack: ${p.value[3] ? 'Yes' : 'No'}`,
    },
    legend: { top: 8, right: 12, textStyle: { color: '#94a3b8' }, itemWidth: 12 },
    xAxis: { ...axisStyle, type: 'value', name: 'Isolation Forest Score', nameLocation: 'center', nameGap: 32, nameTextStyle: { color: '#94a3b8' } },
    yAxis: { ...axisStyle, type: 'value', name: 'LOF Score', nameLocation: 'center', nameGap: 42, nameTextStyle: { color: '#94a3b8' } },
    grid: { left: 60, right: 20, top: 40, bottom: 55 },
    series: [
      {
        name: 'Normal',
        type: 'scatter',
        data: normalScatter.map((d) => [d.isoScore, d.lofScore, d.riskScore, d.attack]),
        symbolSize: 4,
        itemStyle: { color: 'rgba(0,212,255,0.35)' },
      },
      {
        name: 'Consensus Anomaly',
        type: 'scatter',
        data: anomScatter.map((d) => [d.isoScore, d.lofScore, d.riskScore, d.attack]),
        symbolSize: 7,
        itemStyle: { color: 'rgba(239,68,68,0.75)' },
      },
    ],
  })

  const capturePct = summary.consensusAnomalies
    ? ((summary.attacksInConsensus / summary.consensusAnomalies) * 100).toFixed(1)
    : '0.0'

  return (
    <div className="page-shell">
      <PageHeader
        moduleId="anomaly"
        eyebrow="Anomaly Investigation Centre"
        title="Anomaly Detection"
        subtitle="Unsupervised Isolation Forest + Local Outlier Factor outlier correlation & session triage"
        icon={Radar}
        actions={
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <span className="chip" style={{ '--c': '#00d4ff' }}>IF: {summary.isoAnomalies?.toLocaleString()}</span>
            <span className="chip" style={{ '--c': '#a855f7' }}>LOF: {summary.lofAnomalies?.toLocaleString()}</span>
            <span className="chip" style={{ '--c': '#ef4444' }}>Consensus: {summary.consensusAnomalies?.toLocaleString()} ({capturePct}% attacks)</span>
          </div>
        }
      />

      {/* ── Suspicious Session Explorer (Operational Primary) ─────────────── */}
      <section className="panel">
        <div className="soc-sec-head">
          <div>
            <div className="soc-sec-title"><Radar size={16} color="#00d4ff" /> Suspicious Session Explorer</div>
            <div className="soc-sec-sub">Click any flagged session to inspect IF/LOF scores and launch Session Inspector</div>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <div style={{ position: 'relative' }}>
              <Search size={13} style={{ position: 'absolute', left: 10, top: 10, color: '#64748b' }} />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter Session ID..."
                style={{
                  padding: '6px 10px 6px 28px',
                  borderRadius: 7,
                  border: '1px solid var(--border)',
                  background: '#060913',
                  color: '#f1f5f9',
                  fontSize: 12.5,
                }}
              />
            </div>
            <button
              type="button"
              className="soc-link-btn"
              style={consensusOnly ? { borderColor: '#ef4444', color: '#f87171', background: 'rgba(239,68,68,0.1)' } : undefined}
              onClick={() => setConsensusOnly((v) => !v)}
            >
              Consensus Only
            </button>
            <button
              type="button"
              className="soc-link-btn"
              style={attackOnly ? { borderColor: '#f59e0b', color: '#fbbf24', background: 'rgba(245,158,11,0.1)' } : undefined}
              onClick={() => setAttackOnly((v) => !v)}
            >
              Confirmed Attacks
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Session ID</th>
                <th>IF Score</th>
                <th>LOF Score</th>
                <th>Consensus</th>
                <th>Risk Score</th>
                <th>Risk Tier</th>
                <th>Protocol</th>
                <th>Encryption</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {filteredAnomalies.slice(0, 20).map((row, i) => (
                <tr
                  key={i}
                  onClick={() => setSelectedSession(row)}
                  style={{
                    cursor: 'pointer',
                    background: selectedSession?.session_id === row.session_id ? 'rgba(0,212,255,0.08)' : undefined,
                  }}
                >
                  <td className="mono" style={{ fontWeight: 600 }}>{row.session_id}</td>
                  <td className="mono">{(+row.iso_anomaly_score).toFixed(4)}</td>
                  <td className="mono">{(+row.lof_anomaly_score).toFixed(4)}</td>
                  <td><span className={`badge ${row.consensus_anomaly ? 'badge-red' : 'badge-gray'}`}>{row.consensus_anomaly ? 'Consensus' : 'Single'}</span></td>
                  <td className="mono">{(+row.risk_score).toFixed(1)}</td>
                  <td><span className={`badge badge-tier-${row.risk_tier?.toLowerCase()}`}>{row.risk_tier}</span></td>
                  <td>{row.protocol_type}</td>
                  <td>{row.encryption_used}</td>
                  <td><span className={`badge ${row.attack_detected ? 'badge-red' : 'badge-green'}`}>{row.attack_detected ? 'Attack' : 'Normal'}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {selectedSession && (
          <div style={{ marginTop: 14, padding: '14px 16px', borderRadius: 10, border: '1px solid rgba(56,189,248,0.32)', background: 'rgba(10,16,31,0.9)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
            <div>
              <div style={{ fontSize: 13.5, fontWeight: 700, color: '#f8fafc' }}>
                Session <span className="mono" style={{ color: '#00d4ff' }}>{selectedSession.session_id}</span>
              </div>
              <div style={{ fontSize: 12, color: '#94a3b8', marginTop: 4 }}>
                IF Score: <strong className="mono">{(+selectedSession.iso_anomaly_score).toFixed(4)}</strong> ·
                LOF Score: <strong className="mono">{(+selectedSession.lof_anomaly_score).toFixed(4)}</strong> ·
                Risk: <strong className="mono">{(+selectedSession.risk_score).toFixed(1)} ({selectedSession.risk_tier})</strong> ·
                Protocol: <strong>{selectedSession.protocol_type}</strong> ·
                Encryption: <strong>{selectedSession.encryption_used}</strong>
              </div>
            </div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <button
                type="button"
                className="soc-link-btn"
                onClick={() => onNavigate?.('sessions', { sessionFilter: { tier: selectedSession.risk_tier || 'All' } })}
              >
                Open in Session Inspector <ChevronRight size={14} />
              </button>
              <button
                type="button"
                className="soc-link-btn"
                onClick={() => setSelectedSession(null)}
                aria-label="Close session detail"
              >
                <X size={14} />
              </button>
            </div>
          </div>
        )}
      </section>

      {/* ── Targeted Anomaly Visualizations (30%) ─────────────────────────── */}
      <div className="chart-grid col-2">
        <ChartCard title="Anomaly Overlap Analysis" subtitle="Isolation Forest vs Local Outlier Factor overlap" height={310}>
          <ReactECharts option={vennOpt} style={{ height: '100%' }} />
        </ChartCard>
        <ChartCard title="Anomaly Score Space" subtitle="IF score vs LOF score — red = consensus anomaly" height={310}>
          <ReactECharts option={scatterOpt} style={{ height: '100%' }} />
        </ChartCard>
      </div>
    </div>
  )
}
