import { useState } from 'react'
import ReactECharts from 'echarts-for-react'
import {
  ShieldAlert,
  Lock,
  KeyRound,
  ChevronDown,
  ChevronUp,
  SearchCheck,
  TrendingUp,
} from 'lucide-react'
import ChartCard from '../components/ChartCard'
import PageHeader from '../components/PageHeader'
import { base, axisStyle, baseTooltip } from '../utils/echarts'

export default function RiskAnalysis({ data, onNavigate }) {
  const { riskAnalysis, kpis } = data
  const [expandedPanel, setExpandedPanel] = useState('encryption')

  const scatterOpt = base({
    tooltip: {
      ...baseTooltip,
      trigger: 'item',
      formatter: (p) => `IP Rep: ${p.value[0].toFixed(3)}<br/>Risk Score: <b>${p.value[1]}</b>`,
    },
    legend: { top: 8, right: 12, textStyle: { color: '#94a3b8' }, itemWidth: 12 },
    xAxis: { ...axisStyle, type: 'value', name: 'IP Reputation Score', nameLocation: 'center', nameGap: 32, nameTextStyle: { color: '#94a3b8' }, min: 0, max: 1 },
    yAxis: { ...axisStyle, type: 'value', name: 'Risk Score', nameLocation: 'center', nameGap: 40, nameTextStyle: { color: '#94a3b8' }, min: 0, max: 100 },
    grid: { left: 60, right: 20, top: 40, bottom: 55 },
    series: [
      {
        name: 'Normal',
        type: 'scatter',
        data: riskAnalysis.scatterData.normal,
        symbolSize: 4,
        itemStyle: { color: 'rgba(16,185,129,0.55)', borderWidth: 0 },
      },
      {
        name: 'Attack',
        type: 'scatter',
        data: riskAnalysis.scatterData.attack,
        symbolSize: 4,
        itemStyle: { color: 'rgba(239,68,68,0.58)', borderWidth: 0 },
      },
    ],
  })

  const { labels, data: heatData } = riskAnalysis.correlationMatrix
  const heatOpt = base({
    tooltip: {
      ...baseTooltip,
      trigger: 'item',
      formatter: (p) => `${labels[p.value[1]]} × ${labels[p.value[0]]}<br/><b>${p.value[2]}</b>`,
    },
    grid: { left: 12, right: 20, top: 20, bottom: 56, containLabel: true },
    xAxis: {
      type: 'category',
      data: labels,
      axisLabel: {
        color: '#94a3b8',
        rotate: 0,
        interval: 0,
        fontSize: 10,
        width: 58,
        overflow: 'break',
      },
      axisLine: { lineStyle: { color: 'rgba(56,189,248,0.12)' } },
      splitLine: { show: false },
    },
    yAxis: {
      type: 'category',
      data: labels,
      axisLabel: { color: '#94a3b8', fontSize: 10 },
      axisLine: { lineStyle: { color: 'rgba(56,189,248,0.12)' } },
      splitLine: { show: false },
    },
    visualMap: {
      min: -1,
      max: 1,
      calculable: true,
      orient: 'horizontal',
      left: 'center',
      bottom: 10,
      textStyle: { color: '#94a3b8', fontSize: 10 },
      inRange: { color: ['#ef4444', '#0b1527', '#00d4ff'] },
      itemWidth: 14,
      itemHeight: 100,
    },
    series: [{
      type: 'heatmap',
      data: heatData,
      label: { show: true, fontSize: 9, color: '#e2e8f0', formatter: (p) => p.value[2].toFixed(2) },
      emphasis: { itemStyle: { shadowBlur: 10, shadowColor: 'rgba(0,212,255,0.5)' } },
    }],
  })

  const encStats = [...riskAnalysis.encryptionStats].sort((a, b) => b.rate - a.rate)
  const encColors = { AES: '#10b981', DES: '#f59e0b', None: '#ef4444' }
  const flData = riskAnalysis.riskByFailedLogins || []

  return (
    <div className="page-shell">
      <PageHeader
        moduleId="risk"
        eyebrow="Threat Investigation Workspace"
        title="Risk Analysis"
        subtitle="IP reputation profiling, encryption risk assessment, failed login escalation & feature correlation"
        icon={ShieldAlert}
        actions={
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span className="chip" style={{ '--c': '#ef4444' }}>Avg Risk {kpis.avgRiskScore}/100</span>
            <span className="chip" style={{ '--c': '#a855f7' }}>High/Critical {kpis.highCriticalPct}%</span>
            <button
              type="button"
              className="soc-link-btn"
              onClick={() => onNavigate?.('sessions', { sessionFilter: { tier: 'High' } })}
            >
              <SearchCheck size={14} /> Inspect High-Risk Sessions
            </button>
          </div>
        }
      />

      {/* ── Operational Risk Factor Investigation Panels ──────────────────── */}
      <section className="grid-2">
        <div className="panel">
          <div className="soc-sec-head">
            <div>
              <div className="soc-sec-title"><Lock size={16} color="#00d4ff" /> Encryption Risk Assessment</div>
              <div className="soc-sec-sub">Attack rate &amp; exposure across cipher configurations</div>
            </div>
            <button
              type="button"
              className="soc-link-btn"
              onClick={() => setExpandedPanel(expandedPanel === 'encryption' ? null : 'encryption')}
            >
              {expandedPanel === 'encryption' ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
              Details
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {encStats.map((e) => {
              const c = encColors[e.type] || '#38bdf8'
              return (
                <div key={e.type} style={{ padding: '10px 12px', borderRadius: 9, border: '1px solid var(--border)', background: 'rgba(10,16,31,0.68)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                    <span style={{ fontWeight: 600, color: '#f1f5f9' }}>
                      {e.type === 'None' ? 'Unencrypted (None)' : `${e.type} Encryption`}
                    </span>
                    <span className="mono" style={{ fontSize: 12.5, color: c, fontWeight: 700 }}>
                      {e.rate}% attack rate
                    </span>
                  </div>
                  <div className="sev-bar-track">
                    <div className="sev-bar-fill" style={{ width: `${e.rate}%`, background: c }} />
                  </div>
                  {expandedPanel === 'encryption' && (
                    <div style={{ fontSize: 11.5, color: '#94a3b8', marginTop: 6 }}>
                      {e.type === 'None'
                        ? `Unencrypted traffic accounts for ${kpis.noEncryptionPct}% of sessions and carries the highest risk weight.`
                        : e.type === 'DES'
                          ? 'Legacy DES cipher exhibits elevated compromise susceptibility compared to AES.'
                          : 'AES-encrypted sessions demonstrate the lowest observed attack correlation.'}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        </div>

        <div className="panel">
          <div className="soc-sec-head">
            <div>
              <div className="soc-sec-title"><KeyRound size={16} color="#f97316" /> Failed Login Investigation</div>
              <div className="soc-sec-sub">Brute-force escalation by consecutive failed authentication attempts</div>
            </div>
            <button
              type="button"
              className="soc-link-btn"
              onClick={() => setExpandedPanel(expandedPanel === 'logins' ? null : 'logins')}
            >
              {expandedPanel === 'logins' ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
              Analysis
            </button>
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Failed Logins</th>
                  <th>Avg Risk Score</th>
                  <th>Attack Rate</th>
                  <th>Risk Signal</th>
                </tr>
              </thead>
              <tbody>
                {flData.map((d) => {
                  const severe = d.attackRate >= 50
                  return (
                    <tr key={d.failedLogins}>
                      <td className="mono" style={{ fontWeight: 700 }}>{d.failedLogins}</td>
                      <td className="mono">{d.avgRisk} / 100</td>
                      <td className="mono" style={{ color: severe ? '#f87171' : '#34d399', fontWeight: 600 }}>
                        {d.attackRate}%
                      </td>
                      <td>
                        <span className={`badge ${severe ? 'badge-red' : d.attackRate >= 30 ? 'badge-amber' : 'badge-green'}`}>
                          {severe ? 'Brute-Force Risk' : d.attackRate >= 30 ? 'Elevated' : 'Baseline'}
                        </span>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>

          {expandedPanel === 'logins' && (
            <div style={{ marginTop: 10, padding: '10px 12px', borderRadius: 8, background: 'rgba(249,115,22,0.08)', border: '1px solid rgba(249,115,22,0.25)', fontSize: 12, color: '#cbd5e1', display: 'flex', alignItems: 'center', gap: 8 }}>
              <TrendingUp size={15} color="#f97316" />
              <span>Sessions with ≥3 failed logins show sharply elevated composite risk scores and attack rates.</span>
            </div>
          )}
        </div>
      </section>

      {/* ── Targeted Analytical Visualizations (30%) ──────────────────────── */}
      <div className="chart-grid col-2">
        <ChartCard title="IP Reputation vs Risk Score" subtitle="Attack sessions cluster at high risk / low reputation" height={340}>
          <ReactECharts option={scatterOpt} style={{ height: '100%' }} />
        </ChartCard>
        <ChartCard title="Feature Correlation Matrix" subtitle="Pearson correlation — numeric session features" height={340}>
          <ReactECharts option={heatOpt} style={{ height: '100%' }} />
        </ChartCard>
      </div>
    </div>
  )
}
