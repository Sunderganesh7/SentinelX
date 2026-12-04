import { useState } from 'react'
import ReactECharts from 'echarts-for-react'
import { BrainCircuit, Award, SlidersHorizontal, CheckCircle2 } from 'lucide-react'
import ChartCard from '../components/ChartCard'
import PageHeader from '../components/PageHeader'
import { base, axisStyle, baseTooltip } from '../utils/echarts'

const MODEL_COLORS = {
  RandomForest: '#00d4ff',
  XGBoost: '#10b981',
  LogisticRegression: '#a855f7',
  Ensemble: '#f97316',
}

const MODEL_NOTES = {
  RandomForest: 'Bagged decision-tree ensemble robust to non-linear feature interactions.',
  XGBoost: 'Gradient-boosted trees optimized for tabular network session telemetry.',
  LogisticRegression: 'Linear baseline classifier with standardized numeric features.',
  Ensemble: 'Soft-voting meta-classifier combining tree and linear probability estimates.',
}

export default function MLModels({ data }) {
  const { mlModels } = data
  const models = mlModels.models
  const names = Object.keys(models)
  const rocCurves = mlModels.rocCurves || {}
  const best = names.reduce((a, b) => (models[a]?.roc_auc > models[b]?.roc_auc ? a : b), names[0])
  const [selectedModel, setSelectedModel] = useState(best)

  const active = models[selectedModel] || models[best] || {}
  const activeColor = MODEL_COLORS[selectedModel] || '#00d4ff'

  const rocOpt = base({
    tooltip: {
      ...baseTooltip,
      trigger: 'axis',
      formatter: (p) =>
        `FPR: ${p[0].axisValue.toFixed(3)}<br/>${p.map((s) => `${s.seriesName}: <b>${s.value[1].toFixed(3)}</b>`).join('<br/>')}`,
    },
    legend: { top: 8, right: 12, textStyle: { color: '#94a3b8' }, itemWidth: 12, itemHeight: 3 },
    xAxis: { ...axisStyle, type: 'value', name: 'False Positive Rate', nameLocation: 'center', nameGap: 32, nameTextStyle: { color: '#94a3b8' }, min: 0, max: 1 },
    yAxis: { ...axisStyle, type: 'value', name: 'True Positive Rate', nameLocation: 'center', nameGap: 42, nameTextStyle: { color: '#94a3b8' }, min: 0, max: 1 },
    grid: { left: 60, right: 20, top: 42, bottom: 55 },
    series: [
      ...names
        .filter((n) => rocCurves[n])
        .map((n) => ({
          name: `${n} (${models[n].roc_auc})`,
          type: 'line',
          data: rocCurves[n].fpr.map((f, j) => [f, rocCurves[n].tpr[j]]),
          smooth: false,
          showSymbol: false,
          lineStyle: {
            color: MODEL_COLORS[n] || '#38bdf8',
            width: n === selectedModel ? 3.5 : 1.8,
            opacity: n === selectedModel ? 1 : 0.65,
          },
          itemStyle: { color: MODEL_COLORS[n] || '#38bdf8' },
        })),
      {
        name: 'Random',
        type: 'line',
        data: [[0, 0], [1, 1]],
        lineStyle: { color: 'rgba(255,255,255,0.15)', type: 'dashed', width: 1.5 },
        showSymbol: false,
      },
    ],
  })

  const cvOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    legend: { top: 8, right: 12, textStyle: { color: '#94a3b8' }, itemWidth: 12 },
    xAxis: { ...axisStyle, type: 'category', data: names, axisLabel: { color: '#94a3b8', rotate: 0, interval: 0, fontSize: 10.5 } },
    yAxis: { ...axisStyle, type: 'value', min: 0.7, max: 1.0, name: 'AUC', nameTextStyle: { color: '#94a3b8', fontSize: 11 } },
    grid: { left: 20, right: 20, top: 42, bottom: 20, containLabel: true },
    series: [
      {
        name: 'CV AUC Mean',
        type: 'bar',
        data: names.map((n) => ({
          value: models[n].cv_auc_mean,
          itemStyle: { color: MODEL_COLORS[n] || '#38bdf8', borderRadius: [4, 4, 0, 0] },
        })),
        barWidth: '35%',
        label: { show: true, position: 'top', color: '#e2e8f0', fontSize: 10, formatter: (p) => p.value.toFixed(3) },
      },
      {
        name: 'Test AUC',
        type: 'scatter',
        data: names.map((n, i) => ({ value: [i, models[n].roc_auc], itemStyle: { color: '#ffffff' } })),
        symbolSize: 10,
        label: { show: false },
      },
    ],
  })

  return (
    <div className="page-shell">
      <PageHeader
        moduleId="models"
        eyebrow="AI Model Laboratory"
        title="ML Model Performance"
        subtitle="Held-out test evaluation & 5-fold cross-validation across supervised classifiers"
        icon={BrainCircuit}
        statusText={`CHAMPION: ${best}`}
      />

      {/* ── Interactive Model Selector + Evaluation Spotlight ─────────────── */}
      <section className="grid-2">
        <div className="panel">
          <div className="soc-sec-head">
            <div>
              <div className="soc-sec-title"><SlidersHorizontal size={16} color="#00d4ff" /> Classifier Workbench</div>
              <div className="soc-sec-sub">Select any model to inspect its held-out and CV metrics</div>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
            {names.map((n) => {
              const m = models[n]
              const c = MODEL_COLORS[n] || '#38bdf8'
              const isSelected = n === selectedModel
              return (
                <button
                  key={n}
                  type="button"
                  onClick={() => setSelectedModel(n)}
                  className="sev-bar-row"
                  style={{
                    borderColor: isSelected ? c : undefined,
                    background: isSelected ? 'rgba(15,23,42,0.95)' : undefined,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%' }}>
                    <span style={{ fontWeight: 700, color: '#f8fafc', display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                      <span style={{ width: 9, height: 9, borderRadius: '50%', background: c }} />
                      {n}
                      {n === best && <span className="badge badge-green">Best AUC</span>}
                    </span>
                    <span className="mono" style={{ fontSize: 12.5, color: c, fontWeight: 700 }}>
                      AUC {m.roc_auc}
                    </span>
                  </div>
                  <div className="sev-bar-track">
                    <div className="sev-bar-fill" style={{ width: `${Math.round((m.roc_auc || 0) * 100)}%`, background: c }} />
                  </div>
                </button>
              )
            })}
          </div>
        </div>

        <div className="panel">
          <div className="soc-sec-head">
            <div>
              <div className="soc-sec-title">
                <Award size={16} color={activeColor} /> {selectedModel} — Evaluation Profile
              </div>
              <div className="soc-sec-sub">{MODEL_NOTES[selectedModel] || 'Supervised attack classifier'}</div>
            </div>
            <span className="badge" style={{ background: `${activeColor}20`, color: activeColor }}>
              {mlModels.hasGroundTruth === false ? 'Unlabeled Prediction' : 'Ground-Truth Eval'}
            </span>
          </div>

          {active.predicted_attacks !== undefined && (
            <div style={{ marginBottom: 12, padding: '9px 12px', borderRadius: 8, background: 'rgba(0,212,255,0.08)', border: '1px solid rgba(56,189,248,0.25)', fontSize: 12, color: '#cbd5e1', display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
              <span>
                <strong>Uploaded Dataset Predictions:</strong> {active.predicted_attacks.toLocaleString()} attacks ({active.predicted_attack_rate}%) · Mean Prob: {active.mean_attack_prob}
              </span>
              {mlModels.hasGroundTruth === false && (
                <span style={{ color: '#fbbf24' }}>No ground-truth labels in CSV — metrics below reflect sample baseline</span>
              )}
            </div>
          )}

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10, marginBottom: 14 }}>
            {[
              ['Test ROC AUC', active.roc_auc],
              ['CV AUC Mean', active.cv_auc_mean ?? '—'],
              ['CV Std Dev', active.cv_auc_std != null ? `±${active.cv_auc_std}` : '—'],
              ['Accuracy', active.accuracy],
              ['Attack Precision', active.precision_attack],
              ['Attack Recall', active.recall_attack],
            ].map(([lbl, val]) => (
              <div key={lbl} className="intel-tile" style={{ padding: '10px 12px' }}>
                <span style={{ fontSize: 11, color: '#94a3b8' }}>{lbl}</span>
                <span className="mono" style={{ fontSize: 18, fontWeight: 700, color: '#f8fafc' }}>{val}</span>
              </div>
            ))}
          </div>

          <div style={{ padding: '11px 13px', borderRadius: 8, background: 'rgba(16,185,129,0.08)', border: '1px solid rgba(16,185,129,0.22)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12.5, color: '#cbd5e1' }}>
              <CheckCircle2 size={15} color="#10b981" />
              Attack F1-Score (harmonic precision/recall)
            </span>
            <span className="mono" style={{ fontSize: 16, fontWeight: 700, color: '#34d399' }}>
              {active.f1_attack}
            </span>
          </div>
        </div>
      </section>

      {/* ── Targeted Analytical Charts (ROC + 5-Fold CV) ──────────────────── */}
      <div className="chart-grid col-2">
        <ChartCard title="ROC Curves" subtitle="True positive rate vs false positive rate (selected model highlighted)" height={320}>
          <ReactECharts option={rocOpt} style={{ height: '100%' }} />
        </ChartCard>
        <ChartCard title="Cross-Validation AUC" subtitle="5-fold CV mean vs held-out test AUC" height={320}>
          <ReactECharts option={cvOpt} style={{ height: '100%' }} />
        </ChartCard>
      </div>

      {/* ── Complete Benchmark Matrix ─────────────────────────────────────── */}
      <div className="metrics-table-wrap">
        <div className="section-label">Full Model Evaluation Matrix</div>
        <table className="metrics-table">
          <thead>
            <tr>
              <th>Model</th>
              <th>Test AUC</th>
              <th>CV AUC</th>
              <th>CV Std</th>
              <th>Accuracy</th>
              <th>Precision</th>
              <th>Recall</th>
              <th>F1</th>
            </tr>
          </thead>
          <tbody>
            {names.map((n) => {
              const m = models[n]
              return (
                <tr key={n} className={n === best ? 'row-best' : ''} onClick={() => setSelectedModel(n)} style={{ cursor: 'pointer' }}>
                  <td style={{ color: MODEL_COLORS[n] || '#38bdf8', fontWeight: 600 }}>
                    {n === best ? '★ ' : ''}{n}
                  </td>
                  <td><span className="metric-pill">{m.roc_auc}</span></td>
                  <td className="mono">{m.cv_auc_mean ?? '—'}</td>
                  <td className="muted mono">{m.cv_auc_std != null ? `±${m.cv_auc_std}` : '—'}</td>
                  <td className="mono">{m.accuracy}</td>
                  <td className="mono">{m.precision_attack}</td>
                  <td className="mono">{m.recall_attack}</td>
                  <td className="mono"><b style={{ color: '#10b981' }}>{m.f1_attack}</b></td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
