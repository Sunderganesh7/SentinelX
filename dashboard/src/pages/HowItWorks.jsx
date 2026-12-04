import { useState, useRef } from 'react';
import {
  ShieldCheck,
  Search,
  BrainCircuit,
  Scale,
  Sparkles,
  Activity,
  Radar,
  Flame,
  Network,
  Bug,
  GlobeLock,
  Gauge,
  ChevronDown,
  ChevronUp,
  ChevronLeft,
  ChevronRight,
  ArrowRight,
  CheckCircle2,
  AlertTriangle,
  Layers,
  Cpu,
  ShieldAlert,
} from 'lucide-react';
import {
  UNDERSTAND_CARDS,
  PIPELINE_STAGES,
  PARALLEL_PATHS,
  CORE_ENGINES,
  WALKTHROUGH_SESSION,
  WALKTHROUGH_RISK_BREAKDOWN,
  WALKTHROUGH_STEPS,
  RISK_FACTORS,
  MEASUREMENT_DISTINCTIONS,
  CAPABILITY_MATRIX,
} from '../data/sentinelxArchitectureData';
import soundManager from '../utils/soundManager';
import './HowItWorks.css';

const UNDERSTAND_ICONS = {
  detect: Search,
  analyze: BrainCircuit,
  evaluate: Scale,
  understand: Sparkles,
};

const ENGINE_ICONS = {
  'ml-engine': BrainCircuit,
  'anomaly-engine': Radar,
  'risk-engine': Scale,
  'ids-engine': Flame,
  'netmon-engine': Network,
  'vuln-engine': Bug,
  'ti-engine': GlobeLock,
  'posture-engine': Gauge,
};

export default function HowItWorks({ onNavigate }) {
  const [activeStageId, setActiveStageId] = useState('stage-1');
  const [techExpanded, setTechExpanded] = useState(false);
  const [expandedEngineId, setExpandedEngineId] = useState('ml-engine');
  const [walkStepIdx, setWalkStepIdx] = useState(0);
  const [formulaExpanded, setFormulaExpanded] = useState(false);

  const archRef = useRef(null);
  const walkRef = useRef(null);

  const activeStage = PIPELINE_STAGES.find((s) => s.id === activeStageId) || PIPELINE_STAGES[0];
  const currentWalkStep = WALKTHROUGH_STEPS[walkStepIdx] || WALKTHROUGH_STEPS[0];
  const totalWalkScore = WALKTHROUGH_RISK_BREAKDOWN.reduce((acc, row) => acc + row.points, 0);

  const scrollToSection = (ref) => {
    soundManager.play('click');
    if (ref?.current) {
      ref.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  const handleSelectStage = (stageId) => {
    soundManager.play('stage');
    setActiveStageId(stageId);
  };

  const handleToggleEngine = (engineId) => {
    soundManager.play('expand');
    setExpandedEngineId((prev) => (prev === engineId ? null : engineId));
  };

  const handleWalkStep = (nextIdx) => {
    const bounded = Math.max(0, Math.min(WALKTHROUGH_STEPS.length - 1, nextIdx));
    if (bounded === WALKTHROUGH_STEPS.length - 1 && bounded !== walkStepIdx) {
      soundManager.play('complete');
    } else {
      soundManager.play('step');
    }
    setWalkStepIdx(bounded);
  };

  return (
    <div className="hiw-page">
      {/* Top Breadcrumb (Sound is controlled globally in the top application header) */}
      <div className="hiw-topbar">
        <span className="hiw-breadcrumb">SentinelX Architecture &amp; Learning Center</span>
      </div>

      {/* SECTION A: HERO EXPERIENCE */}
      <section className="hiw-hero" aria-label="Inside SentinelX Hero">
        <svg className="hiw-hero-mesh" viewBox="0 0 900 320" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
          <g stroke="rgba(56, 189, 248, 0.28)" strokeWidth="1" fill="none">
            <line x1="90" y1="60" x2="260" y2="120" />
            <line x1="260" y1="120" x2="460" y2="70" />
            <line x1="460" y1="70" x2="680" y2="140" />
            <line x1="680" y1="140" x2="820" y2="65" />
            <line x1="260" y1="120" x2="340" y2="245" />
            <line x1="340" y1="245" x2="570" y2="230" />
            <line x1="570" y1="230" x2="680" y2="140" />
            <line x1="460" y1="70" x2="570" y2="230" />
          </g>
          <g fill="#00d4ff">
            <circle className="hiw-node-pulse" cx="90" cy="60" r="4" />
            <circle className="hiw-node-pulse" cx="260" cy="120" r="5" style={{ animationDelay: '0.6s' }} />
            <circle className="hiw-node-pulse" cx="460" cy="70" r="4.5" style={{ animationDelay: '1.2s' }} />
            <circle className="hiw-node-pulse" cx="680" cy="140" r="5" style={{ animationDelay: '1.8s' }} />
            <circle className="hiw-node-pulse" cx="820" cy="65" r="4" style={{ animationDelay: '2.4s' }} />
            <circle className="hiw-node-pulse" cx="340" cy="245" r="4" fill="#6366f1" style={{ animationDelay: '0.9s' }} />
            <circle className="hiw-node-pulse" cx="570" cy="230" r="4.5" fill="#a855f7" style={{ animationDelay: '1.5s' }} />
          </g>
        </svg>

        <div className="hiw-hero-inner">
          <div className="hiw-eyebrow">
            <ShieldCheck size={14} aria-hidden="true" />
            <span>SENTINELX / SYSTEM ARCHITECTURE</span>
          </div>
          <h1 className="hiw-hero-title">Inside SentinelX</h1>
          <p className="hiw-hero-sub">
            Discover how intelligent threat detection, machine learning, network monitoring and risk intelligence work together to protect digital environments.
          </p>

          <div className="hiw-indicators">
            <span className="hiw-indicator-chip"><Layers size={13} color="#00d4ff" aria-hidden="true" /> Multi-layer threat detection</span>
            <span className="hiw-indicator-chip"><Cpu size={13} color="#6366f1" aria-hidden="true" /> Machine learning powered analysis</span>
            <span className="hiw-indicator-chip"><Activity size={13} color="#10b981" aria-hidden="true" /> Continuous security assessment</span>
          </div>

          <div className="hiw-hero-ctas">
            <button type="button" className="hiw-cta-primary" onClick={() => scrollToSection(archRef)}>
              <span>Explore the Architecture</span>
              <ArrowRight size={15} aria-hidden="true" />
            </button>
            <button type="button" className="hiw-cta-secondary" onClick={() => scrollToSection(walkRef)}>
              <span>Follow a Threat</span>
              <ChevronRight size={15} aria-hidden="true" />
            </button>
          </div>
        </div>
      </section>

      {/* SECTION B: UNDERSTANDING SENTINELX */}
      <section className="hiw-section" aria-labelledby="hiw-what-title">
        <div className="hiw-section-head">
          <span className="hiw-section-kicker">Foundation</span>
          <h2 id="hiw-what-title" className="hiw-section-title">What is SentinelX?</h2>
          <p className="hiw-section-desc">
            SentinelX is a cybersecurity monitoring and analysis platform that combines machine learning, anomaly detection, rule-based intrusion detection, vulnerability assessment and threat intelligence to identify suspicious activity and help users understand their security risks.
          </p>
        </div>

        <div className="hiw-grid-4">
          {UNDERSTAND_CARDS.map((card) => {
            const Icon = UNDERSTAND_ICONS[card.id] || ShieldCheck;
            return (
              <div key={card.id} className="hiw-glass-card">
                <div className="hiw-icon-badge" style={{ background: `${card.accent}18`, color: card.accent }}>
                  <Icon size={18} strokeWidth={2} aria-hidden="true" />
                </div>
                <h3 style={{ fontSize: 15, fontWeight: 700, color: '#ffffff' }}>{card.title}</h3>
                <p style={{ fontSize: 13, color: 'var(--text-2)', lineHeight: 1.55 }}>{card.description}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* SECTION C: THE COMPLETE SENTINELX PIPELINE */}
      <section id="hiw-architecture" ref={archRef} className="hiw-section" aria-labelledby="hiw-arch-title">
        <div className="hiw-section-head">
          <span className="hiw-section-kicker">Interactive System Pipeline</span>
          <h2 id="hiw-arch-title" className="hiw-section-title">From Raw Data to Security Intelligence</h2>
          <p className="hiw-section-desc">
            Select any stage below to inspect its inputs, processing logic, outputs, and technologies. Parallel telemetry paths (Network Monitoring, Asset Vulnerabilities, and Threat Intelligence) operate independently and converge into Security Intelligence.
          </p>
        </div>

        <div className="hiw-pipeline-shell">
          <div className="hiw-pipeline-track" role="tablist" aria-label="SentinelX Pipeline Stages">
            {PIPELINE_STAGES.map((stage) => {
              const isActive = stage.id === activeStageId;
              return (
                <button
                  key={stage.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  className={`hiw-stage-node ${isActive ? 'active' : ''}`}
                  onClick={() => handleSelectStage(stage.id)}
                >
                  <span className="hiw-stage-num">{stage.step}</span>
                  <span className="hiw-stage-name">{stage.title}</span>
                  <span className="hiw-stage-sub">{stage.shortLabel}</span>
                </button>
              );
            })}
          </div>

          <div className="hiw-flow-bar" aria-hidden="true">
            <div className="hiw-flow-bar-runner" />
          </div>

          {/* Converging Parallel Paths */}
          <div className="hiw-parallel-row" aria-label="Converging Parallel Security Paths">
            {PARALLEL_PATHS.map((p) => (
              <div key={p.id} className="hiw-parallel-card">
                <span className="hiw-parallel-tag">Parallel Path → {p.targetStage}</span>
                <strong style={{ fontSize: 13, color: '#ffffff' }}>{p.title}</strong>
                <span style={{ fontSize: 12, color: 'var(--text-2)', lineHeight: 1.5 }}>{p.summary}</span>
              </div>
            ))}
          </div>

          {/* Selected Stage Detail Panel */}
          <div className="hiw-stage-detail" role="tabpanel" aria-label={activeStage.title}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
              <div>
                <div className="hiw-stage-num">{activeStage.step}</div>
                <h3 style={{ fontSize: 18, fontWeight: 700, color: '#ffffff', marginTop: 2 }}>{activeStage.title}</h3>
                <p style={{ fontSize: 13.5, color: 'var(--text-2)', marginTop: 4 }}>{activeStage.description}</p>
              </div>
              <div className="hiw-tech-chips">
                {activeStage.technologies.map((tech) => (
                  <span key={tech} className="hiw-tech-chip">{tech}</span>
                ))}
              </div>
            </div>

            <div className="hiw-io-grid">
              <div className="hiw-io-box">
                <span className="hiw-io-label">Input</span>
                <span style={{ fontSize: 12.5, color: 'var(--text)', lineHeight: 1.5 }}>{activeStage.input}</span>
              </div>
              <div className="hiw-io-box">
                <span className="hiw-io-label">Processing</span>
                <span style={{ fontSize: 12.5, color: 'var(--text)', lineHeight: 1.5 }}>{activeStage.processing}</span>
              </div>
              <div className="hiw-io-box">
                <span className="hiw-io-label">Output</span>
                <span style={{ fontSize: 12.5, color: 'var(--text)', lineHeight: 1.5 }}>{activeStage.output}</span>
              </div>
            </div>

            <div style={{ borderRadius: 8, border: '1px solid rgba(16, 185, 129, 0.25)', background: 'rgba(16, 185, 129, 0.06)', padding: '10px 14px', fontSize: 13, color: '#d1fae5', lineHeight: 1.55 }}>
              <strong>In Simple Terms:</strong> {activeStage.beginnerSummary}
            </div>

            <button
              type="button"
              className="hiw-expand-btn"
              onClick={() => {
                soundManager.play('expand');
                setTechExpanded((v) => !v);
              }}
              aria-expanded={techExpanded}
            >
              {techExpanded ? <ChevronUp size={14} aria-hidden="true" /> : <ChevronDown size={14} aria-hidden="true" />}
              <span>{techExpanded ? 'Hide Technical Implementation' : 'Show Technical Implementation'}</span>
            </button>

            {techExpanded && (
              <div className="hiw-tech-drawer">
                <strong>Source Implementation:</strong> {activeStage.technicalDetail}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* SECTION D: EXPLORE THE CORE ENGINES */}
      <section className="hiw-section" aria-labelledby="hiw-engines-title">
        <div className="hiw-section-head">
          <span className="hiw-section-kicker">Core Components</span>
          <h2 id="hiw-engines-title" className="hiw-section-title">The Intelligence Behind SentinelX</h2>
          <p className="hiw-section-desc">
            Click &ldquo;Explore Details&rdquo; on any engine card to inspect how it works internally and which source modules power it.
          </p>
        </div>

        <div className="hiw-engines-grid">
          {CORE_ENGINES.map((eng) => {
            const Icon = ENGINE_ICONS[eng.id] || Cpu;
            const isOpen = expandedEngineId === eng.id;
            return (
              <div key={eng.id} className={`hiw-engine-card ${isOpen ? 'expanded' : ''}`}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                    <div className="hiw-icon-badge" style={{ background: `${eng.accent}18`, color: eng.accent }}>
                      <Icon size={17} aria-hidden="true" />
                    </div>
                    <span className="hiw-tech-chip" style={{ fontSize: 10.5 }}>{eng.badge}</span>
                  </div>
                  <h3 style={{ fontSize: 14.5, fontWeight: 700, color: '#ffffff' }}>{eng.name}</h3>
                  <p style={{ fontSize: 12.5, color: 'var(--text-2)', lineHeight: 1.5 }}>{eng.shortDesc}</p>

                  {isOpen && (
                    <div style={{ borderTop: '1px solid var(--border)', paddingTop: 10, display: 'flex', flexDirection: 'column', gap: 6 }}>
                      <ul style={{ paddingLeft: 16, fontSize: 12, color: 'var(--text)', lineHeight: 1.55, display: 'grid', gap: 4 }}>
                        {eng.details.map((d, i) => (
                          <li key={i}>{d}</li>
                        ))}
                      </ul>
                      <div style={{ fontFamily: 'var(--font-mono)', fontSize: 10.5, color: 'var(--cyan)', marginTop: 4 }}>
                        {eng.sourceRef}
                      </div>
                    </div>
                  )}
                </div>

                <button
                  type="button"
                  className="hiw-engine-btn"
                  onClick={() => handleToggleEngine(eng.id)}
                  aria-expanded={isOpen}
                >
                  <span>{isOpen ? 'Hide Details' : 'Explore Details'}</span>
                  {isOpen ? <ChevronUp size={14} aria-hidden="true" /> : <ChevronDown size={14} aria-hidden="true" />}
                </button>
              </div>
            );
          })}
        </div>
      </section>

      {/* SECTION E: INTERACTIVE THREAT WALKTHROUGH */}
      <section id="hiw-walkthrough" ref={walkRef} className="hiw-section" aria-labelledby="hiw-walk-title">
        <div className="hiw-section-head">
          <span className="hiw-section-kicker">Interactive Simulation</span>
          <h2 id="hiw-walk-title" className="hiw-section-title">Follow a Threat Through SentinelX</h2>
          <p className="hiw-section-desc">
            Step through an illustrative suspicious session (<strong>SID_DEMO_002</strong>) to see how SentinelX validates inputs, engineers 12 features, applies ML &amp; anomaly detection, and calculates an exact composite risk score.
          </p>
        </div>

        <div className="hiw-walkthrough-box">
          <div className="hiw-stepper-bar" role="tablist" aria-label="Threat Walkthrough Steps">
            {WALKTHROUGH_STEPS.map((s, idx) => (
              <button
                key={s.step}
                type="button"
                role="tab"
                aria-selected={idx === walkStepIdx}
                className={`hiw-step-pill ${idx === walkStepIdx ? 'active' : idx < walkStepIdx ? 'done' : ''}`}
                onClick={() => handleWalkStep(idx)}
              >
                Step {s.step}
              </button>
            ))}
          </div>

          <div className="hiw-walkthrough-grid">
            {/* Active Step Explanation */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12, borderRadius: 10, border: '1px solid var(--border)', background: 'rgba(13, 20, 36, 0.8)', padding: 18 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <span className="hiw-stage-num">STEP {currentWalkStep.step} OF {WALKTHROUGH_STEPS.length}</span>
                <span className="hiw-tech-chip">Illustrative Session: SID_DEMO_002</span>
              </div>
              <h3 style={{ fontSize: 18, fontWeight: 700, color: '#ffffff' }}>{currentWalkStep.title}</h3>
              <div style={{ fontSize: 12.5, color: 'var(--cyan)', fontWeight: 600 }}>{currentWalkStep.subtitle}</div>
              <p style={{ fontSize: 13.5, color: 'var(--text)', lineHeight: 1.6 }}>{currentWalkStep.beginnerText}</p>
              <div style={{ borderRadius: 8, border: '1px solid rgba(99, 102, 241, 0.28)', background: 'rgba(99, 102, 241, 0.08)', padding: '10px 12px', fontSize: 12, color: 'var(--text-2)', lineHeight: 1.55 }}>
                <strong style={{ color: '#c7d2fe' }}>Technical Trace:</strong> {currentWalkStep.technicalText}
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 8, marginTop: 4 }}>
                {currentWalkStep.ioSummary.map((item) => (
                  <div key={item.label} className="hiw-io-box">
                    <span className="hiw-io-label">{item.label}</span>
                    <span style={{ fontSize: 12, color: '#ffffff', fontWeight: 600 }}>{item.value}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Session Snapshot + Exact Risk Breakdown */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12, borderRadius: 10, border: '1px solid var(--border)', background: 'rgba(7, 12, 24, 0.88)', padding: 18 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong style={{ fontSize: 13.5, color: '#ffffff' }}>Illustrative Input &amp; Exact Risk Math</strong>
                <span className="badge badge-red">Critical · {totalWalkScore.toFixed(2)}/100</span>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 6, fontSize: 12, color: 'var(--text-2)' }}>
                <div>Protocol: <strong style={{ color: '#fff' }}>{WALKTHROUGH_SESSION.protocol_type}</strong></div>
                <div>Encryption: <strong style={{ color: '#fff' }}>{WALKTHROUGH_SESSION.encryption_used}</strong></div>
                <div>IP Reputation: <strong style={{ color: '#fff' }}>{WALKTHROUGH_SESSION.ip_reputation_score}</strong></div>
                <div>Failed / Total: <strong style={{ color: '#fff' }}>{WALKTHROUGH_SESSION.failed_logins} / {WALKTHROUGH_SESSION.login_attempts}</strong></div>
                <div>Unusual Time: <strong style={{ color: '#fff' }}>{WALKTHROUGH_SESSION.unusual_time_access}</strong></div>
                <div>Packet / Dur: <strong style={{ color: '#fff' }}>{WALKTHROUGH_SESSION.network_packet_size}B / {WALKTHROUGH_SESSION.session_duration}s</strong></div>
              </div>

              <div style={{ borderTop: '1px solid var(--border)', paddingTop: 10, display: 'flex', flexDirection: 'column', gap: 6 }}>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--cyan)' }}>
                  Exact risk_scorer.py Breakdown:
                </div>
                {WALKTHROUGH_RISK_BREAKDOWN.map((row) => (
                  <div key={row.key} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, borderBottom: '1px solid rgba(148,163,184,0.08)', paddingBottom: 4 }}>
                    <span style={{ color: 'var(--text-2)' }}>{row.label} ({row.weight})</span>
                    <span className="mono" style={{ color: '#ffffff' }}>{row.points.toFixed(2)} pts</span>
                  </div>
                ))}
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 13, fontWeight: 700, paddingTop: 4, color: '#f87171' }}>
                  <span>Total Composite Risk Score</span>
                  <span className="mono">{totalWalkScore.toFixed(2)} / 100 (Critical)</span>
                </div>
              </div>
            </div>
          </div>

          <div className="hiw-step-controls">
            <button
              type="button"
              className="hiw-step-nav-btn"
              onClick={() => handleWalkStep(walkStepIdx - 1)}
              disabled={walkStepIdx === 0}
            >
              <ChevronLeft size={15} aria-hidden="true" />
              <span>Previous</span>
            </button>
            <span style={{ fontSize: 12, color: 'var(--text-2)' }}>
              Progress: <strong style={{ color: '#fff' }}>{walkStepIdx + 1}</strong> / {WALKTHROUGH_STEPS.length}
            </span>
            <button
              type="button"
              className="hiw-step-nav-btn primary"
              onClick={() => handleWalkStep(walkStepIdx + 1)}
              disabled={walkStepIdx === WALKTHROUGH_STEPS.length - 1}
            >
              <span>Next</span>
              <ChevronRight size={15} aria-hidden="true" />
            </button>
          </div>
        </div>
      </section>

      {/* SECTION F: UNDERSTANDING RISK SCORES */}
      <section className="hiw-section" aria-labelledby="hiw-risk-title">
        <div className="hiw-section-head">
          <span className="hiw-section-kicker">Scoring &amp; Metrics</span>
          <h2 id="hiw-risk-title" className="hiw-section-title">How SentinelX Measures Risk</h2>
          <p className="hiw-section-desc">
            SentinelX separates session risk scoring from ML attack probability, anomaly flags, and overall organization posture so each metric has one clear meaning.
          </p>
        </div>

        <div className="hiw-pipeline-shell">
          <div className="hiw-tier-bar" aria-label="Risk Score Tiers">
            <div className="hiw-tier-seg" style={{ background: 'rgba(16, 185, 129, 0.14)', borderRight: '1px solid var(--border)' }}>
              <strong style={{ color: '#34d399', fontSize: 13 }}>Low · 0–25</strong>
              <span style={{ fontSize: 11.5, color: 'var(--text-2)' }}>Routine baseline activity</span>
            </div>
            <div className="hiw-tier-seg" style={{ background: 'rgba(245, 158, 11, 0.14)', borderRight: '1px solid var(--border)' }}>
              <strong style={{ color: '#fbbf24', fontSize: 13 }}>Medium · 25–50</strong>
              <span style={{ fontSize: 11.5, color: 'var(--text-2)' }}>Moderate risk indicators</span>
            </div>
            <div className="hiw-tier-seg" style={{ background: 'rgba(249, 115, 22, 0.16)', borderRight: '1px solid var(--border)' }}>
              <strong style={{ color: '#fb923c', fontSize: 13 }}>High · 50–75</strong>
              <span style={{ fontSize: 11.5, color: 'var(--text-2)' }}>Elevated threat exposure</span>
            </div>
            <div className="hiw-tier-seg" style={{ background: 'rgba(239, 68, 68, 0.18)' }}>
              <strong style={{ color: '#f87171', fontSize: 13 }}>Critical · 75–100</strong>
              <span style={{ fontSize: 11.5, color: 'var(--text-2)' }}>Immediate analyst review</span>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {RISK_FACTORS.map((f) => (
              <div key={f.label} className="hiw-factor-row">
                <span style={{ color: '#ffffff', fontWeight: 600 }}>{f.label}</span>
                <div className="hiw-factor-track" aria-label={`${f.label} weight ${f.weight}%`}>
                  <div className="hiw-factor-fill" style={{ width: `${f.weight * 3.5}%`, maxWidth: '100%', background: f.color }} />
                </div>
                <span className="mono" style={{ color: f.color, fontWeight: 700, textAlign: 'right' }}>{f.weight}%</span>
              </div>
            ))}
          </div>

          <button
            type="button"
            className="hiw-expand-btn"
            onClick={() => {
              soundManager.play('expand');
              setFormulaExpanded((v) => !v);
            }}
            aria-expanded={formulaExpanded}
          >
            {formulaExpanded ? <ChevronUp size={14} aria-hidden="true" /> : <ChevronDown size={14} aria-hidden="true" />}
            <span>{formulaExpanded ? 'Hide Technical Formula' : 'Show Exact Risk Formula'}</span>
          </button>

          {formulaExpanded && (
            <div className="hiw-tech-drawer mono" style={{ fontSize: 12 }}>
              Risk Score = clamp(100 * [0.25*(1 - ip_reputation) + 0.20*(failed_logins / max(login_attempts,1)) + 0.15*login_attempts_norm + 0.15*unusual_time + 0.15*encryption_weakness + 0.10*protocol_risk], 0, 100)
            </div>
          )}

          <div className="hiw-grid-4">
            {MEASUREMENT_DISTINCTIONS.map((m) => (
              <div key={m.title} className="hiw-io-box" style={{ borderColor: `${m.accent}33` }}>
                <strong style={{ fontSize: 12.5, color: '#ffffff' }}>{m.title}</strong>
                <span className="mono" style={{ fontSize: 11, color: m.accent }}>{m.range}</span>
                <p style={{ fontSize: 12, color: 'var(--text-2)', lineHeight: 1.5, marginTop: 2 }}>{m.meaning}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* SECTION G: REAL CAPABILITIES AND LIMITATIONS */}
      <section className="hiw-section" aria-labelledby="hiw-cap-title">
        <div className="hiw-section-head">
          <span className="hiw-section-kicker">Transparency &amp; Scope</span>
          <h2 id="hiw-cap-title" className="hiw-section-title">Built on Real Detection Logic</h2>
          <p className="hiw-section-desc">
            SentinelX distinguishes fully implemented automated analytics from passive or external-dependent capabilities.
          </p>
        </div>

        <div className="hiw-matrix-grid">
          <div className="hiw-glass-card" style={{ borderColor: 'rgba(16, 185, 129, 0.28)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#34d399', fontWeight: 700, fontSize: 14 }}>
              <CheckCircle2 size={17} aria-hidden="true" />
              <span>Fully Implemented</span>
            </div>
            <div style={{ display: 'grid', gap: 10 }}>
              {CAPABILITY_MATRIX.fullyImplemented.map((item) => (
                <div key={item.title} style={{ borderTop: '1px solid var(--border)', paddingTop: 8 }}>
                  <strong style={{ fontSize: 13, color: '#ffffff' }}>{item.title}</strong>
                  <p style={{ fontSize: 12.5, color: 'var(--text-2)', lineHeight: 1.5, marginTop: 2 }}>{item.detail}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="hiw-glass-card" style={{ borderColor: 'rgba(245, 158, 11, 0.28)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#fbbf24', fontWeight: 700, fontSize: 14 }}>
              <AlertTriangle size={17} aria-hidden="true" />
              <span>Implemented with Explicit Boundaries</span>
            </div>
            <div style={{ display: 'grid', gap: 10 }}>
              {CAPABILITY_MATRIX.withLimitations.map((item) => (
                <div key={item.title} style={{ borderTop: '1px solid var(--border)', paddingTop: 8 }}>
                  <strong style={{ fontSize: 13, color: '#ffffff' }}>{item.title}</strong>
                  <p style={{ fontSize: 12.5, color: 'var(--text-2)', lineHeight: 1.5, marginTop: 2 }}>{item.detail}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* SECTION H: FINAL EXPERIENCE */}
      <section className="hiw-final-cta" aria-label="Explore SentinelX">
        <div className="hiw-eyebrow">
          <ShieldAlert size={14} aria-hidden="true" />
          <span>Security Intelligence. Explained.</span>
        </div>
        <h2 style={{ fontSize: 24, fontWeight: 700, color: '#ffffff' }}>Ready to Explore SentinelX?</h2>
        <p style={{ fontSize: 13.5, color: 'var(--text-2)', maxWidth: 580 }}>
          Jump directly into the live SOC Overview or test session scoring and ML classification in Live Threat Detection.
        </p>
        <div className="hiw-hero-ctas">
          <button
            type="button"
            className="hiw-cta-primary"
            onClick={() => {
              onNavigate?.('overview');
            }}
          >
            <span>Explore Dashboard</span>
            <ArrowRight size={15} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="hiw-cta-secondary"
            onClick={() => {
              onNavigate?.('live');
            }}
          >
            <span>Explore Threat Detection</span>
            <ChevronRight size={15} aria-hidden="true" />
          </button>
        </div>
      </section>
    </div>
  );
}
