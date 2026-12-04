import { Activity } from 'lucide-react';

export const MODULE_IMAGES = {
  overview: '/images/modules/overview.jpg',
  risk: '/images/modules/risk.jpg',
  models: '/images/modules/models.svg',
  anomaly: '/images/modules/anomaly.svg',
  sessions: '/images/modules/sessions.jpg',
  live: '/images/modules/live.jpg',
  intel: '/images/modules/intel.jpg',
  ai: '/images/modules/ai.jpg',
  network: '/images/modules/network.svg',
  ids: '/images/modules/ids.svg',
  incidents: '/images/modules/incidents.svg',
  vulnerabilities: '/images/modules/vulnerabilities.svg',
  posture: '/images/modules/posture.svg',
  secops: '/images/modules/secops.svg',
};

export default function PageHeader({
  moduleId = 'overview',
  eyebrow = 'SentinelX SOC',
  title,
  subtitle,
  icon: Icon,
  statusText,
  statusTone = 'online',
  actions,
}) {
  const imgSrc = MODULE_IMAGES[moduleId] || MODULE_IMAGES.overview;

  return (
    <header className="page-hero">
      <img
        src={imgSrc}
        alt={`${title} module visual`}
        className="page-hero-bg"
        loading="eager"
        decoding="async"
      />
      <div className="page-hero-scrim" />

      <div className="page-hero-content">
        <div className="page-hero-eyebrow">
          {Icon ? <Icon size={14} strokeWidth={2.2} /> : <Activity size={14} strokeWidth={2.2} />}
          <span>{eyebrow}</span>
          {statusText && (
            <span
              className={`soc-status-dot ${statusTone === 'offline' ? 'offline' : ''}`}
              style={{ marginLeft: 6 }}
            >
              <span className="status-dot-pulse" />
              {statusText}
            </span>
          )}
        </div>
        <h1 className="page-hero-title">{title}</h1>
        {subtitle && <p className="page-hero-subtitle">{subtitle}</p>}
      </div>

      {actions && <div className="page-hero-actions">{actions}</div>}
    </header>
  );
}
