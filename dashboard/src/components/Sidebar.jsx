import {
  LayoutDashboard,
  ShieldAlert,
  BrainCircuit,
  Radar,
  SearchCheck,
  Radio,
  GlobeLock,
  Bot,
  Network,
  Flame,
  Siren,
  Bug,
  Gauge,
  Workflow,
  ShieldCheck,
  PanelLeftClose,
  PanelLeftOpen,
  X,
  Compass,
} from 'lucide-react';
import soundManager from '../utils/soundManager';

export const NAV_GROUPS = [
  {
    label: 'How It Works',
    items: [
      { id: 'how-it-works', label: 'How It Works', icon: Compass },
    ],
  },
  {
    label: 'Command Center',
    items: [
      { id: 'overview', label: 'SOC Overview', icon: LayoutDashboard },
      { id: 'live', label: 'Live Threat Detection', icon: Radio },
      { id: 'incidents', label: 'Incident Response', icon: Siren },
    ],
  },
  {
    label: 'AI & Risk Analytics',
    items: [
      { id: 'risk', label: 'Risk Analysis', icon: ShieldAlert },
      { id: 'models', label: 'ML Models', icon: BrainCircuit },
      { id: 'anomaly', label: 'Anomaly Detection', icon: Radar },
      { id: 'ai', label: 'AI Security Analyst', icon: Bot },
    ],
  },
  {
    label: 'Network & Telemetry',
    items: [
      { id: 'sessions', label: 'Session Inspector', icon: SearchCheck },
      { id: 'network', label: 'Network Monitoring', icon: Network },
      { id: 'ids', label: 'Intrusion Detection', icon: Flame },
      { id: 'intel', label: 'Threat Intelligence', icon: GlobeLock },
    ],
  },
  {
    label: 'Posture & SOAR',
    items: [
      { id: 'vulnerabilities', label: 'Vulnerabilities', icon: Bug },
      { id: 'posture', label: 'Security Posture', icon: Gauge },
      { id: 'secops', label: 'SecOps & SOAR', icon: Workflow },
    ],
  },
];

export const NAV = NAV_GROUPS.flatMap((g) => g.items);

export default function Sidebar({
  active,
  onSelect,
  backendStatus,
  collapsed = false,
  onToggleCollapse,
  mobileOpen = false,
  onCloseMobile,
}) {
  const isOnline = backendStatus === 'online';

  return (
    <aside className={`sidebar ${collapsed ? 'collapsed' : ''} ${mobileOpen ? 'mobile-open' : ''}`}>
      <div className="sidebar-brand">
        <div className="brand-left">
          <div className="brand-icon" aria-hidden="true">
            <ShieldCheck size={20} strokeWidth={2.2} />
          </div>
          {!collapsed && (
            <div>
              <div className="brand-title">
                Sentinel<span>X</span>
              </div>
              <div className="brand-sub">Intelligent Cyber Defense</div>
            </div>
          )}
        </div>

        <button
          type="button"
          className="sidebar-toggle"
          onClick={() => {
            soundManager.play('click');
            if (mobileOpen && onCloseMobile) onCloseMobile();
            else if (onToggleCollapse) onToggleCollapse();
          }}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {mobileOpen ? (
            <X size={15} />
          ) : collapsed ? (
            <PanelLeftOpen size={15} />
          ) : (
            <PanelLeftClose size={15} />
          )}
        </button>
      </div>

      <nav className="sidebar-nav" aria-label="SOC Modules">
        {NAV_GROUPS.map((group) => (
          <div key={group.label}>
            {!collapsed && <div className="nav-group-label">{group.label}</div>}
            <div className="nav-group-items">
              {group.items.map((item) => {
                const Icon = item.icon;
                const isActive = active === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`nav-item ${isActive ? 'active' : ''}`}
                    onClick={() => {
                      soundManager.play('sidebar');
                      onSelect(item.id);
                      if (onCloseMobile) onCloseMobile();
                    }}
                    title={collapsed ? item.label : undefined}
                    aria-current={isActive ? 'page' : undefined}
                  >
                    <Icon size={17} strokeWidth={isActive ? 2.2 : 1.85} className="nav-icon-svg" />
                    {!collapsed && <span className="nav-label">{item.label}</span>}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className={`status-pill ${isOnline ? '' : 'offline'}`} title={isOnline ? 'FastAPI Backend Connected' : 'Backend Offline'}>
          <span className="status-dot-pulse" />
          {!collapsed && (
            <span>{isOnline ? 'SOC Telemetry Online' : 'Backend Offline'}</span>
          )}
        </div>
      </div>
    </aside>
  );
}
