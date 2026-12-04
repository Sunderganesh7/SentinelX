export default function KPICard({
  label,
  value,
  sub,
  color = '#00d4ff',
  icon,
  trend,
}) {
  return (
    <div className="kpi-card" style={{ '--kpi-accent': color }}>
      <div className="kpi-top">
        <span className="kpi-label">{label}</span>
        {icon && <span className="kpi-icon-badge">{icon}</span>}
      </div>
      <div className="kpi-value">{value}</div>
      {(sub || trend) && (
        <div className="kpi-footer">
          {sub && <span className="kpi-sub">{sub}</span>}
          {trend && <span className="kpi-trend">{trend}</span>}
        </div>
      )}
    </div>
  );
}
