export default function ChartCard({
  title,
  subtitle,
  children,
  height = 320,
  className = '',
  style = {},
  action,
}) {
  return (
    <section className={`chart-card ${className}`} style={style}>
      {(title || subtitle || action) && (
        <div className="chart-header">
          <div>
            {title && <h3 className="chart-title">{title}</h3>}
            {subtitle && <p className="chart-subtitle">{subtitle}</p>}
          </div>
          {action && <div>{action}</div>}
        </div>
      )}
      <div style={{ width: '100%', height: typeof height === 'number' ? `${height}px` : height }}>
        {children}
      </div>
    </section>
  );
}
