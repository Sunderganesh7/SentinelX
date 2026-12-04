import { useState, useEffect, useCallback, useRef } from 'react'
import ReactECharts from 'echarts-for-react'
import { Network, Activity, ArrowUpDown, Gauge, Share2, ShieldAlert, Clock, Wifi } from 'lucide-react'
import KPICard from '../components/KPICard'
import ChartCard from '../components/ChartCard'
import PageHeader from '../components/PageHeader'
import { base, axisStyle, baseTooltip } from '../utils/echarts'
import soundManager from '../utils/soundManager'
import {
  getNetworkInterfaces,
  getNetworkStatus,
  getNetworkStatistics,
  getNetworkEvents,
  startNetworkMonitor,
  stopNetworkMonitor,
} from '../api/client'

function formatBytes(bytes) {
  if (!bytes) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

export default function NetworkMonitoring({ backendStatus, onHealthCheck }) {
  const [interfaces, setInterfaces] = useState([])
  const [selectedIf, setSelectedIf] = useState('')
  const [status, setStatus] = useState(null)
  const [stats, setStats] = useState(null)
  const [events, setEvents] = useState([])
  const [wsConnected, setWsConnected] = useState(false)
  const [loading, setLoading] = useState(true)
  const [actionLoading, setActionLoading] = useState(false)
  const [error, setError] = useState(null)
  const [lastReceivedAt, setLastReceivedAt] = useState(null)
  const wsRef = useRef(null)
  const pollRef = useRef(null)

  const mergeEvents = useCallback((incoming) => {
    if (!Array.isArray(incoming)) return
    setEvents((prev) => {
      const seen = new Set()
      const merged = []
      for (const ev of [...incoming, ...prev]) {
        if (!ev?.event_id || seen.has(ev.event_id)) continue
        seen.add(ev.event_id)
        merged.push(ev)
      }
      return merged.slice(0, 60)
    })
  }, [])

  const loadInitial = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [ifaces, st, stat, ev] = await Promise.all([
        getNetworkInterfaces(),
        getNetworkStatus(),
        getNetworkStatistics(),
        getNetworkEvents(30),
      ])
      setInterfaces(ifaces)
      setStatus(st)
      setStats(stat)
      setEvents(Array.isArray(ev) ? ev : [])
      if (stat || (Array.isArray(ev) && ev.length > 0)) {
        setLastReceivedAt(new Date())
      }
      if (st?.interface) {
        setSelectedIf(st.interface)
      } else if (ifaces.length > 0) {
        const preferred = ifaces.find(i => i.is_up && !i.name.toLowerCase().includes('loopback')) || ifaces[0]
        setSelectedIf(preferred.name)
      }
    } catch (err) {
      setError(err.message || 'Failed to load network monitoring data')
      if (onHealthCheck) onHealthCheck()
    } finally {
      setLoading(false)
    }
  }, [onHealthCheck])

  useEffect(() => {
    loadInitial()
  }, [loadInitial])

  useEffect(() => {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const wsUrl = `${proto}//${window.location.host}/ws/network-monitor`
    let closed = false

    const ws = new WebSocket(wsUrl)
    wsRef.current = ws

    ws.onopen = () => {
      if (!closed) setWsConnected(true)
    }
    ws.onmessage = (evt) => {
      if (closed) return
      try {
        const msg = JSON.parse(evt.data)
        if (msg.status) setStatus(msg.status)
        if (msg.status?.is_running) {
          if (msg.statistics) setStats(msg.statistics)
          if (msg.events) mergeEvents(msg.events)
          setLastReceivedAt(new Date())
        }
      } catch {
        // ignore malformed frame
      }
    }
    ws.onclose = () => {
      if (!closed) setWsConnected(false)
    }
    ws.onerror = () => {
      if (!closed) setWsConnected(false)
    }

    return () => {
      closed = true
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close()
      }
    }
  }, [])

  const isRunning = Boolean(status?.is_running)

  // Clean polling fallback ONLY when monitoring is ON and WebSocket is not connected
  useEffect(() => {
    if (pollRef.current) {
      clearInterval(pollRef.current)
      pollRef.current = null
    }
    if (!isRunning || wsConnected || backendStatus === 'offline') return

    pollRef.current = setInterval(async () => {
      try {
        const [st, stat, ev] = await Promise.all([
          getNetworkStatus(),
          getNetworkStatistics(),
          getNetworkEvents(30),
        ])
        setStatus(st)
        if (st?.is_running) {
          setStats(stat)
          mergeEvents(ev)
          setLastReceivedAt(new Date())
        }
      } catch {
        // keep last collected stats
      }
    }, 2500)

    return () => {
      if (pollRef.current) {
        clearInterval(pollRef.current)
        pollRef.current = null
      }
    }
  }, [isRunning, wsConnected, backendStatus, mergeEvents])

  const handleStart = async () => {
    if (!selectedIf) {
      setError('Please select a network interface.')
      return
    }
    setActionLoading(true)
    setError(null)
    try {
      const st = await startNetworkMonitor(selectedIf)
      setStatus(st)
      const [stat, ev] = await Promise.all([getNetworkStatistics(), getNetworkEvents(30)])
      setStats(stat)
      mergeEvents(ev)
      setLastReceivedAt(new Date())
      soundManager.play('success')
    } catch (err) {
      soundManager.play('error')
      setError(err.message || 'Failed to start network monitoring')
    } finally {
      setActionLoading(false)
    }
  }

  const handleStop = async () => {
    setActionLoading(true)
    setError(null)
    if (pollRef.current) {
      clearInterval(pollRef.current)
      pollRef.current = null
    }
    try {
      const st = await stopNetworkMonitor()
      setStatus(st)
      soundManager.play('click')
    } catch (err) {
      soundManager.play('error')
      setError(err.message || 'Failed to stop network monitoring')
    } finally {
      setActionLoading(false)
    }
  }

  const trafficSeries = stats?.traffic_series || []
  const trafficOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    legend: { top: 6, right: 12, textStyle: { color: '#8098b8' }, itemWidth: 12 },
    xAxis: { ...axisStyle, type: 'category', data: trafficSeries.map(d => d.time) },
    yAxis: { ...axisStyle, type: 'value', name: 'Bytes/s', nameTextStyle: { color: '#8098b8', fontSize: 11 } },
    grid: { left: 60, right: 20, top: 38, bottom: 32 },
    series: [
      {
        name: 'Incoming',
        type: 'line',
        smooth: true,
        showSymbol: false,
        data: trafficSeries.map(d => d.bytes_in),
        lineStyle: { color: '#00d4ff', width: 2 },
        areaStyle: { color: 'rgba(0,212,255,0.14)' },
      },
      {
        name: 'Outgoing',
        type: 'line',
        smooth: true,
        showSymbol: false,
        data: trafficSeries.map(d => d.bytes_out),
        lineStyle: { color: '#00ff88', width: 2 },
        areaStyle: { color: 'rgba(0,255,136,0.12)' },
      },
    ],
  })

  const protoCounts = stats?.protocol_counts || { TCP: 0, UDP: 0, ICMP: 0 }
  const protoOpt = base({
    tooltip: { ...baseTooltip, trigger: 'item', formatter: '{b}: {c} ({d}%)' },
    legend: { bottom: 6, textStyle: { color: '#8098b8' }, itemWidth: 12 },
    series: [{
      type: 'pie',
      radius: ['45%', '70%'],
      center: ['50%', '44%'],
      data: [
        { name: 'TCP', value: protoCounts.TCP || 0, itemStyle: { color: '#00d4ff' } },
        { name: 'UDP', value: protoCounts.UDP || 0, itemStyle: { color: '#ff8c00' } },
        { name: 'ICMP', value: protoCounts.ICMP || 0, itemStyle: { color: '#ff4444' } },
      ],
      label: { show: false },
      itemStyle: { borderColor: '#060c18', borderWidth: 3 },
    }],
  })

  const dirCounts = stats?.direction_counts || { incoming: 0, outgoing: 0, local: 0 }
  const dirOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    xAxis: { ...axisStyle, type: 'category', data: ['Incoming', 'Outgoing', 'Local'] },
    yAxis: { ...axisStyle, type: 'value', name: 'Sockets', nameTextStyle: { color: '#8098b8', fontSize: 11 } },
    grid: { left: 50, right: 20, top: 28, bottom: 32 },
    series: [{
      type: 'bar',
      barWidth: '42%',
      data: [
        { value: dirCounts.incoming || 0, itemStyle: { color: '#00d4ff', borderRadius: [5, 5, 0, 0] } },
        { value: dirCounts.outgoing || 0, itemStyle: { color: '#00ff88', borderRadius: [5, 5, 0, 0] } },
        { value: dirCounts.local || 0, itemStyle: { color: '#a855f7', borderRadius: [5, 5, 0, 0] } },
      ],
    }],
  })

  const pktSeries = stats?.packet_size_series || []
  const pktOpt = base({
    tooltip: { ...baseTooltip, trigger: 'axis' },
    xAxis: { ...axisStyle, type: 'category', data: pktSeries.map(d => d.time) },
    yAxis: { ...axisStyle, type: 'value', name: 'Avg Bytes', nameTextStyle: { color: '#8098b8', fontSize: 11 } },
    grid: { left: 55, right: 20, top: 28, bottom: 32 },
    series: [{
      name: 'Avg Packet Size',
      type: 'line',
      smooth: true,
      showSymbol: false,
      data: pktSeries.map(d => d.avg_packet_size),
      lineStyle: { color: '#fbbf24', width: 2 },
      areaStyle: { color: 'rgba(251,191,36,0.12)' },
    }],
  })

  const conns = stats?.active_connections || []
  const monitorState = loading
    ? 'INITIALIZING'
    : (error || status?.last_error || backendStatus === 'offline')
      ? 'ERROR'
      : isRunning
        ? 'ON'
        : 'OFF'
  const totalPackets = (stats?.total_packets_in ?? 0) + (stats?.total_packets_out ?? 0)
  const highSeverityEvents = events.filter((e) => e.severity === 'high' || e.severity === 'critical').length

  return (
    <div className="page-shell">
      <PageHeader
        moduleId="network"
        eyebrow="Live Passive Telemetry"
        title="Network Monitoring"
        subtitle="Keep this page open for continuous network monitoring. SentinelX will monitor available network activity and update the monitoring statistics as new events are received."
        icon={Network}
        statusText={
          monitorState === 'ON'
            ? (wsConnected ? 'ON · WS LIVE' : 'ON · POLLING')
            : monitorState
        }
        statusTone={monitorState === 'ERROR' ? 'offline' : 'online'}
      />

      {backendStatus === 'offline' && (
        <div className="live-alert live-alert-error">
          <span><strong>Backend API is offline.</strong> Start FastAPI on port 8000 to use Network Monitoring.</span>
          {onHealthCheck && <button className="page-btn" onClick={onHealthCheck}>Retry Connection</button>}
        </div>
      )}

      <ChartCard title="Capture Controls" subtitle="Select an authorized local interface to monitor passively" height="auto">
        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <div className="filter-select-wrap" style={{ minWidth: 260, flex: 1 }}>
            <label className="filter-label" htmlFor="net-iface-select">Authorized Network Interface</label>
            <select
              id="net-iface-select"
              className="filter-select"
              style={{ width: '100%' }}
              value={selectedIf}
              onChange={e => setSelectedIf(e.target.value)}
              disabled={isRunning || loading}
            >
              {interfaces.map(i => (
                <option key={i.name} value={i.name}>
                  {i.name} {i.is_up ? '(UP)' : '(DOWN)'} {i.ipv4_addresses[0] ? `— ${i.ipv4_addresses[0]}` : ''}
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            className="live-btn-primary"
            onClick={handleStart}
            disabled={isRunning || actionLoading || loading || !selectedIf}
          >
            {actionLoading && !isRunning ? 'Starting...' : 'Start Monitoring'}
          </button>
          <button
            type="button"
            className="page-btn"
            onClick={handleStop}
            disabled={!isRunning || actionLoading}
          >
            {actionLoading && isRunning ? 'Stopping...' : 'Stop Monitoring'}
          </button>
        </div>

        {(error || status?.last_error) && (
          <div className="live-alert live-alert-error" style={{ marginTop: 12, marginBottom: 0 }}>
            <span>⚠ {error || status?.last_error}</span>
            <button type="button" className="page-btn" onClick={loadInitial}>Retry</button>
          </div>
        )}

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, marginTop: 12, padding: '10px 12px', borderRadius: 8, background: 'rgba(10,16,31,0.75)', border: '1px solid var(--border)', fontSize: 12, color: '#94a3b8' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Activity size={13} color={monitorState === 'ON' ? '#10b981' : monitorState === 'ERROR' ? '#ef4444' : '#94a3b8'} />
            Status: <strong style={{ color: monitorState === 'ON' ? '#34d399' : monitorState === 'ERROR' ? '#f87171' : '#f1f5f9' }}>{monitorState}</strong>
          </span>
          <span>·</span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Clock size={13} />
            Started: <strong className="mono">{status?.started_at ? new Date(status.started_at).toLocaleTimeString() : 'Not started'}</strong>
          </span>
          <span>·</span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Clock size={13} />
            Last Data: <strong className="mono">{lastReceivedAt ? lastReceivedAt.toLocaleTimeString() : '—'}</strong>
          </span>
          <span>·</span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Wifi size={13} color={wsConnected ? '#10b981' : '#f59e0b'} />
            Feed: <strong>{wsConnected ? 'WebSocket Connected' : isRunning ? 'API Polling Active' : 'Standby'}</strong>
          </span>
        </div>

        <div className="live-note" style={{ marginTop: 10 }}>
          {status?.ml_compatibility_note || 'Live passive socket telemetry (psutil) — distinct from historical & sample datasets.'}
        </div>
      </ChartCard>

      <div className="kpi-grid" style={{ marginTop: 18 }}>
        <KPICard
          label="Total Network Packets"
          value={totalPackets.toLocaleString()}
          sub={`In: ${(stats?.total_packets_in ?? 0).toLocaleString()} · Out: ${(stats?.total_packets_out ?? 0).toLocaleString()}`}
          color="#00d4ff"
          icon={<ArrowUpDown size={15} />}
        />
        <KPICard
          label="Incoming / Outgoing Traffic"
          value={`${formatBytes(stats?.total_bytes_in ?? 0)} / ${formatBytes(stats?.total_bytes_out ?? 0)}`}
          sub={`Rate: ${formatBytes(stats?.bandwidth_in_bps ?? 0)}/s in · ${formatBytes(stats?.bandwidth_out_bps ?? 0)}/s out`}
          color="#f59e0b"
          icon={<Gauge size={15} />}
        />
        <KPICard
          label="Active Connections"
          value={stats?.active_connections_count ?? 0}
          sub={`TCP: ${protoCounts.TCP || 0} · UDP: ${protoCounts.UDP || 0}`}
          color="#a855f7"
          icon={<Share2 size={15} />}
        />
        <KPICard
          label="Suspicious Indicators"
          value={events.length}
          sub={`High-severity threats flagged: ${highSeverityEvents}`}
          color={events.length > 0 ? '#ef4444' : '#10b981'}
          icon={<ShieldAlert size={15} />}
        />
      </div>

      <div className="chart-grid col-2" style={{ marginTop: 18 }}>
        <ChartCard title="Traffic Over Time" subtitle="Incoming vs outgoing bytes/sec" height={250}>
          <ReactECharts option={trafficOpt} style={{ height: '100%' }} />
        </ChartCard>
        <ChartCard title="Protocol Distribution" subtitle="Active sockets by protocol" height={250}>
          <ReactECharts option={protoOpt} style={{ height: '100%' }} />
        </ChartCard>
      </div>

      <div className="chart-grid col-2" style={{ marginTop: 18 }}>
        <ChartCard title="Traffic Direction" subtitle="Incoming · Outgoing · Local sockets" height={240}>
          <ReactECharts option={dirOpt} style={{ height: '100%' }} />
        </ChartCard>
        <ChartCard title="Average Packet Size" subtitle="Bytes per packet over time" height={240}>
          <ReactECharts option={pktOpt} style={{ height: '100%' }} />
        </ChartCard>
      </div>

      <div className="table-section" style={{ marginTop: 20 }}>
        <div className="section-label">
          Rule-Based Suspicious Indicator Events ({events.length}) — Advisory Only (Not Confirmed Attacks)
        </div>
        {events.length === 0 ? (
          <div className="chart-card" style={{ padding: 24, textAlign: 'center', color: '#94a3b8' }}>
            No network activity received yet. Start monitoring to collect available network events.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Event ID</th>
                  <th>Timestamp</th>
                  <th>Source → Destination</th>
                  <th>Protocol</th>
                  <th>Severity</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {events.map(ev => (
                  <tr key={ev.event_id}>
                    <td className="mono">{ev.event_id}</td>
                    <td className="muted">{new Date(ev.timestamp).toLocaleTimeString()}</td>
                    <td className="mono">
                      {ev.src_ip || '—'}{ev.src_port ? `:${ev.src_port}` : ''} → {ev.dst_ip || '—'}{ev.dst_port ? `:${ev.dst_port}` : ''}
                    </td>
                    <td><span className="badge badge-gray">{ev.protocol}</span></td>
                    <td>
                      <span className={`badge ${ev.severity === 'high' ? 'badge-red' : ev.severity === 'medium' ? 'badge-amber' : 'badge-gray'}`}>
                        {ev.severity}
                      </span>
                    </td>
                    <td>{ev.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="table-section" style={{ marginTop: 20 }}>
        <div className="section-label">Active Connections ({conns.length})</div>
        {conns.length === 0 ? (
          <div className="chart-card" style={{ padding: 24, textAlign: 'center', color: '#8098b8' }}>
            {isRunning ? 'No active sockets matched on this interface.' : 'Start monitoring to inspect live active connections.'}
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Protocol</th>
                  <th>Direction</th>
                  <th>Local Address</th>
                  <th>Remote Address</th>
                  <th>Status</th>
                  <th>PID</th>
                </tr>
              </thead>
              <tbody>
                {conns.slice(0, 25).map((c, idx) => (
                  <tr key={idx}>
                    <td><span className="badge badge-gray">{c.protocol}</span></td>
                    <td>{c.direction}</td>
                    <td className="mono">{c.src_ip || '—'}{c.src_port ? `:${c.src_port}` : ''}</td>
                    <td className="mono">{c.dst_ip || '—'}{c.dst_port ? `:${c.dst_port}` : ''}</td>
                    <td><span className="badge badge-gray">{c.status}</span></td>
                    <td className="mono">{c.pid ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
