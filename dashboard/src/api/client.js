const BACKEND_ORIGIN = (
  import.meta.env.VITE_API_BASE_URL ??
  (import.meta.env.PROD ? 'https://sentinelx-vniy.onrender.com' : '')
).replace(/\/+$/, '')

const API_BASE = BACKEND_ORIGIN ? `${BACKEND_ORIGIN}/api` : '/api'

export function getWebSocketUrl(path) {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`
  if (BACKEND_ORIGIN) {
    const url = new URL(BACKEND_ORIGIN)
    const proto = url.protocol === 'https:' ? 'wss:' : 'ws:'
    return `${proto}//${url.host}${normalizedPath}`
  }
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  return `${proto}//${window.location.host}${normalizedPath}`
}

async function request(path, options = {}) {
  const isFormData = options.body instanceof FormData
  const headers = isFormData
    ? { ...(options.headers || {}) }
    : { 'Content-Type': 'application/json', ...(options.headers || {}) }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  })

  if (!res.ok) {
    let detail = `HTTP ${res.status}`
    try {
      const errBody = await res.json()
      if (errBody?.detail) detail = typeof errBody.detail === 'string' ? errBody.detail : JSON.stringify(errBody.detail)
    } catch {
      // ignore JSON parse failure on error responses
    }
    throw new Error(detail)
  }

  return res.json()
}

export function getHealth() {
  return request('/health')
}

export function getOverview() {
  return request('/overview')
}

export function getSessions({
  search = '',
  riskTier = 'All',
  protocol = 'All',
  attack = 'All',
  source = 'historical',
  page = 1,
  perPage = 15,
} = {}) {
  const params = new URLSearchParams()
  if (search.trim()) params.set('search', search.trim())
  if (riskTier && riskTier !== 'All') params.set('risk_tier', riskTier)
  if (protocol && protocol !== 'All') params.set('protocol', protocol)
  if (attack && attack !== 'All') params.set('attack', attack)
  if (source) params.set('source', source)
  params.set('page', String(page))
  params.set('per_page', String(perPage))
  return request(`/sessions?${params.toString()}`)
}

export function predictSession(payload) {
  return request('/predict', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function predictCsv(file) {
  const formData = new FormData()
  formData.append('file', file)
  return request('/predict/csv', {
    method: 'POST',
    body: formData,
  })
}

export function getThreatIntelStatus() {
  return request('/threat-intel/status')
}

export function getThreatIntelHistory(limit = 15) {
  return request(`/threat-intel/history?limit=${encodeURIComponent(limit)}`)
}

export function lookupThreatIntelIp(ip) {
  return request(`/threat-intel/ip/${encodeURIComponent(ip.trim())}`)
}

export function lookupThreatIntelDomain(domain) {
  return request(`/threat-intel/domain/${encodeURIComponent(domain.trim())}`)
}

export function lookupThreatIntelHash(fileHash) {
  return request(`/threat-intel/hash/${encodeURIComponent(fileHash.trim())}`)
}

export function getAiStatus() {
  return request('/ai/status')
}

export function aiChat(payload) {
  return request('/ai/chat', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function aiExplainSession(payload) {
  return request('/ai/explain-session', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function aiInvestigationReport(payload) {
  return request('/ai/investigation-report', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function getNetworkInterfaces() {
  return request('/network/interfaces')
}

export function startNetworkMonitor(iface) {
  return request('/network/start', {
    method: 'POST',
    body: JSON.stringify({ interface: iface }),
  })
}

export function stopNetworkMonitor() {
  return request('/network/stop', {
    method: 'POST',
  })
}

export function getNetworkStatus() {
  return request('/network/status')
}

export function getNetworkStatistics() {
  return request('/network/statistics')
}

export function getNetworkEvents(limit = 50) {
  return request(`/network/events?limit=${encodeURIComponent(limit)}`)
}

export function getIdsStatus() {
  return request('/ids/status')
}

export function getIdsStatistics() {
  return request('/ids/statistics')
}

export function getIdsAlerts({
  severity = 'All',
  category = 'All',
  status = 'All',
  srcIp = '',
  dateFrom = '',
  dateTo = '',
  page = 1,
  perPage = 15,
} = {}) {
  const params = new URLSearchParams()
  if (severity && severity !== 'All') params.set('severity', severity)
  if (category && category !== 'All') params.set('category', category)
  if (status && status !== 'All') params.set('status', status)
  if (srcIp.trim()) params.set('src_ip', srcIp.trim())
  if (dateFrom) params.set('date_from', dateFrom)
  if (dateTo) params.set('date_to', dateTo)
  params.set('page', String(page))
  params.set('per_page', String(perPage))
  return request(`/ids/alerts?${params.toString()}`)
}

export function getIdsRules() {
  return request('/ids/rules')
}

export function updateIdsRule(payload) {
  return request('/ids/rules', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function updateIdsAlert(alertId, payload) {
  return request(`/ids/alerts/${encodeURIComponent(alertId)}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
}

export function explainIdsAlert(alertId) {
  return request(`/ids/alerts/${encodeURIComponent(alertId)}/explain`, {
    method: 'POST',
  })
}

export function getIncidentStatistics() {
  return request('/incidents/statistics')
}

export function getIncidents({
  severity = 'All',
  status = 'All',
  category = 'All',
  search = '',
  page = 1,
  perPage = 15,
} = {}) {
  const params = new URLSearchParams()
  if (severity && severity !== 'All') params.set('severity', severity)
  if (status && status !== 'All') params.set('status', status)
  if (category && category !== 'All') params.set('category', category)
  if (search) params.set('search', search)
  params.set('page', String(page))
  params.set('per_page', String(perPage))
  return request(`/incidents?${params.toString()}`)
}

export function createIncident(payload) {
  return request('/incidents', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function getIncident(incidentId) {
  return request(`/incidents/${encodeURIComponent(incidentId)}`)
}

export function updateIncident(incidentId, payload) {
  return request(`/incidents/${encodeURIComponent(incidentId)}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
}

export function assignIncident(incidentId, payload) {
  return request(`/incidents/${encodeURIComponent(incidentId)}/assign`, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function addIncidentNote(incidentId, payload) {
  return request(`/incidents/${encodeURIComponent(incidentId)}/notes`, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function addIncidentEvidence(incidentId, payload) {
  return request(`/incidents/${encodeURIComponent(incidentId)}/evidence`, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function getIncidentTimeline(incidentId) {
  return request(`/incidents/${encodeURIComponent(incidentId)}/timeline`)
}

export function explainIncident(incidentId) {
  return request(`/incidents/${encodeURIComponent(incidentId)}/explain`, {
    method: 'POST',
  })
}

export async function downloadIncidentReport(incidentId) {
  const res = await fetch(`${API_BASE}/incidents/${encodeURIComponent(incidentId)}/report`)
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    try {
      const data = await res.json()
      if (data.detail) msg = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail)
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg)
  }
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `${incidentId}_report.pdf`
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

// ── Step 5H: Vulnerability Assessment APIs ────────────────────────────────

export function getVulnerabilityStatistics() {
  return request('/vulnerabilities/statistics')
}

export function getVulnerabilities({
  severity = 'All',
  status = 'All',
  search = '',
  page = 1,
  perPage = 15,
} = {}) {
  const params = new URLSearchParams()
  if (severity && severity !== 'All') params.set('severity', severity)
  if (status && status !== 'All') params.set('status', status)
  if (search) params.set('search', search)
  params.set('page', String(page))
  params.set('per_page', String(perPage))
  return request(`/vulnerabilities?${params.toString()}`)
}

export function getVulnerability(vulnId) {
  return request(`/vulnerabilities/${encodeURIComponent(vulnId)}`)
}

export function updateVulnerability(vulnId, payload) {
  return request(`/vulnerabilities/${encodeURIComponent(vulnId)}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
}

export function addVulnerabilityNote(vulnId, payload) {
  return request(`/vulnerabilities/${encodeURIComponent(vulnId)}/notes`, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function explainVulnerability(vulnId) {
  return request(`/vulnerabilities/${encodeURIComponent(vulnId)}/explain`, {
    method: 'POST',
  })
}

export function getVulnerabilityAssets() {
  return request('/vulnerabilities/assets')
}

export function registerVulnerabilityAsset(payload) {
  return request('/vulnerabilities/assets', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function discoverLocalVulnerabilityAssets() {
  return request('/vulnerabilities/assets/discover-local', {
    method: 'POST',
  })
}

export function getVulnerabilityScans() {
  return request('/vulnerabilities/scans')
}

export function runVulnerabilityScan(payload) {
  return request('/vulnerabilities/scans', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function searchNvdCves({ cveId = '', keyword = '', resultsPerPage = 10 } = {}) {
  const params = new URLSearchParams()
  if (cveId) params.set('cve_id', cveId)
  if (keyword) params.set('keyword', keyword)
  params.set('results_per_page', String(resultsPerPage))
  return request(`/vulnerabilities/nvd/search?${params.toString()}`)
}

export async function downloadVulnerabilityReport(scanId = '') {
  const q = scanId ? `?scan_id=${encodeURIComponent(scanId)}` : ''
  const res = await fetch(`${API_BASE}/vulnerabilities/report${q}`)
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    try {
      const data = await res.json()
      if (data.detail) msg = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail)
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg)
  }
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = scanId ? `${scanId}_vuln_report.pdf` : 'vulnerability_assessment_report.pdf'
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

// ── Step 5I: Security Posture & Risk Management APIs ──────────────────────

export function getSecurityPostureOverview() {
  return request('/security-posture/overview')
}

export function getSecurityPostureRisks({
  severity = 'All',
  module = 'All',
  status = 'All',
  search = '',
  sortBy = 'risk_score',
  sortDir = 'desc',
  page = 1,
  perPage = 15,
} = {}) {
  const params = new URLSearchParams()
  if (severity && severity !== 'All') params.set('severity', severity)
  if (module && module !== 'All') params.set('module', module)
  if (status && status !== 'All') params.set('status', status)
  if (search) params.set('search', search)
  params.set('sort_by', sortBy)
  params.set('sort_dir', sortDir)
  params.set('page', String(page))
  params.set('per_page', String(perPage))
  return request(`/security-posture/risks?${params.toString()}`)
}

export function getSecurityPostureAssets() {
  return request('/security-posture/assets')
}

export function getSecurityPostureRecommendations() {
  return request('/security-posture/recommendations')
}

export function getSecurityPostureHistory() {
  return request('/security-posture/history')
}

export function createSecurityPostureSnapshot() {
  return request('/security-posture/snapshot', {
    method: 'POST',
  })
}

export function explainSecurityPosture() {
  return request('/security-posture/explain', {
    method: 'POST',
  })
}

export async function downloadSecurityPostureReport() {
  const res = await fetch(`${API_BASE}/security-posture/report`)
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    try {
      const data = await res.json()
      if (data.detail) msg = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail)
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg)
  }
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'security_posture_report.pdf'
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

// ── Step 5J: Security Operations & Alert Management APIs ──────────────────

export function getSecOpsOverview() {
  return request('/security-operations/overview')
}

export function getSecOpsAlerts({
  severity = 'All',
  sourceModule = 'All',
  status = 'All',
  search = '',
  sortBy = 'priority_score',
  sortDir = 'desc',
  page = 1,
  perPage = 15,
} = {}) {
  const params = new URLSearchParams()
  if (severity && severity !== 'All') params.set('severity', severity)
  if (sourceModule && sourceModule !== 'All') params.set('source_module', sourceModule)
  if (status && status !== 'All') params.set('status', status)
  if (search) params.set('search', search)
  params.set('sort_by', sortBy)
  params.set('sort_dir', sortDir)
  params.set('page', String(page))
  params.set('per_page', String(perPage))
  return request(`/security-operations/alerts?${params.toString()}`)
}

export function getSecOpsAlert(alertId) {
  return request(`/security-operations/alerts/${encodeURIComponent(alertId)}`)
}

export function updateSecOpsAlert(alertId, payload) {
  return request(`/security-operations/alerts/${encodeURIComponent(alertId)}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
}

export function addSecOpsAlertNote(alertId, payload) {
  return request(`/security-operations/alerts/${encodeURIComponent(alertId)}/notes`, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function assignSecOpsAlert(alertId, payload) {
  return request(`/security-operations/alerts/${encodeURIComponent(alertId)}/assign`, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function escalateSecOpsAlert(alertId, payload = {}) {
  return request(`/security-operations/alerts/${encodeURIComponent(alertId)}/escalate`, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function linkSecOpsIncident(alertId, payload) {
  return request(`/security-operations/alerts/${encodeURIComponent(alertId)}/link-incident`, {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function explainSecOpsAlert(alertId) {
  return request(`/security-operations/alerts/${encodeURIComponent(alertId)}/explain`, {
    method: 'POST',
  })
}

export function getSecOpsCorrelations() {
  return request('/security-operations/correlations')
}

export function getSecOpsNotifications() {
  return request('/security-operations/notifications')
}

export function markSecOpsNotificationRead(notificationId, isRead = true) {
  return request(`/security-operations/notifications/${encodeURIComponent(notificationId)}`, {
    method: 'PATCH',
    body: JSON.stringify({ is_read: isRead }),
  })
}

export function getSecOpsWorkflows() {
  return request('/security-operations/workflows')
}

export function updateSecOpsWorkflow(payload) {
  return request('/security-operations/workflows', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export async function downloadSecOpsReport({ severity = 'All', dateFrom = '', dateTo = '' } = {}) {
  const params = new URLSearchParams()
  if (severity && severity !== 'All') params.set('severity', severity)
  if (dateFrom) params.set('date_from', dateFrom)
  if (dateTo) params.set('date_to', dateTo)
  const q = params.toString() ? `?${params.toString()}` : ''
  const res = await fetch(`${API_BASE}/security-operations/report${q}`)
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    try {
      const data = await res.json()
      if (data.detail) msg = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail)
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg)
  }
  const blob = await res.blob()
  const cd = res.headers.get('content-disposition') || ''
  const match = cd.match(/filename="?([^"]+)"?/i)
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = match ? match[1] : 'SentinelX_Security_Operations_Report.pdf'
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}


// ── Dynamic User CSV Datasets (Per-Client Token Isolation) ────────────────

export function getClientToken() {
  const KEY = 'sentinelx_client_token'
  let token = window.localStorage.getItem(KEY)
  if (!token || token.length < 16) {
    const arr = new Uint8Array(16)
    window.crypto.getRandomValues(arr)
    token = Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('')
    window.localStorage.setItem(KEY, token)
  }
  return token
}

export function listUserDatasets() {
  return request('/datasets', {
    headers: { 'X-Client-Token': getClientToken() },
  })
}

export async function uploadDynamicDataset(file) {
  const formData = new FormData()
  formData.append('file', file)
  const res = await fetch(`${API_BASE}/datasets/upload`, {
    method: 'POST',
    headers: { 'X-Client-Token': getClientToken() },
    body: formData,
  })
  if (!res.ok) {
    let msg = `Upload failed (${res.status})`
    try {
      const data = await res.json()
      if (data.detail) msg = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail)
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg)
  }
  return res.json()
}

export function getDatasetOverview(datasetId) {
  return request(`/datasets/${encodeURIComponent(datasetId)}/overview`, {
    headers: { 'X-Client-Token': getClientToken() },
  })
}

export function getDatasetAnalytics(datasetId) {
  return request(`/datasets/${encodeURIComponent(datasetId)}/analytics`, {
    headers: { 'X-Client-Token': getClientToken() },
  })
}

export function getDatasetSessions(datasetId, { search = '', riskTier = 'All', protocol = 'All', attack = 'All', page = 1, perPage = 15 } = {}) {
  const params = new URLSearchParams()
  if (search) params.set('search', search)
  if (riskTier && riskTier !== 'All') params.set('risk_tier', riskTier)
  if (protocol && protocol !== 'All') params.set('protocol', protocol)
  if (attack && attack !== 'All') params.set('attack', attack)
  params.set('page', String(page))
  params.set('per_page', String(perPage))
  return request(`/datasets/${encodeURIComponent(datasetId)}/sessions?${params.toString()}`, {
    headers: { 'X-Client-Token': getClientToken() },
  })
}

export function deleteUserDataset(datasetId) {
  return request(`/datasets/${encodeURIComponent(datasetId)}`, {
    method: 'DELETE',
    headers: { 'X-Client-Token': getClientToken() },
  })
}

export function downloadDatasetTemplate() {
  const a = document.createElement('a')
  a.href = `${API_BASE}/datasets/template`
  a.download = 'sentinelx_sample_template.csv'
  document.body.appendChild(a)
  a.click()
  a.remove()
}


export function getIntegrationsStatus(force = false) {
  return request(`/integrations/status${force ? '?force=true' : ''}`)
}


export async function downloadInvestigationPdf(datasetId = 'sample') {
  const headers = datasetId && datasetId !== 'sample' ? { 'X-Client-Token': getClientToken() } : {}
  const res = await fetch(`${API_BASE}/reports/investigation/pdf?dataset_id=${encodeURIComponent(datasetId || 'sample')}`, {
    headers,
  })
  if (!res.ok) {
    let msg = `Report generation failed (${res.status})`
    try {
      const data = await res.json()
      if (data.detail) msg = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail)
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg)
  }
  const blob = await res.blob()
  if (!blob || blob.size === 0) {
    throw new Error('Generated PDF is empty')
  }
  const cd = res.headers.get('content-disposition') || ''
  const match = cd.match(/filename="?([^"]+)"?/i)
  const filename = match ? match[1] : 'SentinelX_Investigation_Report.pdf'
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
  return filename
}
