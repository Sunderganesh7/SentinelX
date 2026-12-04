import { useState, useRef } from 'react'
import {
  Database,
  UploadCloud,
  RotateCcw,
  FileSpreadsheet,
  Download,
  CheckCircle2,
  AlertCircle,
  X,
  Trash2,
} from 'lucide-react'
import { uploadDynamicDataset, downloadDatasetTemplate } from '../api/client'
import soundManager from '../utils/soundManager'

const REQUIRED_COLS = [
  'network_packet_size',
  'protocol_type',
  'login_attempts',
  'session_duration',
  'encryption_used',
  'ip_reputation_score',
  'failed_logins',
  'browser_type',
  'unusual_time_access',
]

export default function DatasetBar({
  datasets = [],
  activeDatasetId = 'sample',
  onSelectDataset,
  onUploaded,
  onDeleteDataset,
  backendOnline = true,
}) {
  const [modalOpen, setModalOpen] = useState(false)
  const [dragOver, setDragOver] = useState(false)
  const [selectedFile, setSelectedFile] = useState(null)
  const [uploading, setUploading] = useState(false)
  const [error, setError] = useState(null)
  const [warnings, setWarnings] = useState([])
  const [doneSummary, setDoneSummary] = useState(null)
  const fileRef = useRef(null)

  const activeDs = datasets.find((d) => d.dataset_id === activeDatasetId) || null

  const pickFile = (file) => {
    setError(null)
    setWarnings([])
    setDoneSummary(null)
    if (!file) {
      setSelectedFile(null)
      return
    }
    if (!file.name.toLowerCase().endsWith('.csv')) {
      setError('Only .csv files are supported.')
      setSelectedFile(null)
      return
    }
    if (file.size === 0) {
      setError('Selected CSV file is empty.')
      setSelectedFile(null)
      return
    }
    if (file.size > 5 * 1024 * 1024) {
      setError('CSV file exceeds the 5 MB upload limit.')
      setSelectedFile(null)
      return
    }
    setSelectedFile(file)
  }

  const handleUpload = async () => {
    if (!selectedFile) return
    setUploading(true)
    setError(null)
    setWarnings([])
    try {
      const res = await uploadDynamicDataset(selectedFile)
      setDoneSummary(res.dataset)
      setWarnings(res.warnings || [])
      soundManager.play('success')
      if (onUploaded) await onUploaded(res.dataset)
    } catch (e) {
      soundManager.play('error')
      setError(e.message || 'CSV upload and ML analysis failed')
    } finally {
      setUploading(false)
    }
  }

  const resetModal = () => {
    setSelectedFile(null)
    setError(null)
    setWarnings([])
    setDoneSummary(null)
    if (fileRef.current) fileRef.current.value = ''
  }

  return (
    <>
      <div className="dataset-bar">
        <div className="dataset-bar-left">
          <Database size={15} color="#00d4ff" />
          <span className="dataset-bar-label">Active Dataset:</span>
          <select
            className="filter-select"
            aria-label="Active Dataset Selector"
            value={activeDatasetId}
            onChange={(e) => onSelectDataset?.(e.target.value)}
          >
            <option value="sample">Default Sample Dataset (9,537 sessions)</option>
            {datasets.map((d) => (
              <option key={d.dataset_id} value={d.dataset_id}>
                {d.name} ({d.row_count.toLocaleString()} rows · {d.predicted_attacks.toLocaleString()} predicted attacks)
              </option>
            ))}
          </select>
          {activeDs ? (
            <span className="badge" style={{ background: 'rgba(0,212,255,0.14)', color: '#00d4ff' }}>
              Uploaded CSV · {activeDs.has_ground_truth ? 'With Ground Truth' : 'ML Predicted'}
            </span>
          ) : (
            <span className="badge badge-gray">Sample Baseline</span>
          )}
        </div>

        <div className="dataset-bar-actions">
          {activeDatasetId !== 'sample' && (
            <>
              <button
                type="button"
                className="soc-link-btn"
                onClick={() => onSelectDataset?.('sample')}
              >
                <RotateCcw size={13} /> Reset to Sample
              </button>
              {onDeleteDataset && (
                <button
                  type="button"
                  className="soc-link-btn"
                  style={{ color: '#f87171', borderColor: 'rgba(239,68,68,0.3)' }}
                  onClick={() => onDeleteDataset(activeDatasetId)}
                  title="Delete current uploaded dataset"
                >
                  <Trash2 size={13} /> Delete
                </button>
              )}
            </>
          )}
          <button
            type="button"
            className="soc-link-btn"
            style={{ background: 'rgba(0,212,255,0.12)', borderColor: 'rgba(56,189,248,0.4)' }}
            onClick={() => { resetModal(); setModalOpen(true) }}
            disabled={!backendOnline}
            data-testid="open-dataset-upload"
          >
            <UploadCloud size={14} /> Upload CSV Dataset
          </button>
        </div>
      </div>

      {modalOpen && (
        <div className="ds-modal-backdrop" role="dialog" aria-modal="true" aria-label="Upload Network Session CSV">
          <div className="ds-modal">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
              <div>
                <h2 style={{ fontSize: 16, fontWeight: 700, color: '#f8fafc' }}>
                  Analyze Custom Network Session CSV
                </h2>
                <p style={{ fontSize: 12, color: '#94a3b8', marginTop: 2 }}>
                  Runs existing SentinelX ML classifiers, risk scoring &amp; anomaly detectors without retraining.
                </p>
              </div>
              <button type="button" className="close-btn" onClick={() => setModalOpen(false)} aria-label="Close modal">
                <X size={15} />
              </button>
            </div>

            <div className="live-csv-info" style={{ marginBottom: 14 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                <span style={{ fontSize: 12.5, fontWeight: 600, color: '#f1f5f9' }}>
                  Required &amp; Optional CSV Columns (max 5 MB / 10,000 rows)
                </span>
                <button type="button" className="soc-link-btn" onClick={downloadDatasetTemplate}>
                  <Download size={13} /> Download Sample Template
                </button>
              </div>
              <div className="csv-col-chips">
                {REQUIRED_COLS.map((c) => (
                  <span key={c} className="csv-col-chip">{c}</span>
                ))}
                <span className="csv-col-chip optional">session_id (optional)</span>
                <span className="csv-col-chip optional">attack_detected (optional 0/1)</span>
              </div>
            </div>

            <div
              className={`ds-dropzone ${dragOver ? 'drag-over' : ''}`}
              onDragOver={(e) => { e.preventDefault(); setDragOver(true) }}
              onDragLeave={() => setDragOver(false)}
              onDrop={(e) => {
                e.preventDefault()
                setDragOver(false)
                pickFile(e.dataTransfer.files?.[0])
              }}
              onClick={() => fileRef.current?.click()}
            >
              <input
                ref={fileRef}
                type="file"
                accept=".csv,text/csv"
                style={{ display: 'none' }}
                onChange={(e) => pickFile(e.target.files?.[0])}
                data-testid="dynamic-csv-input"
              />
              <UploadCloud size={28} color="#00d4ff" style={{ marginBottom: 8 }} />
              <div style={{ fontSize: 13.5, fontWeight: 600, color: '#f1f5f9' }}>
                Drag &amp; drop your CSV file here, or click to browse
              </div>
              <div style={{ fontSize: 12, color: '#94a3b8', marginTop: 4 }}>
                UTF-8 encoded .csv · Never overwrites the default 9,537-session sample dataset
              </div>
            </div>

            {selectedFile && (
              <div style={{ marginTop: 12, padding: '10px 12px', borderRadius: 8, background: 'rgba(0,212,255,0.08)', border: '1px solid rgba(56,189,248,0.28)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12.5, color: '#e2e8f0' }}>
                  <FileSpreadsheet size={15} color="#00d4ff" />
                  <strong className="mono">{selectedFile.name}</strong>
                  <span style={{ color: '#94a3b8' }}>({(selectedFile.size / 1024).toFixed(1)} KB)</span>
                </span>
                <span className="badge badge-green">Ready</span>
              </div>
            )}

            {error && (
              <div className="live-alert live-alert-error" style={{ marginTop: 12 }}>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <AlertCircle size={15} /> {error}
                </span>
              </div>
            )}

            {doneSummary && (
              <div style={{ marginTop: 12, padding: '12px 14px', borderRadius: 9, background: 'rgba(16,185,129,0.1)', border: '1px solid rgba(16,185,129,0.3)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 700, color: '#34d399', fontSize: 13 }}>
                  <CheckCircle2 size={16} /> Analysis Complete &amp; Dashboard Updated
                </div>
                <div style={{ fontSize: 12, color: '#cbd5e1', marginTop: 6 }}>
                  Processed <strong>{doneSummary.row_count.toLocaleString()}</strong> sessions ·
                  Predicted Attacks: <strong>{doneSummary.predicted_attacks.toLocaleString()}</strong> ·
                  Avg Risk: <strong>{doneSummary.avg_risk_score}/100</strong> ·
                  Consensus Anomalies: <strong>{doneSummary.consensus_anomalies.toLocaleString()}</strong>
                </div>
                {warnings.length > 0 && (
                  <div style={{ fontSize: 11.5, color: '#fbbf24', marginTop: 4 }}>{warnings.join(' ')}</div>
                )}
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 16 }}>
              {doneSummary ? (
                <>
                  <button type="button" className="page-btn" onClick={resetModal}>
                    Upload Another CSV
                  </button>
                  <button type="button" className="live-btn-primary" onClick={() => setModalOpen(false)}>
                    View Dashboard
                  </button>
                </>
              ) : (
                <>
                  <button type="button" className="page-btn" onClick={() => setModalOpen(false)} disabled={uploading}>
                    Cancel
                  </button>
                  <button
                    type="button"
                    className="live-btn-primary"
                    onClick={handleUpload}
                    disabled={!selectedFile || uploading}
                    data-testid="submit-dynamic-csv"
                  >
                    {uploading ? 'Running ML Inference...' : 'Analyze & Load Dataset'}
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  )
}
