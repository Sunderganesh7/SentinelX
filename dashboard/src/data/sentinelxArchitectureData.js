/**
 * Verified architectural, pipeline, engine, and walkthrough data for "How SentinelX Works".
 * All algorithms, weights, models, limits, and filenames reflect actual implemented code.
 */

export const UNDERSTAND_CARDS = [
  {
    id: 'detect',
    title: 'Detect',
    description: 'Identify suspicious network sessions, port scans, brute-force logins, and potential attacks.',
    accent: '#00d4ff',
  },
  {
    id: 'analyze',
    title: 'Analyze',
    description: 'Use four supervised ML classifiers and two unsupervised anomaly detectors to examine activity.',
    accent: '#6366f1',
  },
  {
    id: 'evaluate',
    title: 'Evaluate',
    description: 'Calculate 0–100 composite risk scores, CVSS vulnerability priorities, and overall security posture.',
    accent: '#a855f7',
  },
  {
    id: 'understand',
    title: 'Understand',
    description: 'Present findings through interactive dashboards, correlated alerts, PDF reports, and Gemini AI explanations.',
    accent: '#10b981',
  },
];

export const PIPELINE_STAGES = [
  {
    id: 'stage-1',
    step: 'STAGE 01',
    title: 'Data Collection',
    shortLabel: '4 Input Sources',
    pathType: 'primary',
    description: 'Ingests historical session records, user-uploaded CSV files, individual live session submissions, and local host/auth telemetry.',
    input: 'CSV files (up to 5 MB / 10,000 rows), single-session JSON payloads (POST /api/predict), passive psutil interface/socket metadata, and authorized auth logs.',
    processing: 'Validates encoding, file extensions, path safety, Pydantic numeric/categorical bounds, and per-user SHA-256 X-Client-Token isolation for dynamic CSVs.',
    output: 'Validated session records stored in SQLite (historical_sessions, submitted_sessions, uploaded_dataset_sessions) or local telemetry tables.',
    technologies: ['FastAPI', 'Pydantic v2', 'SQLAlchemy 2.0', 'psutil', 'SQLite WAL'],
    beginnerSummary: 'SentinelX gathers security clues from spreadsheets you upload, individual login/network sessions you test, or live connections on the host machine.',
    technicalDetail: 'src/data_pipeline.py loads 9,537 baseline sessions; backend/services/dataset_service.py validates UTF-8 CSVs against REQUIRED_DYNAMIC_COLUMNS without using attack_detected as an ML input; backend/schemas.py (PredictRequest) validates live submissions.',
  },
  {
    id: 'stage-2',
    step: 'STAGE 02',
    title: 'Data Processing',
    shortLabel: 'Clean & 12 Features',
    pathType: 'primary',
    description: 'Cleans missing values, encodes categorical attributes, and engineers the exact 12 numerical features required by the ML models.',
    input: 'Raw 9-feature session records (packet size, protocol, login attempts, duration, encryption, IP reputation, failed logins, browser, unusual time).',
    processing: 'Fills missing encryption_used with "None", maps ordinal risk encodings (protocol_risk, encryption_risk, browser_risk), and computes 3 behavioral ratios.',
    output: 'A clean 12-column float feature vector (FEATURE_COLUMNS) plus StandardScaler-normalized vectors for Logistic Regression and anomaly detectors.',
    technologies: ['pandas', 'NumPy', 'scikit-learn StandardScaler', 'data_pipeline.py'],
    beginnerSummary: 'Raw network logs are messy. SentinelX fills blanks and converts text like "ICMP" or "No Encryption" into 12 standardized numbers that AI models can read.',
    technicalDetail: 'clean() and engineer_features() in src/data_pipeline.py generate: network_packet_size, login_attempts, session_duration, ip_reputation_score, failed_logins, unusual_time_access, protocol_risk (TCP=1, UDP=2, ICMP=3), encryption_risk (AES=0, DES=1, None=2), browser_risk, login_failure_rate, packets_per_second, and ip_risk_inverted.',
  },
  {
    id: 'stage-3',
    step: 'STAGE 03',
    title: 'Intelligence Engine',
    shortLabel: '4 ML + 2 Anomaly',
    pathType: 'primary',
    description: 'Runs pre-trained supervised classifiers alongside unsupervised anomaly detectors to evaluate both known patterns and statistical outliers.',
    input: 'The 12-feature session vector (for ML classification) and StandardScaler-transformed vector (for anomaly detection).',
    processing: 'Executes RandomForest, XGBoost, LogisticRegression, and Soft Voting Ensemble (.pkl artifacts) plus IsolationForest and novelty=True LOF.',
    output: 'Attack/Normal predictions, calibrated probabilities (0–1) per model, and Isolation Forest + LOF anomaly flags and scores.',
    technologies: ['XGBoost', 'Random Forest', 'Logistic Regression', 'VotingClassifier', 'Isolation Forest', 'LOF'],
    beginnerSummary: 'Classification compares a session against thousands of past attacks to recognize known threats. Anomaly detection looks for weird outliers even if they have never been seen before.',
    technicalDetail: 'MLService.load() in backend/services/ml_service.py loads pre-trained .pkl artifacts from /models (best model: XGBoost, ROC-AUC 0.8765, F1 0.8545) without retraining, and fits IsolationForest (n_estimators=200, contamination=0.10) + LocalOutlierFactor (n_neighbors=20, novelty=True) on historical X.',
  },
  {
    id: 'stage-4',
    step: 'STAGE 04',
    title: 'Threat Detection',
    shortLabel: '3 Detection Layers',
    pathType: 'primary',
    description: 'Combines supervised ML classification, unsupervised consensus anomalies, and rule-based IDS rules across distinct telemetry streams.',
    input: 'ML predictions, anomaly consensus flags, passive socket snapshots, and authorized authentication logs.',
    processing: 'Evaluates ML verdicts on session telemetry while ids_service.py independently checks 10 configurable rules (port scans, brute-force auth logs, floods, risky ports).',
    output: 'Categorized threat verdicts, consensus anomaly alerts, and deduplicated IDS alerts with severity and evidence.',
    technologies: ['MLService.predict()', 'ids_service.py', 'DEFAULT_IDS_RULES', 'InferenceLog'],
    beginnerSummary: 'Instead of relying on a single alarm, SentinelX uses three independent watchdogs: trained ML models, anomaly detectors, and rule-based intrusion checks.',
    technicalDetail: 'Crucially, passive socket telemetry from psutil does NOT feed into the 12-feature ML classifier because sockets lack login_attempts, failed_logins, encryption_used, and ip_reputation_score. IDS rules evaluate socket behavior and POST /api/ids/auth-logs separately.',
  },
  {
    id: 'stage-5',
    step: 'STAGE 05',
    title: 'Risk Evaluation',
    shortLabel: '0–100 Score & Tiers',
    pathType: 'primary',
    description: 'Computes a transparent, deterministic 0–100 composite risk score from six weighted session signals and assigns severity tiers.',
    input: 'Cleaned session attributes plus fixed training-set normalization bounds (login_attempts min=1, max=13).',
    processing: 'Applies exact weights: IP reputation (25%), failed login rate (20%), normalized login attempts (15%), unusual time (15%), encryption weakness (15%), protocol risk (10%).',
    output: 'Numeric risk_score (0–100), risk_tier (Low 0–25, Medium 25–50, High 50–75, Critical 75–100), and per-factor point breakdown.',
    technologies: ['src/risk_scorer.py', 'compute_fixed_risk_score()', 'Weighted Linear Scoring'],
    beginnerSummary: 'Every session gets a clear 0 to 100 risk score—like a credit-risk score for security—so analysts know immediately what is Low, Medium, High, or Critical.',
    technicalDetail: 'MLService.compute_fixed_risk_score() clips each signal to [0, 1], multiplies by WEIGHTS from src/risk_scorer.py, scales to 0–100, and classifies via pd.cut bins [0, 25, 50, 75, 100].',
  },
  {
    id: 'stage-6',
    step: 'STAGE 06',
    title: 'Security Intelligence',
    shortLabel: 'Posture, SOAR & AI',
    pathType: 'primary',
    description: 'Converges ML findings with parallel telemetry paths into unified posture scoring, alert correlation, Gemini AI analysis, and PDF reports.',
    input: 'Session risks, passive network events, IDS alerts, NIST NVD CVEs, VirusTotal/AbuseIPDB lookups, and incident records.',
    processing: 'Deduplicates open risks into a 0–100 Security Posture Score, correlates SecOps alerts, and sends structured <evidence_json> to Gemini AI.',
    output: 'Executive dashboards, correlated SecOps alerts, Incident Response timelines, Gemini AI investigation briefs, and enterprise PDF reports.',
    technologies: ['SecurityPosture', 'SecOps', 'NIST NVD v2', 'VirusTotal & AbuseIPDB', 'Gemini AI', 'fpdf2'],
    beginnerSummary: 'All findings come together in one command center: you get an overall security health score, prioritized alerts, plain-English AI explanations, and downloadable PDF reports.',
    technicalDetail: 'Parallel paths converge here: network_monitor_service.py (psutil sockets), vulnerability_service.py (asset inventory + NVD v2 TTL cache), and threat_intel_service.py (on-demand VT/AbuseIPDB with SSRF guard) feed into security_posture_service.py, secops_service.py, and ai_analyst_service.py.',
  },
];

export const PARALLEL_PATHS = [
  {
    id: 'netmon-path',
    title: 'Passive Network Monitoring Path',
    targetStage: 'STAGE 04 & 06',
    summary: 'psutil captures local interface byte/packet counters and active TCP/UDP/ICMP sockets over WebSocket, triggering 6 rule-based indicators (never passed to ML).',
  },
  {
    id: 'vuln-path',
    title: 'Asset & Vulnerability Path',
    targetStage: 'STAGE 06',
    summary: 'Authorized AssetInventory records are checked against NIST NVD API v2 (cached in SQLite) to score CVSS severity and 0–100 remediation priority.',
  },
  {
    id: 'ti-path',
    title: 'On-Demand Threat Intel Path',
    targetStage: 'STAGE 06',
    summary: 'Public IPs, domains, and file hashes are enriched on demand via VirusTotal v3 & AbuseIPDB v2 with SSRF blocking and SQLite TTL caching.',
  },
];

export const CORE_ENGINES = [
  {
    id: 'ml-engine',
    name: 'Machine Learning Engine',
    shortDesc: 'XGBoost, Random Forest, Logistic Regression & Soft Voting Ensemble on 12 engineered features.',
    badge: 'Supervised ML',
    accent: '#00d4ff',
    details: [
      '4 models trained on 9,537 historical sessions (80/20 stratified split, 5-fold CV).',
      'Best model: XGBoost (ROC-AUC 0.8765, F1 0.8545, Accuracy 88.63%).',
      'Outputs binary predictions (Attack/Normal) and probability scores per model.',
      'Reuses saved .pkl artifacts via MLService without retraining during inference.',
    ],
    sourceRef: 'src/ml_models.py · backend/services/ml_service.py',
  },
  {
    id: 'anomaly-engine',
    name: 'Anomaly Detection',
    shortDesc: 'Isolation Forest + Local Outlier Factor with consensus-based outlier flagging.',
    badge: 'Unsupervised',
    accent: '#a855f7',
    details: [
      'Isolation Forest (200 trees, contamination=0.10) isolates rare points via short tree paths.',
      'Local Outlier Factor (20 neighbors, novelty=True for live scoring) measures local density.',
      'Consensus Anomaly is flagged only when BOTH Isolation Forest and LOF agree.',
      'Detects statistically unusual behavior without relying on attack labels.',
    ],
    sourceRef: 'src/anomaly_detection.py · MLService.detect_anomalies()',
  },
  {
    id: 'risk-engine',
    name: 'Risk Scoring Engine',
    shortDesc: 'Transparent weighted 0–100 composite scoring across 6 behavioral & protocol signals.',
    badge: 'Deterministic',
    accent: '#f97316',
    details: [
      'Combines IP reputation (25%), failed login rate (20%), login attempts (15%), unusual time (15%), encryption (15%), and protocol (10%).',
      'Maps scores into 4 tiers: Low (0–25), Medium (25–50), High (50–75), Critical (75–100).',
      'Live scoring uses fixed training min/max bounds (login_attempts 1–13) for consistency.',
    ],
    sourceRef: 'src/risk_scorer.py · MLService.compute_fixed_risk_score()',
  },
  {
    id: 'ids-engine',
    name: 'Intrusion Detection System',
    shortDesc: '10 configurable rules detecting port scans, auth brute-force, floods & risky ports.',
    badge: 'Rule-Based IDS',
    accent: '#ef4444',
    details: [
      'Detects vertical, horizontal, and sequential port scans from socket telemetry.',
      'Detects brute-force failures from authorized SSH/Windows/app logs (POST /api/ids/auth-logs).',
      'Flags traffic volume spikes, excessive sockets, and high-risk ports (23, 445, 3389, 4444, 31337).',
      'SYN-flood alerts are indicator-based (SYN_RECV count) without raw packet capture.',
    ],
    sourceRef: 'backend/services/ids_service.py',
  },
  {
    id: 'netmon-engine',
    name: 'Network Monitoring',
    shortDesc: 'Passive psutil monitoring of local interface counters and active TCP/UDP sockets.',
    badge: 'Passive Telemetry',
    accent: '#10b981',
    details: [
      'Collects authorized interface bytes/packets in & out plus active socket endpoints.',
      'Classifies traffic direction (incoming, outgoing, local) and streams via WebSocket.',
      'Does NOT inspect raw packet payloads or block network traffic.',
      'Emits rule-based suspicious indicators (kept separate from ML session classification).',
    ],
    sourceRef: 'backend/services/network_monitor_service.py',
  },
  {
    id: 'vuln-engine',
    name: 'Vulnerability Intelligence',
    shortDesc: 'Authorized asset inventory, NIST NVD API v2 CVE lookup & CVSS prioritization.',
    badge: 'Asset & CVE',
    accent: '#6366f1',
    details: [
      'Tracks registered assets and safely inventories local Python runtime packages.',
      'Queries NIST NVD v2 with SQLite TTL caching (nvd_cache) to avoid redundant API calls.',
      'Prioritizes findings (0–100) using CVSS (50 pts), exploit evidence (20), criticality (15), exposure (10), and patch availability (5).',
    ],
    sourceRef: 'backend/services/vulnerability_service.py',
  },
  {
    id: 'ti-engine',
    name: 'Threat Intelligence',
    shortDesc: 'External IOC enrichment via VirusTotal v3 & AbuseIPDB v2 with SSRF protection.',
    badge: 'External IOC',
    accent: '#00d4ff',
    details: [
      'Enriches public IPv4/IPv6 addresses, domain names, and MD5/SHA-1/SHA-256 hashes.',
      'Strictly blocks private/loopback IPs (validate_public_ip) to prevent SSRF.',
      'Persists definitive verdicts in SQLite TTL cache (threat_intel_cache) with sliding-window rate limiting.',
    ],
    sourceRef: 'backend/services/threat_intel_service.py',
  },
  {
    id: 'posture-engine',
    name: 'Security Posture',
    shortDesc: 'Deduplicated risk aggregation, 0–100 posture scoring, snapshots & AI executive summaries.',
    badge: 'Governance',
    accent: '#f59e0b',
    details: [
      'Aggregates open risks across ML, Network, IDS, Incidents, and Vulnerabilities without double-counting.',
      'Computes 0–100 score via capped deductions per severity and exposed vulnerable assets.',
      'Explicitly reports modules lacking telemetry instead of assuming zero risk.',
      'Supports point-in-time SQLite snapshots, Gemini posture briefs, and PDF reports.',
    ],
    sourceRef: 'backend/services/security_posture_service.py',
  },
];

export const WALKTHROUGH_SESSION = {
  session_id: 'SID_DEMO_002 (Illustrative Example)',
  protocol_type: 'ICMP',
  encryption_used: 'None',
  ip_reputation_score: 0.11,
  failed_logins: 6,
  login_attempts: 9,
  unusual_time_access: 1,
  network_packet_size: 1180,
  session_duration: 18.2,
  browser_type: 'Unknown',
};

export const WALKTHROUGH_RISK_BREAKDOWN = [
  { key: 'ip_risk', label: 'IP Reputation Risk', weight: '25%', formula: '(1 - 0.11) × 25', points: 22.25 },
  { key: 'failed_login_rate', label: 'Failed Login Rate', weight: '20%', formula: '(6 / 9) × 20', points: 13.33 },
  { key: 'login_attempts_norm', label: 'Normalized Login Attempts', weight: '15%', formula: '((9 - 1) / (13 - 1)) × 15', points: 10.00 },
  { key: 'unusual_time', label: 'Unusual Time Access', weight: '15%', formula: '1 × 15', points: 15.00 },
  { key: 'encryption_weakness', label: 'Encryption Weakness (None)', weight: '15%', formula: '1.0 × 15', points: 15.00 },
  { key: 'protocol_risk', label: 'Protocol Risk (ICMP)', weight: '10%', formula: '1.0 × 10', points: 10.00 },
];

export const WALKTHROUGH_STEPS = [
  {
    step: 1,
    title: 'Incoming Suspicious Session',
    subtitle: 'Raw telemetry arrives at SentinelX',
    beginnerText: 'A session arrives with several red flags: unencrypted ICMP traffic, an unknown browser, unusual access hours, 6 failed logins out of 9 attempts, and a very low IP trust score (0.11).',
    technicalText: 'Payload enters POST /api/predict (PredictRequest) or CSV upload (_parse_and_validate_csv). Note: attack_detected is never accepted as an ML input feature.',
    ioSummary: [
      { label: 'Protocol / Encryption', value: 'ICMP / None' },
      { label: 'IP Reputation Score', value: '0.11 (high risk)' },
      { label: 'Failed / Total Logins', value: '6 / 9' },
      { label: 'Unusual Time Access', value: '1 (Outside normal hours)' },
    ],
  },
  {
    step: 2,
    title: 'Data Validation & Preprocessing',
    subtitle: 'Schema checks and missing-value cleaning',
    beginnerText: 'SentinelX checks that all numbers are valid (e.g., packet size within 1–65,535 bytes) and ensures missing encryption labels are standardized as "None".',
    technicalText: 'Pydantic enforces bounds on PredictRequest; src/data_pipeline.py clean() standardizes encryption_used.fillna("None") before feature engineering.',
    ioSummary: [
      { label: 'Validation Status', value: 'Passed (9 required fields)' },
      { label: 'Cleaned Encryption', value: '"None"' },
      { label: 'Packet Size / Duration', value: '1180 B / 18.2 s' },
    ],
  },
  {
    step: 3,
    title: '12-Feature Engineering',
    subtitle: 'Converting raw fields into ML-ready signals',
    beginnerText: 'SentinelX translates text categories into numeric risk levels and calculates behavioral ratios like how often logins failed and how fast data moved.',
    technicalText: 'engineer_features() maps protocol_risk=3 (ICMP), encryption_risk=2 (None), browser_risk=2 (Unknown), login_failure_rate=0.6667, packets_per_second=64.84, and ip_risk_inverted=0.89.',
    ioSummary: [
      { label: 'protocol_risk / encryption_risk', value: '3 (ICMP) / 2 (None)' },
      { label: 'login_failure_rate', value: '0.6667 (66.7%)' },
      { label: 'packets_per_second', value: '64.84 B/s' },
      { label: 'ip_risk_inverted', value: '0.89' },
    ],
  },
  {
    step: 4,
    title: 'Machine Learning Classification',
    subtitle: '4 supervised classifiers evaluate the 12 features',
    beginnerText: 'All four trained AI models inspect the 12 numbers and output whether this looks like a normal session or an attack, along with a confidence percentage.',
    technicalText: 'MLService.predict() runs XGBoost, RandomForest, LogisticRegression, and Soft Voting Ensemble on the 12-feature row. (Exact runtime model probabilities depend on live inference execution.)',
    ioSummary: [
      { label: 'Models Executed', value: 'XGBoost, RF, LR, Ensemble' },
      { label: 'Illustrative Verdict', value: 'Illustrative: Flagged as Attack (high failure rate + unencrypted)' },
      { label: 'Audit Trail', value: 'Logged to inference_logs in SQLite' },
    ],
  },
  {
    step: 5,
    title: 'Isolation Forest & LOF Analysis',
    subtitle: 'Unsupervised outlier detection',
    beginnerText: 'Two anomaly detectors check whether this session stands out statistically from normal traffic—even if it does not match a past attack signature.',
    technicalText: 'MLService.detect_anomalies() scales the 12 features via fitted StandardScaler, then scores them with IsolationForest and novelty=True LOF. Consensus triggers only if both return -1.',
    ioSummary: [
      { label: 'Scaler', value: 'Fitted StandardScaler (historical X)' },
      { label: 'Illustrative Anomaly State', value: 'Illustrative: Evaluated for IsoForest + LOF consensus' },
      { label: 'Note', value: 'Passive psutil sockets are NOT sent through this ML/LOF path' },
    ],
  },
  {
    step: 6,
    title: 'Rule-Based Detection (Where Applicable)',
    subtitle: 'Complementary IDS & Threat Intel checks',
    beginnerText: 'If authentication logs or public IPs are also submitted, SentinelX checks deterministic security rules (such as >=5 failed logins in 300s) and external IP reputation.',
    technicalText: 'ids_service.py evaluates brute_force_auth_failures (>=5 failures in 300s) on POST /api/ids/auth-logs, while threat_intel_service.py enriches public IPs via VirusTotal/AbuseIPDB on demand.',
    ioSummary: [
      { label: 'Auth Brute-Force Rule', value: 'Threshold: 5 failures / 300s (6 observed here)' },
      { label: 'Network Socket IDS', value: 'Separate psutil telemetry path (not session ML)' },
    ],
  },
  {
    step: 7,
    title: 'Composite Risk Calculation',
    subtitle: 'Exact 0–100 weighted formula from risk_scorer.py',
    beginnerText: 'SentinelX adds up points from 6 security signals—unencrypted traffic, unusual login time, bad IP reputation, failed logins, login volume, and ICMP protocol—to compute an exact score.',
    technicalText: 'Exact calculation via MLService.compute_fixed_risk_score() using fixed training bounds (login_attempts min=1, max=13): 22.25 + 13.33 + 10.00 + 15.00 + 15.00 + 10.00 = 85.58 / 100.',
    ioSummary: [
      { label: 'Exact Composite Score', value: '85.58 / 100' },
      { label: 'Assigned Risk Tier', value: 'Critical (75–100)' },
      { label: 'Top Contributors', value: 'IP Risk (22.25 pts), Unusual Time (15), No Encryption (15)' },
    ],
  },
  {
    step: 8,
    title: 'Final Result & Explanation',
    subtitle: 'Actionable SOC intelligence & optional AI brief',
    beginnerText: 'The user sees a Critical risk badge, full factor breakdown, SecOps alert/incident escalation options, and an optional Gemini AI analyst explanation summarizing the verified evidence.',
    technicalText: 'Result persists in submitted_sessions + inference_logs, surfaces in Live Threat Detection & Session Inspector, feeds Security Posture, and can be explained by Gemini AI via POST /api/ai/analyze.',
    ioSummary: [
      { label: 'Final Risk Score / Tier', value: '85.58 / 100 — Critical' },
      { label: 'Downstream Modules', value: 'Session Inspector, Security Posture, SecOps, AI Analyst, PDF' },
    ],
  },
];

export const RISK_FACTORS = [
  { label: 'IP Reputation Risk', weight: 25, color: '#00d4ff', formula: '1 - ip_reputation_score' },
  { label: 'Failed Login Rate', weight: 20, color: '#ef4444', formula: 'failed_logins / max(login_attempts, 1)' },
  { label: 'Normalized Login Attempts', weight: 15, color: '#f97316', formula: '(login_attempts - min) / (max - min)' },
  { label: 'Unusual Time Access', weight: 15, color: '#f59e0b', formula: 'Binary flag (0 or 1)' },
  { label: 'Encryption Weakness', weight: 15, color: '#a855f7', formula: 'AES=0.0, DES=0.5, None=1.0' },
  { label: 'Protocol Risk', weight: 10, color: '#6366f1', formula: 'TCP=0.2, UDP=0.6, ICMP=1.0' },
];

export const MEASUREMENT_DISTINCTIONS = [
  {
    title: '1. ML Attack Probability',
    range: '0.00 – 1.00 (0% – 100%)',
    meaning: 'Supervised classifier confidence (XGBoost, RF, LR, Ensemble) that a session resembles labeled historical attacks.',
    accent: '#00d4ff',
  },
  {
    title: '2. Composite Risk Score',
    range: '0 – 100 (Low to Critical)',
    meaning: 'Deterministic weighted sum of 6 session risk signals (IP, failed logins, attempts, time, encryption, protocol).',
    accent: '#f97316',
  },
  {
    title: '3. Anomaly Detection Result',
    range: 'Normal / Anomaly (Consensus)',
    meaning: 'Unsupervised statistical outlier check (Isolation Forest & LOF) measuring how unusual a session is vs. baseline traffic.',
    accent: '#a855f7',
  },
  {
    title: '4. Overall Security Posture Score',
    range: '0 – 100 (Higher = Healthier)',
    meaning: 'Organization-wide health score starting at 100 minus capped deductions for unresolved Critical/High/Medium/Low risks and exposed assets.',
    accent: '#10b981',
  },
];

export const CAPABILITY_MATRIX = {
  fullyImplemented: [
    {
      title: 'Supervised ML Classification',
      detail: '4 trained models (XGBoost, Random Forest, Logistic Regression, Voting Ensemble) running on 12 engineered features.',
    },
    {
      title: 'Composite Risk Scoring',
      detail: 'Deterministic 0–100 weighted scoring and 4-tier classification (Low, Medium, High, Critical).',
    },
    {
      title: 'Isolation Forest & LOF Anomaly Detection',
      detail: 'StandardScaler-normalized outlier detection with consensus anomaly flagging for historical and live sessions.',
    },
    {
      title: 'Dynamic CSV Analysis',
      detail: 'UTF-8 validation, schema checking, vectorized ML + risk + anomaly scoring, and SHA-256 token isolation per user.',
    },
    {
      title: 'NIST NVD Vulnerability Assessment',
      detail: 'Authorized asset inventory, NVD API v2 lookup with SQLite TTL cache, and CVSS-based prioritization.',
    },
    {
      title: 'VirusTotal & AbuseIPDB Integration',
      detail: 'Public IP, domain, and hash enrichment with SSRF protection, rate limiting, and SQLite TTL caching.',
    },
  ],
  withLimitations: [
    {
      title: 'Passive Network Monitoring',
      detail: 'Uses psutil to read interface byte counters and active socket metadata — does NOT capture raw packet payloads or pass sockets through the ML classifier.',
    },
    {
      title: 'Rule-Based IDS',
      detail: 'Evaluates 10 transparent rules over socket telemetry and submitted auth logs; SYN-flood detection is indicator-based (SYN_RECV count) without raw packet capture.',
    },
    {
      title: 'SecOps Automated Workflows',
      detail: 'Automatically correlates alerts, creates incidents, and sends analyst notifications — does NOT automatically block firewall traffic or isolate hosts.',
    },
    {
      title: 'External API Dependencies',
      detail: 'Gemini AI Analyst, VirusTotal, AbuseIPDB, and live NVD lookups require valid API keys/network access; SentinelX never fabricates fallback AI or TI results on failure.',
    },
  ],
};
