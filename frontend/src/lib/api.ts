import type {
  AgentStatus,
  DetectionEvidence,
  DetectionSignal,
  EventSeverity,
  QuarantineItem,
  QuarantineListing,
  ProtectionLevel,
  ScanKind,
  ScanResponse,
  SecurityEvent,
} from '../types/api'

const JSON_HEADERS = {
  Accept: 'application/json',
  'Content-Type': 'application/json',
}

let runtimeApiToken = ''

declare global {
  interface Window {
    /**
     * Set by the native desktop host before the page loads. Delivering the
     * token this way keeps it out of the URL, and therefore out of browser
     * history and session restore files.
     */
    __TSHELL_TOKEN__?: string
  }
}

function nativeHostToken(): string {
  if (typeof window === 'undefined') return ''
  const injected = window.__TSHELL_TOKEN__
  return typeof injected === 'string' ? injected.trim() : ''
}

function authHeaders(): Record<string, string> {
  const developmentToken = import.meta.env.DEV ? import.meta.env.VITE_TSHELL_API_TOKEN || '' : ''
  const token = runtimeApiToken || nativeHostToken() || developmentToken
  return token ? { Authorization: `Bearer ${token}` } : {}
}

export function consumeTokenFromLocation(): void {
  if (typeof window === 'undefined' || !window.location.hash) return
  const params = new URLSearchParams(window.location.hash.slice(1))
  const token = params.get('token')
  if (!token) return
  runtimeApiToken = token.trim()
  params.delete('token')
  const remainingHash = params.toString()
  const cleanUrl = `${window.location.pathname}${window.location.search}${remainingHash ? `#${remainingHash}` : ''}`
  window.history.replaceState(window.history.state, '', cleanUrl)
}

export class ApiError extends Error {
  readonly status: number | null

  constructor(message: string, status: number | null = null) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }

  /**
   * Only a transport failure means the agent is unreachable. A rejected
   * request still proves the agent is answering, so the dashboard must not
   * report the endpoint as offline because a scan path was invalid.
   */
  get isConnectionFailure(): boolean {
    return this.status === null
  }
}

const MAX_SERVER_MESSAGE_LENGTH = 300

const statusPrefixes: Record<number, string> = {
  400: '요청이 올바르지 않습니다',
  401: '인증에 실패했습니다. 설정에서 API 토큰을 확인하세요',
  404: '대상을 찾을 수 없습니다',
  409: '현재 상태에서는 처리할 수 없습니다',
  422: '요청 값이 정책에 맞지 않습니다',
  429: '에이전트가 이미 검사 중입니다. 잠시 후 다시 시도하세요',
  500: '에이전트 내부 오류가 발생했습니다',
}

async function readErrorMessage(response: Response): Promise<string> {
  const prefix = statusPrefixes[response.status] ?? '에이전트 요청이 실패했습니다'
  let detail: string | null = null
  try {
    const body: unknown = await response.json()
    const value = asRecord(body).error
    if (typeof value === 'string' && value.trim()) {
      detail = value.trim().slice(0, MAX_SERVER_MESSAGE_LENGTH)
    }
  } catch {
    // A non-JSON error body is expected for some transport-level failures.
  }
  return detail ? `${prefix}: ${detail} (${response.status})` : `${prefix}. (${response.status})`
}

async function request(path: string, init?: RequestInit): Promise<unknown> {
  let response: Response
  try {
    response = await fetch(path, {
      ...init,
      headers: { ...JSON_HEADERS, ...authHeaders(), ...init?.headers },
    })
  } catch {
    throw new ApiError('에이전트에 연결할 수 없습니다.')
  }

  if (!response.ok) {
    throw new ApiError(await readErrorMessage(response), response.status)
  }

  if (response.status === 204) return null
  const contentType = response.headers.get('content-type') ?? ''
  if (!contentType.includes('application/json')) return null
  try {
    return await response.json()
  } catch {
    throw new ApiError('에이전트 응답을 읽을 수 없습니다.', response.status)
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {}
}

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.trim() ? value : null
}

function asNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function firstString(source: Record<string, unknown>, keys: string[]): string | null {
  for (const key of keys) {
    const value = asString(source[key])
    if (value) return value
  }
  return null
}

function firstBoolean(source: Record<string, unknown>, keys: string[]): boolean | null {
  for (const key of keys) {
    if (typeof source[key] === 'boolean') return source[key]
  }
  return null
}

function firstNumber(source: Record<string, unknown>, keys: string[]): number | null {
  for (const key of keys) {
    const value = asNumber(source[key])
    if (value !== null) return value
  }
  return null
}

function unwrap(payload: unknown, key: string): unknown {
  const source = asRecord(payload)
  return key in source ? source[key] : payload
}

function collection(payload: unknown, keys: string[]): unknown[] {
  if (Array.isArray(payload)) return payload
  const source = asRecord(payload)
  for (const key of keys) {
    if (Array.isArray(source[key])) return source[key]
  }
  return []
}

function layerValue(source: Record<string, unknown>, keys: string[]): boolean | null {
  const direct = firstBoolean(source, keys)
  if (direct !== null) return direct
  for (const key of keys) {
    const nested = asRecord(source[key])
    const enabled = firstBoolean(nested, ['enabled', 'active', 'healthy'])
    if (enabled !== null) return enabled
  }
  return null
}

function normalizeProtectionLevel(value: unknown): ProtectionLevel {
  if (typeof value !== 'string') return 'unknown'
  const normalized = value.toLowerCase()
  if (normalized === 'full') return 'full'
  if (normalized === 'degraded') return 'degraded'
  if (normalized === 'audit_only' || normalized === 'audit-only' || normalized === 'audit') {
    return 'audit_only'
  }
  if (normalized === 'offline') return 'offline'
  return 'unknown'
}

function normalizeStatus(payload: unknown): AgentStatus {
  const root = asRecord(payload)
  const source = isRecord(root.status) ? root.status : root
  const statusKeys = [
    'connected',
    'agent_connected',
    'online',
    'protected',
    'healthy',
    'protection_enabled',
    'realtime_protection',
    'protection_level',
    'enforcement_available',
    'layers',
    'protection_layers',
    'platform',
    'os',
    'operating_system',
    'version',
    'agent_version',
  ]
  if (!statusKeys.some((key) => key in source)) {
    // The HTTP exchange succeeded, so an invalid schema is a response error,
    // not evidence that the local agent is unreachable.
    throw new ApiError('에이전트 상태 응답에 필요한 정보가 없습니다.', 200)
  }
  const layers = asRecord(source.layers ?? source.protection_layers)
  const connected = firstBoolean(source, ['connected', 'agent_connected', 'online']) ?? true
  const fileObservation = layerValue(layers, [
    'periodic_file_observation',
    'real_time_file_observation',
    'file_observation',
    'filesystem',
    'file_system',
    'file_system_monitoring',
    'realtime',
  ])
  const staticScanner = layerValue(layers, [
    'on_demand_static_scanner',
    'static_scanner',
    'behavior',
    'behaviour',
    'behavioral',
    'behavior_defense',
  ])
  const quarantine = layerValue(layers, [
    'reversible_quarantine',
    'quarantine',
    'ransomware',
    'ransomware_guard',
  ])
  const explicitProtected = firstBoolean(source, [
    'protected',
    'healthy',
    'protection_enabled',
    'realtime_protection',
  ])
  const knownLayers = [fileObservation, staticScanner, quarantine].filter(
    (value): value is boolean => value !== null,
  )
  const protectionLevel = normalizeProtectionLevel(source.protection_level)

  return {
    connected: connected && protectionLevel !== 'offline',
    protected:
      protectionLevel === 'full' ||
      protectionLevel === 'audit_only' ||
      (explicitProtected ?? (knownLayers.length > 0 && knownLayers.every((value) => value))),
    protectionLevel,
    enforcementAvailable: firstBoolean(source, ['enforcement_available', 'can_enforce']),
    observationMode: firstString(source, ['observation_mode']),
    watcherActive: firstBoolean(source, ['watcher_active']),
    reconciliationPending: firstBoolean(source, ['reconciliation_pending']),
    reconciliationRunning: firstBoolean(source, ['reconciliation_running']),
    coverageLosses: firstNumber(source, ['coverage_losses']),
    scopeNotice: firstString(source, ['scope_notice']),
    policyLocked:
      firstBoolean(source, ['policy_locked', 'managed', 'centrally_managed']) ?? true,
    platform: firstString(source, ['platform', 'os', 'operating_system']),
    version: firstString(source, ['version', 'agent_version']),
    lastUpdatedAt: firstString(source, [
      'last_updated_at',
      'updated_at',
      'policy_updated_at',
      'last_update',
    ]),
    layers: { fileObservation, staticScanner, quarantine },
  }
}

function normalizeSeverity(value: unknown): EventSeverity {
  const severity = typeof value === 'string' ? value.toLowerCase() : ''
  if (['critical', 'high', 'error', 'danger', 'malware', 'malicious'].includes(severity)) {
    return 'critical'
  }
  if (['medium', 'warning', 'warn', 'suspicious'].includes(severity)) return 'warning'
  if (['success', 'healthy', 'protected'].includes(severity)) return 'success'
  return 'info'
}

/** Bound what a single event can render, so a noisy result cannot flood the UI. */
const MAX_SIGNALS_SHOWN = 8

function normalizeSignals(value: unknown): DetectionSignal[] {
  if (!Array.isArray(value)) return []
  return value.slice(0, MAX_SIGNALS_SHOWN).flatMap((item) => {
    const source = asRecord(item)
    const title = firstString(source, ['title'])
    const code = firstString(source, ['code'])
    if (!title && !code) return []
    return [
      {
        code: code ?? 'unknown',
        title: title ?? code ?? '',
        explanation: firstString(source, ['explanation']) ?? '',
        severity: firstString(source, ['severity']) ?? 'info',
        confidence: asNumber(source.confidence),
      },
    ]
  })
}

function normalizeEvidence(result: Record<string, unknown>): DetectionEvidence | null {
  const signals = normalizeSignals(result.signals)
  const sha256 = firstString(result, ['sha256'])
  if (signals.length === 0 && !sha256) return null
  return {
    path: firstString(result, ['path', 'file_path']),
    verdict: firstString(result, ['verdict']),
    sha256,
    sizeBytes: firstNumber(result, ['size_bytes']),
    entropy: asNumber(result.content_entropy),
    contentTruncated: firstBoolean(result, ['content_inspection_truncated']) ?? false,
    signals,
  }
}

function normalizeEvents(payload: unknown): SecurityEvent[] {
  return collection(payload, ['events', 'items', 'data']).flatMap((item, index) => {
    const source = asRecord(item)
    const details = asRecord(source.details)
    const type =
      (firstString(details, ['type', 'event_type', 'kind']) ??
        firstString(source, ['type', 'event_type', 'kind']))?.toLowerCase() ?? null
    const directMessage = firstString(source, ['message', 'description', 'summary'])
    const result = asRecord(details.result ?? source.result)
    const entry = asRecord(details.entry ?? source.entry)
    const resultPath = firstString(result, ['path', 'file_path'])
    const entryPath = firstString(entry, ['original_path', 'path'])
    const path =
      firstString(details, ['path', 'root']) ??
      firstString(source, ['path', 'root']) ??
      resultPath ??
      entryPath
    const displayPath = fileNameFromPath(path) ?? path
    let message: string | null = null
    if (type === 'scan_completed') {
      const files = firstNumber(details, ['scanned_files']) ?? firstNumber(source, ['scanned_files'])
      const detections = firstNumber(details, ['detections']) ?? firstNumber(source, ['detections'])
      message = `검사 완료${files !== null ? ` · ${files.toLocaleString('ko-KR')}개 파일` : ''}${detections !== null ? ` · 탐지 ${detections.toLocaleString('ko-KR')}건` : ''}`
    } else if (type === 'detection') {
      const verdict = firstString(result, ['verdict'])
      const prefix = verdict === 'malicious' ? '악성 파일 탐지' : '의심 파일 탐지'
      message = `${prefix}${displayPath ? `: ${displayPath}` : ''}`
    } else if (type === 'quarantined') {
      message = `파일 격리${displayPath ? `: ${displayPath}` : ''}`
    } else if (type === 'quarantine_failed') {
      message = `격리 실패${displayPath ? `: ${displayPath}` : ''}`
    } else if (type === 'restored') {
      message = `격리 파일 복원${displayPath ? `: ${displayPath}` : ''}`
    } else if (type === 'file_changed') {
      const operation = firstString(details, ['operation']) ?? firstString(source, ['operation'])
      message = `파일 변경${operation ? `(${operation})` : ''}${displayPath ? `: ${displayPath}` : ''}`
    } else if (type === 'ransomware_burst') {
      const files =
        firstNumber(details, ['distinct_files']) ?? firstNumber(source, ['distinct_files'])
      message = `랜섬웨어 의심 대량 변경${files !== null ? ` · ${files.toLocaleString('ko-KR')}개 파일` : ''}`
    } else if (type === 'watcher_started') {
      message = '파일 감시 시작'
    } else if (type === 'watcher_degraded') {
      const error = firstString(details, ['error']) ?? firstString(source, ['error'])
      message = `파일 감시 제한${error ? `: ${error}` : ''}`
    } else if (type === 'watcher_stopped') {
      message = '파일 감시 중지'
    } else if (type === 'reconciliation_started') {
      const roots = firstNumber(details, ['roots']) ?? firstNumber(source, ['roots'])
      message = `재검사 시작${roots !== null ? ` · 감시 경로 ${roots.toLocaleString('ko-KR')}곳` : ''}`
    } else if (type === 'reconciliation_completed') {
      const files = firstNumber(details, ['scanned_files']) ?? firstNumber(source, ['scanned_files'])
      const detections = firstNumber(details, ['detections']) ?? firstNumber(source, ['detections'])
      const restored =
        firstBoolean(details, ['coverage_restored']) ?? firstBoolean(source, ['coverage_restored'])
      message = `재검사 완료${files !== null ? ` · ${files.toLocaleString('ko-KR')}개 파일` : ''}${
        detections !== null ? ` · 탐지 ${detections.toLocaleString('ko-KR')}건` : ''
      }${restored === false ? ' · 감시 범위 여전히 불완전' : ''}`
    } else if (type === 'notice') {
      message = firstString(details, ['message']) ?? directMessage
    } else {
      message = directMessage
    }
    if (!message) return []
    let severitySource =
      source.severity ??
      source.level ??
      details.severity ??
      details.level ??
      result.severity ??
      result.verdict ??
      type
    if (type === 'quarantine_failed' || type === 'watcher_degraded') severitySource = 'warning'
    if (type === 'watcher_started') severitySource = 'success'
    if (type === 'scan_completed') {
      const truncated =
        firstBoolean(details, ['truncated']) ?? firstBoolean(source, ['truncated']) ?? false
      if (truncated) severitySource = 'warning'
    }
    if (type === 'reconciliation_started') severitySource = 'info'
    if (type === 'reconciliation_completed') {
      const restored =
        firstBoolean(details, ['coverage_restored']) ?? firstBoolean(source, ['coverage_restored'])
      severitySource = restored === false ? 'warning' : 'success'
    }
    return [
      {
        id: firstString(source, ['id', 'event_id']) ?? `event-${index}`,
        message,
        occurredAt: firstString(source, [
          'occurred_at',
          'timestamp',
          'created_at',
          'time',
        ]),
        severity: normalizeSeverity(severitySource),
        category: firstString(source, ['category', 'type', 'kind', 'event_type']),
        evidence: type === 'detection' ? normalizeEvidence(result) : null,
      },
    ]
  })
}

function fileNameFromPath(path: string | null): string | null {
  if (!path) return null
  return path.split(/[\\/]/).filter(Boolean).at(-1) ?? null
}

function detectionLabel(source: Record<string, unknown>): string {
  const direct = firstString(source, ['detection', 'threat_name', 'malware_name', 'reason'])
  if (direct) return direct
  const summary = asString(source.detection_summary)
  if (!summary) return '탐지 정보 없음'
  try {
    const signals = JSON.parse(summary)
    if (Array.isArray(signals)) {
      const titles = signals
        .map((signal) => firstString(asRecord(signal), ['title', 'code']))
        .filter((value): value is string => Boolean(value))
      if (titles.length > 0) return `${titles[0]}${titles.length > 1 ? ` 외 ${titles.length - 1}건` : ''}`
    }
  } catch {
    // A non-JSON summary is already suitable for display.
  }
  return summary
}

function normalizeQuarantineListing(payload: unknown): QuarantineListing {
  const source = asRecord(payload)
  return {
    items: normalizeQuarantine(payload),
    invalidEntries: firstNumber(source, ['invalid_entries']) ?? 0,
    truncated: firstBoolean(source, ['truncated']) ?? false,
  }
}

function normalizeQuarantine(payload: unknown): QuarantineItem[] {
  return collection(payload, ['entries', 'quarantine', 'items', 'data']).flatMap((item) => {
    const source = asRecord(item)
    const state = firstString(source, ['state', 'status'])?.toLowerCase()
    if (state === 'restored' || state === 'deleted' || state === 'purged') return []
    const originalPath = firstString(source, ['original_path', 'path', 'file_path'])
    const fileName =
      firstString(source, ['file_name', 'filename', 'name']) ?? fileNameFromPath(originalPath)
    const id = firstString(source, ['id', 'quarantine_id'])
    if (!fileName || !id) return []
    return [
      {
        id,
        fileName,
        originalPath,
        detection: detectionLabel(source),
        quarantinedAt: firstString(source, [
          'quarantined_at',
          'detected_at',
          'created_at',
          'timestamp',
        ]),
      },
    ]
  })
}

function normalizeScanResponse(payload: unknown): ScanResponse {
  const root = asRecord(payload)
  const scan = asRecord(unwrap(payload, 'scan'))
  const results = Array.isArray(scan.results) ? scan.results : []
  const derivedThreats = results.filter((result) => {
    const verdict = firstString(asRecord(result), ['verdict'])
    return verdict === 'suspicious' || verdict === 'malicious'
  }).length
  return {
    id: firstString(root, ['id', 'scan_id']) ?? firstString(scan, ['id', 'scan_id']),
    status:
      firstString(root, ['status', 'state']) ??
      firstString(scan, ['status', 'state']) ??
      (firstString(scan, ['finished_at']) ? 'completed' : 'accepted'),
    filesScanned:
      firstNumber(root, ['files_scanned', 'scanned_files']) ??
      firstNumber(scan, ['files_scanned', 'scanned_files']),
    threatsFound:
      firstNumber(root, ['threats_found', 'detections']) ??
      firstNumber(scan, ['threats_found', 'detections']) ??
      (Array.isArray(scan.results) ? derivedThreats : null),
  }
}

export const api = {
  setRuntimeToken(token: string): void {
    runtimeApiToken = token.trim()
  },

  async getStatus(): Promise<AgentStatus> {
    return normalizeStatus(await request('/api/status'))
  },

  async getEvents(): Promise<SecurityEvent[]> {
    return normalizeEvents(await request('/api/events'))
  },

  async getQuarantine(): Promise<QuarantineListing> {
    return normalizeQuarantineListing(await request('/api/quarantine'))
  },

  async startScan(
    _kind: ScanKind,
    path: string,
    quarantine: boolean,
    signal?: AbortSignal,
  ): Promise<ScanResponse> {
    return normalizeScanResponse(
      await request('/api/scans', {
        method: 'POST',
        body: JSON.stringify({ path, quarantine }),
        signal,
      }),
    )
  },

  async restoreQuarantine(id: string): Promise<void> {
    await request(`/api/quarantine/${encodeURIComponent(id)}/restore`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
  },
}
