export type ConnectionState = 'loading' | 'connected' | 'offline' | 'error'
export type LayerState = boolean | null
export type ProtectionLevel = 'full' | 'degraded' | 'audit_only' | 'offline' | 'unknown'

export interface ProtectionLayerStates {
  fileObservation: LayerState
  staticScanner: LayerState
  quarantine: LayerState
}

export interface AgentStatus {
  connected: boolean
  protected: boolean
  protectionLevel: ProtectionLevel
  enforcementAvailable: boolean | null
  /** Backend-reported observation implementation, such as periodic_snapshot_diff. */
  observationMode: string | null
  /** True while the sensor is running, independent of coverage completeness. */
  watcherActive: boolean | null
  /** True while observed changes are still waiting to be classified. */
  reconciliationPending: boolean | null
  reconciliationRunning: boolean | null
  coverageLosses: number | null
  scopeNotice: string | null
  policyLocked: boolean
  platform: string | null
  version: string | null
  lastUpdatedAt: string | null
  layers: ProtectionLayerStates
}

export type EventSeverity = 'info' | 'success' | 'warning' | 'critical'

/** One explainable reason the engine reached its verdict. */
export interface DetectionSignal {
  code: string
  title: string
  explanation: string
  severity: string
  confidence: number | null
}

/**
 * Evidence the agent already reports for a detection. Presenting it is what
 * separates an explained verdict from an unaccountable one.
 */
export interface DetectionEvidence {
  path: string | null
  verdict: string | null
  sha256: string | null
  sizeBytes: number | null
  entropy: number | null
  /** The engine only inspected a prefix, so absence of a signal proves less. */
  contentTruncated: boolean
  signals: DetectionSignal[]
}

export interface SecurityEvent {
  id: string
  message: string
  occurredAt: string | null
  severity: EventSeverity
  category: string | null
  evidence: DetectionEvidence | null
}

export interface QuarantineItem {
  id: string
  fileName: string
  originalPath: string | null
  detection: string
  quarantinedAt: string | null
}

export interface QuarantineListing {
  items: QuarantineItem[]
  /** Metadata files the agent could not validate. Non-zero means an incomplete view. */
  invalidEntries: number
  truncated: boolean
}

export type ScanKind = 'quick' | 'full'

export interface ScanResponse {
  id: string | null
  status: string
  filesScanned: number | null
  threatsFound: number | null
}

export interface DashboardData {
  status: AgentStatus | null
  events: SecurityEvent[]
  quarantine: QuarantineItem[]
}

export interface DashboardNotice {
  tone: 'warning' | 'error'
  message: string
}
