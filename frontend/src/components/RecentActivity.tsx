import type {
  ConnectionState,
  DetectionEvidence,
  EventSeverity,
  SecurityEvent,
} from '../types/api'
import { Icon, type IconName } from './Icon'

const signalSeverityLabels: Record<string, string> = {
  critical: '치명적',
  high: '높음',
  medium: '보통',
  low: '낮음',
  info: '정보',
}

function formatBytes(value: number): string {
  if (value < 1024) return `${value.toLocaleString('ko-KR')} B`
  const units = ['KiB', 'MiB', 'GiB']
  let size = value / 1024
  let unit = 0
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024
    unit += 1
  }
  return `${size.toFixed(1)} ${units[unit]}`
}

/**
 * The agent already reports why it reached a verdict. Rendering that is what
 * lets an operator judge a detection instead of trusting it blindly.
 */
function DetectionEvidencePanel({ evidence }: { evidence: DetectionEvidence }) {
  const summary =
    evidence.signals.length > 0 ? `탐지 근거 ${evidence.signals.length}건` : '파일 정보'
  return (
    <details className="evidence">
      <summary>{summary}</summary>
      <div className="evidence__body">
        {evidence.path && <p className="evidence__path">{evidence.path}</p>}
        {evidence.signals.length > 0 && (
          <ul className="evidence__signals">
            {evidence.signals.map((signal, index) => (
              <li key={`${signal.code}-${index}`} data-severity={signal.severity}>
                <strong>{signal.title}</strong>
                {signal.explanation && <span>{signal.explanation}</span>}
                <small>
                  {signalSeverityLabels[signal.severity] ?? signal.severity}
                  {signal.confidence !== null &&
                    ` · 신뢰도 ${Math.round(signal.confidence * 100)}%`}
                  {` · ${signal.code}`}
                </small>
              </li>
            ))}
          </ul>
        )}
        <dl className="evidence__meta">
          {evidence.sha256 && (
            <div>
              <dt>SHA-256</dt>
              <dd>{evidence.sha256}</dd>
            </div>
          )}
          {evidence.sizeBytes !== null && (
            <div>
              <dt>크기</dt>
              <dd>{formatBytes(evidence.sizeBytes)}</dd>
            </div>
          )}
          {evidence.entropy !== null && (
            <div>
              <dt>엔트로피</dt>
              <dd>{evidence.entropy.toFixed(2)} bits/byte</dd>
            </div>
          )}
        </dl>
        {evidence.contentTruncated && (
          <p className="evidence__caveat">
            파일이 검사 한도를 넘어 앞부분만 분석했습니다. 신호가 없다고 안전이 보장되지는 않습니다.
          </p>
        )}
      </div>
    </details>
  )
}

interface RecentActivityProps {
  connection: ConnectionState
  events: SecurityEvent[]
  expanded?: boolean
  onViewAll?: () => void
}

function iconForSeverity(severity: EventSeverity): IconName {
  if (severity === 'critical' || severity === 'warning') return 'alert'
  if (severity === 'success') return 'shield'
  return 'activity'
}

function formatTimestamp(value: string | null, expanded: boolean): string {
  if (!value) return '시간 정보 없음'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return new Intl.DateTimeFormat('ko-KR', {
    ...(expanded ? { year: 'numeric', month: '2-digit', day: '2-digit' } : {}),
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(date)
}

export function RecentActivity({
  connection,
  events,
  expanded = false,
  onViewAll,
}: RecentActivityProps) {
  const visibleEvents = expanded ? events : events.slice(0, 5)
  return (
    <section className="activity-panel" aria-labelledby="activity-title">
      <div className="section-heading">
        <h2 id="activity-title">{expanded ? '보안 이벤트' : '최근 활동'}</h2>
        {expanded && <p>에이전트가 보고한 이벤트를 최신 순으로 표시합니다.</p>}
      </div>
      <div className="activity-list" aria-live="polite">
        {visibleEvents.length > 0 ? (
          visibleEvents.map((event) => (
            <article className="activity-row" key={event.id} data-severity={event.severity}>
              <Icon name={iconForSeverity(event.severity)} size={23} />
              <div className="activity-row__copy">
                <span>{event.message}</span>
                {expanded && event.category && <small>{event.category}</small>}
                {event.evidence && <DetectionEvidencePanel evidence={event.evidence} />}
              </div>
              <time dateTime={event.occurredAt ?? undefined}>
                {formatTimestamp(event.occurredAt, expanded)}
              </time>
            </article>
          ))
        ) : (
          <div className="empty-state empty-state--compact">
            <Icon
              name={connection === 'offline' ? 'unplug' : connection === 'error' ? 'alert' : 'activity'}
              size={28}
            />
            <div>
              <strong>
                {connection === 'loading'
                  ? '활동을 불러오는 중입니다'
                  : connection === 'offline'
                    ? '활동을 불러올 수 없습니다'
                    : connection === 'error'
                      ? '활동 응답을 처리할 수 없습니다'
                    : '기록된 활동이 없습니다'}
              </strong>
              <span>
                {connection === 'loading'
                  ? '에이전트의 응답을 기다리고 있습니다.'
                  : connection === 'offline'
                    ? '에이전트 연결을 확인한 뒤 다시 시도하세요.'
                    : connection === 'error'
                      ? '에이전트 응답 오류를 확인한 뒤 다시 시도하세요.'
                    : '에이전트가 보고한 이벤트가 여기에 표시됩니다.'}
              </span>
            </div>
          </div>
        )}
      </div>
      {!expanded && onViewAll && (
        <button type="button" className="panel-link" onClick={onViewAll}>
          전체 이벤트 보기 <Icon name="chevron" size={17} />
        </button>
      )}
    </section>
  )
}
