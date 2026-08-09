import type { ConnectionState, EventSeverity, SecurityEvent } from '../types/api'
import { Icon, type IconName } from './Icon'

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
