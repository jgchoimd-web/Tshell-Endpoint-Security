import type { ConnectionState } from '../types/api'
import { Icon } from './Icon'

interface PageHeaderProps {
  title: string
  description?: string
  connection: ConnectionState
  lastUpdated?: Date | null
  onRefresh: () => void
}

function formatUpdatedAt(value: Date): string {
  return new Intl.DateTimeFormat('ko-KR', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(value)
}

export function PageHeader({
  title,
  description,
  connection,
  lastUpdated,
  onRefresh,
}: PageHeaderProps) {
  return (
    <header className="page-header">
      <div>
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      <div className="page-header__actions">
        {/* Stating when the data was fetched keeps a stale console honest. */}
        {connection === 'connected' && lastUpdated && (
          <span className="page-header__updated">
            <time dateTime={lastUpdated.toISOString()}>{formatUpdatedAt(lastUpdated)}</time> 기준
          </span>
        )}
        <button
          type="button"
          className="refresh-button"
          onClick={onRefresh}
          disabled={connection === 'loading'}
          aria-label="에이전트 데이터 새로고침"
        >
          <Icon name="refresh" size={19} />
          <span>{connection === 'loading' ? '확인 중' : '새로고침'}</span>
        </button>
      </div>
    </header>
  )
}
