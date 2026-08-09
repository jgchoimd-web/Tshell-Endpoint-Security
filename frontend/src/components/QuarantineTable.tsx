import type { ConnectionState, QuarantineItem } from '../types/api'
import { Icon } from './Icon'

interface QuarantineTableProps {
  connection: ConnectionState
  items: QuarantineItem[]
  expanded?: boolean
  onManage?: () => void
  onRestore: (item: QuarantineItem) => void
}

function formatTimestamp(value: string | null): string {
  if (!value) return '시간 정보 없음'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return new Intl.DateTimeFormat('ko-KR', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(date)
}

export function QuarantineTable({
  connection,
  items,
  expanded = false,
  onManage,
  onRestore,
}: QuarantineTableProps) {
  const visibleItems = expanded ? items : items.slice(0, 5)
  return (
    <section className="quarantine-panel" aria-labelledby="quarantine-title">
      <div className="section-heading">
        <h2 id="quarantine-title">격리된 위협</h2>
        {expanded && <p>복원하면 파일이 원래 위치로 돌아갑니다. 신뢰할 수 있는 파일만 복원하세요.</p>}
      </div>
      <div className="table-frame">
        <table>
          <thead>
            <tr>
              <th scope="col">파일 이름</th>
              <th scope="col">탐지 항목</th>
              <th scope="col">격리 시간</th>
              <th scope="col">작업</th>
            </tr>
          </thead>
          <tbody>
            {visibleItems.map((item) => (
              <tr key={item.id}>
                <td data-label="파일 이름">
                  <span className="file-cell" title={item.originalPath ?? item.fileName}>
                    <Icon name="file" size={20} />
                    <span>{item.fileName}</span>
                  </span>
                </td>
                <td data-label="탐지 항목">{item.detection}</td>
                <td data-label="격리 시간">
                  <time dateTime={item.quarantinedAt ?? undefined}>
                    {formatTimestamp(item.quarantinedAt)}
                  </time>
                </td>
                <td data-label="작업">
                  <button
                    type="button"
                    className="restore-button"
                    onClick={() => onRestore(item)}
                    aria-label={`${item.fileName} 복원`}
                  >
                    복원
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {visibleItems.length === 0 && (
          <div className="empty-state empty-state--table">
            <Icon
              name={connection === 'offline' ? 'unplug' : connection === 'error' ? 'alert' : 'box'}
              size={30}
            />
            <div>
              <strong>
                {connection === 'loading'
                  ? '격리 목록을 불러오는 중입니다'
                  : connection === 'offline'
                    ? '격리 목록을 불러올 수 없습니다'
                    : connection === 'error'
                      ? '격리 목록 응답을 처리할 수 없습니다'
                    : '격리된 위협이 없습니다'}
              </strong>
              <span>
                {connection === 'loading'
                  ? '에이전트의 응답을 기다리고 있습니다.'
                  : connection === 'offline'
                    ? '에이전트 연결을 확인한 뒤 다시 시도하세요.'
                    : connection === 'error'
                      ? '에이전트 응답 오류를 확인한 뒤 다시 시도하세요.'
                    : '격리된 파일이 생기면 이 목록에 표시됩니다.'}
              </span>
            </div>
          </div>
        )}
      </div>
      {!expanded && onManage && (
        <button type="button" className="panel-link" onClick={onManage}>
          격리 항목 관리 <Icon name="chevron" size={17} />
        </button>
      )}
    </section>
  )
}
