import type { AgentStatus, ConnectionState, ScanKind } from '../types/api'
import { Icon } from './Icon'

interface ScanWorkspaceProps {
  connection: ConnectionState
  status: AgentStatus | null
  onScan: (kind: ScanKind) => void
}

export function ScanWorkspace({ connection, status, onScan }: ScanWorkspaceProps) {
  const unavailable = connection !== 'connected'
  const readinessTitle =
    connection === 'loading'
      ? '에이전트 확인 중'
      : connection === 'offline'
        ? '에이전트 연결 안 됨'
        : connection === 'error'
          ? '에이전트 응답 오류'
          : status?.protectionLevel === 'degraded'
            ? '검사 가능 · 감시 범위 제한됨'
            : '검사 준비됨'
  const readinessDetail =
    connection === 'loading'
      ? '에이전트의 응답을 기다리는 동안 검사를 시작할 수 없습니다.'
      : connection === 'offline'
        ? '에이전트가 연결되어야 검사를 시작할 수 있습니다.'
        : connection === 'error'
          ? '에이전트 응답 오류를 해결한 뒤 다시 시도하세요.'
          : status?.protectionLevel === 'degraded'
            ? '온디맨드 검사는 정상 동작하지만 주기적 파일 감시 범위가 불완전합니다.'
            : '검사는 로컬 Tshell 에이전트에서 실행됩니다.'
  return (
    <section className="scan-workspace" aria-labelledby="scan-options-title">
      <div className="section-heading">
        <h2 id="scan-options-title">검사 방식 선택</h2>
        <p>검사 범위에 맞는 방식을 선택한 뒤 대상 경로를 지정하세요.</p>
      </div>
      <div className="scan-options">
        <button type="button" onClick={() => onScan('quick')} disabled={unavailable}>
          <span className="scan-option__icon">
            <Icon name="search" size={31} />
          </span>
          <strong>빠른 검사</strong>
          <span>파일 또는 작은 폴더를 지정하면 정책 한도 내에서 재귀 검사합니다.</span>
          <em>
            경로 선택 <Icon name="chevron" size={18} />
          </em>
        </button>
        <button type="button" onClick={() => onScan('full')} disabled={unavailable}>
          <span className="scan-option__icon">
            <Icon name="activity" size={31} />
          </span>
          <strong>전체 검사</strong>
          <span>드라이브나 홈처럼 넓은 경로를 동일한 엔진으로 검사합니다.</span>
          <em>
            경로 선택 <Icon name="chevron" size={18} />
          </em>
        </button>
      </div>
      <div className="scan-readiness">
        <Icon
          name={
            connection === 'connected' && status?.protectionLevel !== 'degraded' ? 'shield' : 'alert'
          }
          size={24}
        />
        <div>
          <strong>{readinessTitle}</strong>
          <span>{readinessDetail}</span>
        </div>
      </div>
    </section>
  )
}
