import type { AgentStatus, ConnectionState, ScanKind } from '../types/api'
import { Icon } from './Icon'
import { TurtleShell } from './TurtleShell'

interface ProtectionStatusProps {
  connection: ConnectionState
  status: AgentStatus | null
  onScan: (kind: ScanKind) => void
}

export function ProtectionStatus({ connection, status, onScan }: ProtectionStatusProps) {
  const usesPeriodicObservation = status?.observationMode === 'periodic_snapshot_diff'
  const visualState =
    connection === 'loading'
      ? 'loading'
      : connection === 'offline'
        ? 'offline'
        : status?.protectionLevel === 'full'
          ? 'healthy'
          : status?.protectionLevel === 'audit_only'
            ? 'audit'
            : 'attention'
  const headline =
    connection === 'loading'
      ? '보호 상태 확인 중'
      : connection === 'offline'
        ? '에이전트 연결 안 됨'
        : connection === 'error'
          ? '보호 상태를 불러올 수 없음'
        : status?.protectionLevel === 'full'
          ? '에이전트가 전체 보호 계층을 보고했습니다'
          : status?.protectionLevel === 'audit_only'
            ? usesPeriodicObservation
              ? '주기적 파일 탐지가 작동 중입니다'
              : '파일 탐지가 작동 중입니다'
            : status?.protectionLevel === 'degraded'
              ? '보호 범위를 확인하세요'
              : '보호 상태를 확인하세요'
  const detail =
    connection === 'loading'
      ? '로컬 보안 에이전트의 응답을 기다리고 있습니다.'
      : connection === 'offline'
        ? '보호 상태와 위협 기록을 가져올 수 없습니다.'
        : connection === 'error'
          ? '에이전트가 응답했지만 상태 데이터를 처리하지 못했습니다.'
        : status?.protectionLevel === 'full'
          ? '현재 보고된 계층이 활성 상태입니다. 모든 악성코드 차단을 보장하지는 않습니다.'
          : status?.protectionLevel === 'audit_only'
            ? usesPeriodicObservation
              ? 'Tshell 자체 스냅샷 감시 모드 · 실행 전 차단은 지원되지 않습니다.'
              : '사용자 공간 감시 모드 · 실행 전 차단은 지원되지 않습니다.'
            : status?.protectionLevel === 'degraded'
              ? '일부 보호 기능이 제한되어 있습니다. 보호 계층 상태를 확인하세요.'
              : '에이전트가 보호 수준을 보고하지 않았습니다.'

  return (
    <section className="protection-status" aria-labelledby="protection-title">
      <TurtleShell state={visualState} />
      <div className="protection-status__copy">
        <h2 id="protection-title" data-state={visualState}>
          {headline}
        </h2>
        <p>{detail}</p>
        <div className="scan-actions" aria-label="검사 작업">
          <button
            className="button button--primary"
            type="button"
            onClick={() => onScan('quick')}
            disabled={connection !== 'connected'}
          >
            <Icon name="search" size={23} />
            빠른 검사
          </button>
          <button
            className="button button--secondary"
            type="button"
            onClick={() => onScan('full')}
            disabled={connection !== 'connected'}
          >
            <Icon name="activity" size={23} />
            전체 검사
          </button>
        </div>
      </div>
    </section>
  )
}
