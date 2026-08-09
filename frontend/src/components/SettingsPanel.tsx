import { useState } from 'react'
import type { AgentStatus, ConnectionState } from '../types/api'
import { Icon } from './Icon'

interface SettingsPanelProps {
  connection: ConnectionState
  status: AgentStatus | null
  onApplyToken: (token: string) => void
}

export function SettingsPanel({ connection, status, onApplyToken }: SettingsPanelProps) {
  const [token, setToken] = useState('')
  const [applied, setApplied] = useState(false)

  function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    onApplyToken(token)
    setToken('')
    setApplied(true)
  }

  return (
    <div className="settings-layout">
      <section className="settings-panel" aria-labelledby="connection-settings-title">
        <div className="section-heading">
          <h2 id="connection-settings-title">에이전트 연결</h2>
          <p>로컬 API가 인증을 요구하는 경우 런타임 토큰을 입력하세요.</p>
        </div>
        <form onSubmit={submit} className="token-form">
          <label htmlFor="api-token">API 토큰</label>
          <div className="token-input">
            <Icon name="lock-shield" size={21} />
            <input
              id="api-token"
              type="password"
              value={token}
              onChange={(event) => {
                setToken(event.target.value)
                setApplied(false)
              }}
              autoComplete="off"
              placeholder="런타임 토큰 입력"
            />
          </div>
          <p className="field-help">
            토큰은 현재 앱 메모리에만 유지되며 localStorage 등 영구 저장소에 저장되지 않습니다.
          </p>
          {applied && (
            <p className="inline-success" role="status">
              <Icon name="check" size={18} /> 토큰을 적용하고 연결을 다시 확인합니다.
            </p>
          )}
          <button type="submit" className="button button--primary" disabled={!token.trim()}>
            토큰 적용
          </button>
        </form>
      </section>

      <section className="agent-details" aria-labelledby="agent-details-title">
        <div className="section-heading">
          <h2 id="agent-details-title">에이전트 정보</h2>
        </div>
        <dl>
          <div>
            <dt>연결 상태</dt>
            <dd data-state={connection}>
              <span className={`status-dot status-dot--${connection}`} />
              {connection === 'connected'
                ? '연결됨'
                : connection === 'loading'
                  ? '확인 중'
                  : connection === 'error'
                    ? '응답 오류'
                    : '연결 안 됨'}
            </dd>
          </div>
          <div>
            <dt>운영체제</dt>
            <dd>{status?.platform ?? '정보 없음'}</dd>
          </div>
          <div>
            <dt>에이전트 버전</dt>
            <dd>{status?.version ?? '정보 없음'}</dd>
          </div>
          <div>
            <dt>보호 모드</dt>
            <dd>
              {status?.protectionLevel === 'full'
                ? '전체 계층 활성(에이전트 보고)'
                : status?.protectionLevel === 'audit_only'
                  ? '감시 전용'
                  : status?.protectionLevel === 'degraded'
                    ? '제한됨'
                    : '정보 없음'}
            </dd>
          </div>
          <div>
            <dt>파일 감시</dt>
            <dd>
              {status?.watcherActive === true
                ? status.reconciliationPending
                  ? '주기적 스냅샷 실행 중 · 재검사 대기'
                  : status.observationMode === 'periodic_snapshot_diff'
                    ? '주기적 스냅샷 실행 중'
                    : '실행 중'
                : status?.watcherActive === false
                  ? '실행되지 않음'
                  : '정보 없음'}
            </dd>
          </div>
          <div>
            <dt>감시 누락 횟수</dt>
            <dd>{status?.coverageLosses?.toLocaleString('ko-KR') ?? '정보 없음'}</dd>
          </div>
          <div>
            <dt>실행 전 차단</dt>
            <dd>
              {status?.enforcementAvailable === true
                ? '지원됨'
                : status?.enforcementAvailable === false
                  ? '지원되지 않음'
                  : '정보 없음'}
            </dd>
          </div>
          <div>
            <dt>마지막 업데이트</dt>
            <dd>{status?.lastUpdatedAt ?? '정보 없음'}</dd>
          </div>
        </dl>
        {status?.scopeNotice && <p className="agent-details__notice">{status.scopeNotice}</p>}
      </section>
    </div>
  )
}
