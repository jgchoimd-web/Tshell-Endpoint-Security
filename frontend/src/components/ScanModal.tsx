import { useCallback, useRef, useState } from 'react'
import { ApiError, api } from '../lib/api'
import type { ScanKind, ScanResponse } from '../types/api'
import { Icon } from './Icon'
import { Modal } from './Modal'

interface ScanModalProps {
  kind: ScanKind
  onClose: () => void
  onCompleted: () => void
  onRequestFailure: (error: unknown) => void
}

type SubmitState = 'editing' | 'running' | 'success' | 'error'

export function ScanModal({
  kind,
  onClose,
  onCompleted,
  onRequestFailure,
}: ScanModalProps) {
  const [path, setPath] = useState('')
  const [state, setState] = useState<SubmitState>('editing')
  const [error, setError] = useState('')
  const [result, setResult] = useState<ScanResponse | null>(null)
  const [autoQuarantine, setAutoQuarantine] = useState(false)
  const controllerRef = useRef<AbortController | null>(null)
  const label = kind === 'quick' ? '빠른 검사' : '전체 검사'
  const resultCompleted = result
    ? ['completed', 'complete', 'finished', 'succeeded'].includes(result.status.toLowerCase())
    : false

  const close = useCallback(() => {
    if (state === 'running') return
    onClose()
  }, [onClose, state])

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!path.trim() || state === 'running') return
    setState('running')
    setError('')
    const controller = new AbortController()
    controllerRef.current = controller
    try {
      const response = await api.startScan(kind, path.trim(), autoQuarantine, controller.signal)
      setResult(response)
      setState('success')
      onCompleted()
    } catch (requestError) {
      if (controller.signal.aborted) return
      setError(
        requestError instanceof ApiError ? requestError.message : '검사 요청을 완료하지 못했습니다.',
      )
      setState('error')
      // A rejected scan is not a lost agent; the caller decides.
      onRequestFailure(requestError)
    } finally {
      controllerRef.current = null
    }
  }

  return (
    <Modal
      title={label}
      description="검사할 폴더 또는 파일의 절대 경로를 입력하세요."
      onClose={close}
      closeDisabled={state === 'running'}
    >
      {state === 'success' ? (
        <div className="result-state" role="status">
          <span className="result-state__icon result-state__icon--success">
            <Icon name="check" size={32} />
          </span>
          <h3>{resultCompleted ? '검사가 완료되었습니다' : '검사 요청이 접수되었습니다'}</h3>
          <p>{path}</p>
          {result && (result.filesScanned !== null || result.threatsFound !== null) && (
            <dl className="result-details">
              {result.filesScanned !== null && (
                <div>
                  <dt>검사한 파일</dt>
                  <dd>{result.filesScanned.toLocaleString('ko-KR')}</dd>
                </div>
              )}
              {result.threatsFound !== null && (
                <div>
                  <dt>탐지</dt>
                  <dd>{result.threatsFound.toLocaleString('ko-KR')}</dd>
                </div>
              )}
            </dl>
          )}
          <button type="button" className="button button--primary" onClick={close} data-autofocus>
            확인
          </button>
        </div>
      ) : (
        <form className="modal-form" onSubmit={submit}>
          <label htmlFor="scan-path">검사 경로</label>
          <div className="path-input">
            <Icon name="folder" size={22} />
            <input
              id="scan-path"
              data-autofocus
              value={path}
              onChange={(event) => setPath(event.target.value)}
              placeholder={kind === 'quick' ? '예: /home/user/Downloads' : '예: C:\\'}
              autoComplete="off"
              spellCheck={false}
              required
              disabled={state === 'running'}
            />
          </div>
          <p className="field-help">
            {kind === 'quick'
              ? '파일 또는 작은 폴더를 지정하면 정책 한도 내에서 재귀 검사합니다.'
              : '드라이브 또는 홈 디렉터리처럼 넓은 경로를 동일한 엔진으로 검사합니다. 오래 걸릴 수 있습니다.'}
          </p>

          <label className="quarantine-option">
            <input
              type="checkbox"
              checked={autoQuarantine}
              onChange={(event) => setAutoQuarantine(event.target.checked)}
              disabled={state === 'running'}
            />
            <span>
              <strong>확정 악성 파일 자동 격리</strong>
              <small>검사 결과가 악성으로 확정된 파일만 가역적 격리 저장소로 이동합니다.</small>
            </span>
          </label>

          {state === 'running' && (
            <div className="request-progress" role="status" aria-live="polite">
              <span className="request-progress__bar" />
              <span>에이전트가 검사 중입니다. 이 창을 닫지 마세요.</span>
            </div>
          )}
          {state === 'error' && (
            <div className="inline-error" role="alert">
              <Icon name="alert" size={19} /> {error}
            </div>
          )}

          <div className="modal-actions">
            <button type="button" className="button button--ghost" onClick={close} disabled={state === 'running'}>
              취소
            </button>
            <button
              type="submit"
              className="button button--primary"
              disabled={!path.trim() || state === 'running'}
            >
              {state === 'running' ? '검사 중…' : `${label} 시작`}
            </button>
          </div>
        </form>
      )}
    </Modal>
  )
}
