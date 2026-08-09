import { useCallback, useState } from 'react'
import { ApiError, api } from '../lib/api'
import type { QuarantineItem } from '../types/api'
import { Icon } from './Icon'
import { Modal } from './Modal'

interface RestoreModalProps {
  item: QuarantineItem
  onClose: () => void
  onRestored: (id: string) => void
  onRequestFailure: (error: unknown) => void
}

type RestoreState = 'confirm' | 'running' | 'success' | 'error'

export function RestoreModal({
  item,
  onClose,
  onRestored,
  onRequestFailure,
}: RestoreModalProps) {
  const [state, setState] = useState<RestoreState>('confirm')
  const [error, setError] = useState('')

  const close = useCallback(() => {
    if (state === 'running') return
    onClose()
  }, [onClose, state])

  async function restore() {
    setState('running')
    setError('')
    try {
      await api.restoreQuarantine(item.id)
      setState('success')
      onRestored(item.id)
    } catch (requestError) {
      setError(
        requestError instanceof ApiError ? requestError.message : '파일을 복원하지 못했습니다.',
      )
      setState('error')
      // A refused restore (for example, the original path exists again) leaves
      // the agent perfectly reachable.
      onRequestFailure(requestError)
    }
  }

  return (
    <Modal
      title="격리 항목 복원"
      description="신뢰할 수 있는 파일인지 확인한 뒤 복원하세요."
      onClose={close}
      closeDisabled={state === 'running'}
      size="compact"
    >
      {state === 'success' ? (
        <div className="result-state" role="status">
          <span className="result-state__icon result-state__icon--success">
            <Icon name="check" size={32} />
          </span>
          <h3>복원되었습니다</h3>
          <p>{item.fileName}</p>
          <button type="button" className="button button--primary" onClick={close} data-autofocus>
            확인
          </button>
        </div>
      ) : (
        <div className="restore-confirmation">
          <dl>
            <div>
              <dt>파일</dt>
              <dd>{item.fileName}</dd>
            </div>
            <div>
              <dt>탐지</dt>
              <dd>{item.detection}</dd>
            </div>
            {item.originalPath && (
              <div>
                <dt>원래 위치</dt>
                <dd>{item.originalPath}</dd>
              </div>
            )}
          </dl>
          <div className="warning-callout">
            <Icon name="alert" size={21} />
            <span>복원된 파일은 다시 실행될 수 있습니다.</span>
          </div>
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
              type="button"
              className="button button--danger"
              onClick={restore}
              disabled={state === 'running'}
              data-autofocus
            >
              {state === 'running' ? '복원 중…' : '파일 복원'}
            </button>
          </div>
        </div>
      )}
    </Modal>
  )
}
