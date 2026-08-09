import type { AgentStatus, ConnectionState, LayerState } from '../types/api'
import { Icon, type IconName } from './Icon'

interface ProtectionLayersProps {
  connection: ConnectionState
  status: AgentStatus | null
  expanded?: boolean
  onPolicyLocked: () => void
}

interface LayerDefinition {
  key: 'fileObservation' | 'staticScanner' | 'quarantine'
  label: string
  detail: string
  icon: IconName
}

const layers: LayerDefinition[] = [
  {
    key: 'fileObservation',
    label: '파일 시스템 감시',
    detail: '파일 생성과 변경을 실시간으로 검사합니다.',
    icon: 'folder',
  },
  {
    key: 'staticScanner',
    label: '정적 악성코드 검사',
    detail: '시그니처와 휴리스틱으로 파일 내용을 검사합니다.',
    icon: 'plus-shield',
  },
  {
    key: 'quarantine',
    label: '가역적 격리',
    detail: '탐지 파일을 실행할 수 없게 보관하고 안전하게 복원합니다.',
    icon: 'lock-shield',
  },
]

function stateLabel(value: LayerState, connection: ConnectionState): string {
  if (connection !== 'connected' || value === null) return '상태 알 수 없음'
  return value ? '활성' : '비활성'
}

export function ProtectionLayers({
  connection,
  status,
  expanded = false,
  onPolicyLocked,
}: ProtectionLayersProps) {
  const usesPeriodicObservation = status?.observationMode === 'periodic_snapshot_diff'
  return (
    <section className="protection-layers" aria-labelledby="layers-title">
      <div className="section-heading section-heading--inline">
        <div>
          <h2 id="layers-title">보호 계층</h2>
          {expanded && <p>각 보호 계층은 중앙 보안 정책에 따라 관리됩니다.</p>}
        </div>
        <span className="managed-label">
          <Icon name="lock-shield" size={15} /> 중앙 정책
        </span>
      </div>
      <div className="layer-list">
        {layers.map((layer) => {
          const label =
            layer.key === 'fileObservation' && usesPeriodicObservation
              ? '주기적 파일 감시'
              : layer.label
          const detail =
            layer.key === 'fileObservation' && usesPeriodicObservation
              ? '제한된 파일 스냅샷을 비교하고 변경된 파일을 검사합니다.'
              : layer.detail
          const value = status?.layers[layer.key] ?? null
          const state = stateLabel(value, connection)
          const active = connection === 'connected' && value === true
          return (
            <div className="layer-row" key={layer.key}>
              <div className="layer-row__icon">
                <Icon name={layer.icon} size={27} />
              </div>
              <div className="layer-row__copy">
                <strong>{label}</strong>
                {expanded && <span>{detail}</span>}
              </div>
              <span className="layer-state" data-active={active}>
                <span /> {state}
              </span>
              <button
                type="button"
                role="switch"
                aria-checked={active}
                aria-label={`${label}: ${state}. 중앙 정책으로 잠김`}
                className="policy-switch"
                data-checked={active}
                data-unknown={connection !== 'connected' || value === null}
                onClick={onPolicyLocked}
              >
                <span />
              </button>
            </div>
          )
        })}
      </div>
    </section>
  )
}
