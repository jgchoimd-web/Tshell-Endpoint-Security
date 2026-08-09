import type { ConnectionState } from '../types/api'
import type { NavSection } from '../types/navigation'
import { Icon, type IconName } from './Icon'

interface SidebarProps {
  active: NavSection
  connection: ConnectionState
  onNavigate: (section: NavSection) => void
}

const primaryItems: Array<{ id: NavSection; label: string; icon: IconName }> = [
  { id: 'overview', label: '개요', icon: 'shield' },
  { id: 'scan', label: '검사', icon: 'search' },
  { id: 'quarantine', label: '격리', icon: 'box' },
  { id: 'events', label: '이벤트', icon: 'bell' },
  { id: 'policy', label: '정책', icon: 'sliders' },
]

export function Sidebar({ active, connection, onNavigate }: SidebarProps) {
  return (
    <aside className="sidebar" aria-label="주 탐색">
      <div className="brand" aria-label="Tshell Endpoint Security">
        <img src="/tshell-mark.png" alt="" className="brand__mark" />
        <span>Tshell</span>
      </div>

      <nav className="nav-list" aria-label="보안 메뉴">
        {primaryItems.map((item) => (
          <button
            className="nav-item"
            data-active={active === item.id}
            aria-current={active === item.id ? 'page' : undefined}
            key={item.id}
            onClick={() => onNavigate(item.id)}
            type="button"
          >
            <Icon name={item.icon} size={27} />
            <span>{item.label}</span>
          </button>
        ))}
      </nav>

      <div className="sidebar__footer">
        <div className="agent-state" aria-live="polite">
          <span className={`status-dot status-dot--${connection}`} />
          <span>
            {connection === 'connected'
              ? '에이전트 연결됨'
              : connection === 'loading'
                ? '에이전트 확인 중'
                : connection === 'error'
                  ? '에이전트 응답 오류'
                  : '에이전트 연결 안 됨'}
          </span>
        </div>
        <button
          type="button"
          className="nav-item nav-item--settings"
          data-active={active === 'settings'}
          aria-current={active === 'settings' ? 'page' : undefined}
          onClick={() => onNavigate('settings')}
        >
          <Icon name="settings" size={24} />
          <span>설정</span>
        </button>
      </div>
    </aside>
  )
}
