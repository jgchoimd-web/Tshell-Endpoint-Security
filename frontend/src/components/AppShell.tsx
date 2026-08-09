import type { ConnectionState } from '../types/api'
import type { NavSection } from '../types/navigation'
import { Sidebar } from './Sidebar'

interface AppShellProps {
  active: NavSection
  connection: ConnectionState
  onNavigate: (section: NavSection) => void
  children: React.ReactNode
}

export function AppShell({ active, connection, onNavigate, children }: AppShellProps) {
  return (
    <div className="app-frame">
      <a className="skip-link" href="#main-content">
        본문으로 건너뛰기
      </a>
      <Sidebar active={active} connection={connection} onNavigate={onNavigate} />
      <main className="main-content" id="main-content" tabIndex={-1}>
        {children}
      </main>
    </div>
  )
}
