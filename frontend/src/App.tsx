import { useCallback, useEffect, useRef, useState } from 'react'
import { AppShell } from './components/AppShell'
import { Icon } from './components/Icon'
import { PageHeader } from './components/PageHeader'
import { ProtectionLayers } from './components/ProtectionLayers'
import { ProtectionStatus } from './components/ProtectionStatus'
import { QuarantineTable } from './components/QuarantineTable'
import { RecentActivity } from './components/RecentActivity'
import { RestoreModal } from './components/RestoreModal'
import { ScanModal } from './components/ScanModal'
import { ScanWorkspace } from './components/ScanWorkspace'
import { SettingsPanel } from './components/SettingsPanel'
import { ApiError, api } from './lib/api'
import type {
  AgentStatus,
  ConnectionState,
  QuarantineItem,
  QuarantineListing,
  ScanKind,
  SecurityEvent,
} from './types/api'
import type { NavSection } from './types/navigation'

/** Never present a partial quarantine view as a complete one. */
function quarantineStoreNotice(listing: QuarantineListing): string | null {
  const parts: string[] = []
  if (listing.invalidEntries > 0) {
    parts.push(`읽을 수 없는 격리 기록 ${listing.invalidEntries.toLocaleString('ko-KR')}건`)
  }
  if (listing.truncated) parts.push('목록이 잘렸습니다')
  return parts.length > 0 ? `${parts.join(' · ')}. 이 목록은 전체가 아닙니다.` : null
}

/**
 * Explain why observation is incomplete. A running watcher with a pending
 * reconciliation is not the same as a watcher that never started.
 */
function protectionCoverageNotice(
  connection: ConnectionState,
  status: AgentStatus | null,
): string | null {
  if (connection !== 'connected' || !status) return null
  if (status.reconciliationRunning) {
    return '감시하지 못한 변경을 다시 검사하는 중입니다. 완료될 때까지 감시 범위는 불완전합니다.'
  }
  if (status.reconciliationPending) {
    return '분류하지 못한 파일 변경이 남아 있습니다. 재검사가 끝날 때까지 파일 감시 범위는 불완전합니다.'
  }
  if (status.watcherActive === false) {
    return '주기적 파일 감시가 실행되고 있지 않습니다. 온디맨드 검사만 가능합니다.'
  }
  return null
}

const pageTitles: Record<NavSection, { title: string; description?: string }> = {
  overview: { title: '보안 개요' },
  scan: { title: '검사', description: '원하는 경로에서 악성코드와 의심스러운 파일을 검사합니다.' },
  quarantine: {
    title: '격리',
    description: '에이전트가 격리한 파일을 검토하고 신뢰할 수 있는 항목을 복원합니다.',
  },
  events: { title: '이벤트', description: 'Tshell 에이전트가 보고한 보안 활동 기록입니다.' },
  policy: { title: '정책', description: '이 기기에 적용된 보호 계층의 상태를 확인합니다.' },
  settings: { title: '설정', description: '에이전트 연결과 런타임 인증을 관리합니다.' },
}

/** Background refresh so the console never presents indefinitely stale state. */
const REFRESH_INTERVAL_MS = 15_000

export function App() {
  const [active, setActive] = useState<NavSection>('overview')
  const [connection, setConnection] = useState<ConnectionState>('loading')
  const [status, setStatus] = useState<AgentStatus | null>(null)
  const [events, setEvents] = useState<SecurityEvent[]>([])
  const [quarantine, setQuarantine] = useState<QuarantineItem[]>([])
  const [storeNotice, setStoreNotice] = useState<string | null>(null)
  const [dashboardError, setDashboardError] = useState<string | null>(null)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const [scanKind, setScanKind] = useState<ScanKind | null>(null)
  const [restoreItem, setRestoreItem] = useState<QuarantineItem | null>(null)
  const [policyNotice, setPolicyNotice] = useState(false)
  const requestSequence = useRef(0)
  const requestPending = useRef(false)

  const clearDashboard = useCallback(() => {
    setStatus(null)
    setEvents([])
    setQuarantine([])
    setStoreNotice(null)
    setLastUpdated(null)
  }, [])

  const markOffline = useCallback(() => {
    setConnection('offline')
    setDashboardError(null)
    clearDashboard()
  }, [clearDashboard])

  const markResponseError = useCallback((message: string) => {
    setConnection('error')
    setDashboardError(message)
    clearDashboard()
  }, [clearDashboard])

  const loadDashboard = useCallback(async (options?: { background?: boolean }) => {
    if (options?.background && requestPending.current) return
    const requestId = ++requestSequence.current
    requestPending.current = true
    if (!options?.background) setConnection('loading')
    try {
      const [nextStatus, nextEvents, nextQuarantine] = await Promise.all([
        api.getStatus(),
        api.getEvents(),
        api.getQuarantine(),
      ])
      if (requestId !== requestSequence.current) return
      if (!nextStatus.connected) {
        markOffline()
        return
      }
      setStatus(nextStatus)
      setEvents(nextEvents)
      setQuarantine(nextQuarantine.items)
      setStoreNotice(quarantineStoreNotice(nextQuarantine))
      setDashboardError(null)
      setLastUpdated(new Date())
      setConnection('connected')
    } catch (error) {
      if (requestId !== requestSequence.current) return
      if (error instanceof ApiError && !error.isConnectionFailure) {
        markResponseError(error.message)
        return
      }
      markOffline()
    } finally {
      if (requestId === requestSequence.current) requestPending.current = false
    }
  }, [markOffline, markResponseError])

  useEffect(() => {
    void loadDashboard()
  }, [loadDashboard])

  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'hidden') return
      void loadDashboard({ background: true })
    }, REFRESH_INTERVAL_MS)

    function refreshWhenVisible() {
      if (document.visibilityState === 'visible') void loadDashboard({ background: true })
    }

    document.addEventListener('visibilitychange', refreshWhenVisible)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refreshWhenVisible)
    }
  }, [loadDashboard])

  useEffect(() => {
    if (!policyNotice) return
    const timer = window.setTimeout(() => setPolicyNotice(false), 5000)
    return () => window.clearTimeout(timer)
  }, [policyNotice])

  function showPolicyNotice() {
    setPolicyNotice(true)
  }

  function handleNavigate(section: NavSection) {
    setActive(section)
    document.getElementById('main-content')?.focus()
  }

  function handleRestored(id: string) {
    setQuarantine((current) => current.filter((item) => item.id !== id))
  }

  function applyRuntimeToken(token: string) {
    api.setRuntimeToken(token)
    void loadDashboard()
  }

  /**
   * A rejected request proves the agent is answering. Only a transport failure
   * may put the console into the offline state, otherwise an invalid scan path
   * would wipe real protection data off the screen.
   */
  function handleRequestFailure(error: unknown) {
    if (error instanceof ApiError && !error.isConnectionFailure) return
    markOffline()
  }

  const page = pageTitles[active]
  const coverageNotice = protectionCoverageNotice(connection, status)

  return (
    <AppShell active={active} connection={connection} onNavigate={handleNavigate}>
      <PageHeader
        title={page.title}
        description={page.description}
        connection={connection}
        lastUpdated={lastUpdated}
        onRefresh={() => void loadDashboard()}
      />

      {connection === 'offline' && (
        <div className="connection-banner" role="alert">
          <Icon name="unplug" size={21} />
          <div>
            <strong>에이전트 연결 안 됨</strong>
            <span>실제 보호 상태와 데이터를 가져오지 못했습니다. 샘플 데이터는 표시하지 않습니다.</span>
          </div>
          <button type="button" onClick={() => void loadDashboard()}>
            다시 연결
          </button>
        </div>
      )}

      {connection === 'error' && (
        <div className="connection-banner" role="alert">
          <Icon name="alert" size={21} />
          <div>
            <strong>에이전트 응답 오류</strong>
            <span>{dashboardError ?? '에이전트가 응답했지만 데이터를 불러오지 못했습니다.'}</span>
          </div>
          <button type="button" onClick={() => void loadDashboard()}>
            다시 시도
          </button>
        </div>
      )}

      {coverageNotice && (
        <div className="connection-banner connection-banner--warning" role="status">
          <Icon name="alert" size={21} />
          <div>
            <strong>감시 범위가 완전하지 않습니다</strong>
            <span>{coverageNotice}</span>
          </div>
        </div>
      )}

      {storeNotice && (
        <div className="connection-banner connection-banner--warning" role="status">
          <Icon name="box" size={21} />
          <div>
            <strong>격리 목록이 불완전합니다</strong>
            <span>{storeNotice}</span>
          </div>
        </div>
      )}

      {active === 'overview' && (
        <div className="overview-page">
          <div className="overview-top">
            <ProtectionStatus connection={connection} status={status} onScan={setScanKind} />
            <ProtectionLayers
              connection={connection}
              status={status}
              onPolicyLocked={showPolicyNotice}
            />
          </div>
          <div className="overview-lower">
            <RecentActivity
              connection={connection}
              events={events}
              onViewAll={() => setActive('events')}
            />
            <QuarantineTable
              connection={connection}
              items={quarantine}
              onManage={() => setActive('quarantine')}
              onRestore={setRestoreItem}
            />
          </div>
        </div>
      )}

      {active === 'scan' && (
        <ScanWorkspace connection={connection} status={status} onScan={setScanKind} />
      )}

      {active === 'quarantine' && (
        <QuarantineTable
          connection={connection}
          items={quarantine}
          expanded
          onRestore={setRestoreItem}
        />
      )}

      {active === 'events' && (
        <RecentActivity connection={connection} events={events} expanded />
      )}

      {active === 'policy' && (
        <ProtectionLayers
          connection={connection}
          status={status}
          expanded
          onPolicyLocked={showPolicyNotice}
        />
      )}

      {active === 'settings' && (
        <SettingsPanel connection={connection} status={status} onApplyToken={applyRuntimeToken} />
      )}

      {policyNotice && (
        <div className="policy-toast" role="status">
          <Icon name="lock-shield" size={20} />
          <div>
            <strong>정책으로 잠긴 설정입니다</strong>
            <span>보호 계층은 중앙 정책으로 관리되어 이 화면에서 변경할 수 없습니다.</span>
          </div>
          <button type="button" onClick={() => setPolicyNotice(false)} aria-label="알림 닫기">
            <Icon name="close" size={18} />
          </button>
        </div>
      )}

      {scanKind && (
        <ScanModal
          kind={scanKind}
          onClose={() => setScanKind(null)}
          onCompleted={() => void loadDashboard()}
          onRequestFailure={handleRequestFailure}
        />
      )}

      {restoreItem && (
        <RestoreModal
          item={restoreItem}
          onClose={() => setRestoreItem(null)}
          onRestored={handleRestored}
          onRequestFailure={handleRequestFailure}
        />
      )}
    </AppShell>
  )
}
