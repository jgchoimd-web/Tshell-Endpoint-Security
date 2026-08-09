import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { App } from './App'

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function deferredResponse() {
  let resolve!: (response: Response) => void
  const promise = new Promise<Response>((resolvePromise) => {
    resolve = resolvePromise
  })
  return { promise, resolve }
}

const portableStatus = {
  service: 'tshell-agent',
  protection_level: 'audit_only',
  enforcement_available: false,
  observation_mode: 'periodic_snapshot_diff',
  watcher_active: true,
  watcher_degraded: false,
  reconciliation_pending: false,
  reconciliation_running: false,
  coverage_losses: 0,
  reconciliations_completed: 0,
  loaded_signature_rules: 12,
  platform: 'linux',
  version: '0.1.0',
  uptime_seconds: 30,
  layers: {
    periodic_file_observation: true,
    real_time_file_observation: false,
    on_demand_static_scanner: true,
    reversible_quarantine: true,
    pre_execution_blocking: false,
    kernel_sensor: false,
  },
  scope_notice: '사용자 공간 파일 감시와 온디맨드 검사만 제공합니다.',
}

function installHealthyFetch(options?: {
  quarantine?: unknown[]
  quarantineResponse?: unknown
  events?: unknown[]
  status?: Record<string, unknown>
}) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input)
    if (path === '/api/status') return jsonResponse(options?.status ?? portableStatus)
    if (path === '/api/events') return jsonResponse(options?.events ?? [])
    if (path === '/api/quarantine') {
      return jsonResponse(
        options?.quarantineResponse ?? {
          entries: options?.quarantine ?? [],
          invalid_entries: 0,
          truncated: false,
        },
      )
    }
    if (path === '/api/scans' && init?.method === 'POST') {
      return jsonResponse({
        status: 'completed',
        scanned_files: 14,
        detections: 0,
        scan: {
          root: '/home/user/Downloads',
          finished_at: '2026-08-03T10:12:07Z',
          results: [],
        },
        quarantined: [],
        quarantine_errors: [],
      })
    }
    if (path.includes('/api/quarantine/') && path.endsWith('/restore')) {
      return new Response(null, { status: 204 })
    }
    return jsonResponse({ message: 'not found' }, 404)
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

describe('Tshell dashboard', () => {
  it('shows an honest offline state and no fabricated threats when the API is unavailable', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('connection refused')))

    render(<App />)

    expect((await screen.findAllByText('에이전트 연결 안 됨')).length).toBeGreaterThan(0)
    expect(screen.getByText('활동을 불러올 수 없습니다')).toBeInTheDocument()
    expect(screen.getByText('격리 목록을 불러올 수 없습니다')).toBeInTheDocument()
    expect(screen.queryByText('invoice.exe')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: '빠른 검사' })).toBeDisabled()
  })

  it('opens the path modal and sends a real quick scan request', async () => {
    const fetchMock = installHealthyFetch()
    const user = userEvent.setup()
    render(<App />)
    await screen.findByText('주기적 파일 탐지가 작동 중입니다')

    await user.click(screen.getByRole('button', { name: '빠른 검사' }))
    const pathInput = screen.getByLabelText('검사 경로')
    await user.type(pathInput, '/home/user/Downloads')
    await user.click(screen.getByRole('checkbox', { name: /확정 악성 파일 자동 격리/ }))
    await user.click(screen.getByRole('button', { name: '빠른 검사 시작' }))

    expect(await screen.findByText('검사가 완료되었습니다')).toBeInTheDocument()
    expect(screen.getByText('14')).toBeInTheDocument()
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/scans',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ path: '/home/user/Downloads', quarantine: true }),
      }),
    )
  })

  it('requires confirmation and calls the restore endpoint for a quarantined item', async () => {
    const fetchMock = installHealthyFetch({
      quarantine: [
        {
          id: 'item/42',
          original_path: 'C:\\Users\\user\\invoice.exe',
          detection_summary: JSON.stringify([{ title: 'Trojan.Generic', code: 'test-rule' }]),
          quarantined_at: '2026-08-03T10:12:07Z',
          state: 'active',
        },
      ],
    })
    const user = userEvent.setup()
    render(<App />)
    await screen.findByText('invoice.exe')

    await user.click(screen.getByRole('button', { name: 'invoice.exe 복원' }))
    expect(screen.getByRole('dialog', { name: '격리 항목 복원' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: '파일 복원' }))

    expect(await screen.findByText('복원되었습니다')).toBeInTheDocument()
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/quarantine/item%2F42/restore',
      expect.objectContaining({ method: 'POST', body: JSON.stringify({}) }),
    )
  })

  it('keeps protection switches locked and explains the policy on interaction', async () => {
    installHealthyFetch()
    const user = userEvent.setup()
    render(<App />)
    await screen.findByText('주기적 파일 탐지가 작동 중입니다')

    const switchControl = screen.getByRole('switch', { name: /주기적 파일 감시/ })
    expect(switchControl).toHaveAttribute('aria-checked', 'true')
    await user.click(switchControl)

    expect(await screen.findByText('정책으로 잠긴 설정입니다')).toBeInTheDocument()
    expect(switchControl).toHaveAttribute('aria-checked', 'true')
  })

  it.each([
    {
      level: 'audit_only',
      headline: '주기적 파일 탐지가 작동 중입니다',
      detail: 'Tshell 자체 스냅샷 감시 모드 · 실행 전 차단은 지원되지 않습니다.',
    },
    {
      level: 'degraded',
      headline: '보호 범위를 확인하세요',
      detail: '일부 보호 기능이 제한되어 있습니다. 보호 계층 상태를 확인하세요.',
    },
  ])('reports $level without claiming full safety', async ({ level, headline, detail }) => {
    installHealthyFetch({
      status: {
        ...portableStatus,
        protection_level: level,
        enforcement_available: false,
      },
    })
    render(<App />)

    expect(await screen.findByText(headline)).toBeInTheDocument()
    expect(screen.getByText(detail)).toBeInTheDocument()
    expect(screen.queryByText('이 기기는 안전합니다')).not.toBeInTheDocument()
  })

  it('does not promise complete safety when an agent reports every layer active', async () => {
    installHealthyFetch({
      status: {
        ...portableStatus,
        protection_level: 'full',
        enforcement_available: true,
      },
    })
    render(<App />)

    expect(
      await screen.findByText('에이전트가 전체 보호 계층을 보고했습니다'),
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        '현재 보고된 계층이 활성 상태입니다. 모든 악성코드 차단을 보장하지는 않습니다.',
      ),
    ).toBeInTheDocument()
    expect(screen.queryByText('이 기기는 안전합니다')).not.toBeInTheDocument()
  })

  it('distinguishes an HTTP response error from an unreachable agent', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        if (String(input) === '/api/status') {
          return jsonResponse({ error: 'invalid token' }, 401)
        }
        return jsonResponse([])
      }),
    )
    render(<App />)

    expect((await screen.findAllByText('에이전트 응답 오류')).length).toBeGreaterThan(0)
    expect(screen.getByText(/인증에 실패했습니다/)).toBeInTheDocument()
    expect(screen.queryByText('에이전트 연결 안 됨')).not.toBeInTheDocument()
    expect(screen.getByText('활동 응답을 처리할 수 없습니다')).toBeInTheDocument()
    expect(screen.getByText('격리 목록 응답을 처리할 수 없습니다')).toBeInTheDocument()
  })

  it('shows reconciliation and incomplete quarantine coverage from exact API fields', async () => {
    installHealthyFetch({
      status: {
        ...portableStatus,
        protection_level: 'degraded',
        reconciliation_pending: true,
      },
      quarantineResponse: {
        entries: [],
        invalid_entries: 2,
        truncated: true,
      },
    })
    render(<App />)

    expect(await screen.findByText('감시 범위가 완전하지 않습니다')).toBeInTheDocument()
    expect(
      screen.getByText(
        '분류하지 못한 파일 변경이 남아 있습니다. 재검사가 끝날 때까지 파일 감시 범위는 불완전합니다.',
      ),
    ).toBeInTheDocument()
    expect(screen.getByText('격리 목록이 불완전합니다')).toBeInTheDocument()
    expect(
      screen.getByText('읽을 수 없는 격리 기록 2건 · 목록이 잘렸습니다. 이 목록은 전체가 아닙니다.'),
    ).toBeInTheDocument()
  })

  it('keeps a newer manual refresh when an older background poll finishes later', async () => {
    const staleStatus = deferredResponse()
    const staleEvents = deferredResponse()
    const staleQuarantine = deferredResponse()
    let callCount = 0
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        callCount += 1
        const path = String(input)
        if (callCount <= 3) {
          if (path === '/api/status') return Promise.resolve(jsonResponse(portableStatus))
          if (path === '/api/events') return Promise.resolve(jsonResponse([]))
          return Promise.resolve(
            jsonResponse({ entries: [], invalid_entries: 0, truncated: false }),
          )
        }
        if (callCount <= 6) {
          if (path === '/api/status') return staleStatus.promise
          if (path === '/api/events') return staleEvents.promise
          return staleQuarantine.promise
        }
        if (path === '/api/status') {
          return Promise.resolve(
            jsonResponse({
              ...portableStatus,
              protection_level: 'degraded',
              reconciliation_pending: true,
            }),
          )
        }
        if (path === '/api/events') {
          return Promise.resolve(
            jsonResponse([
              {
                id: 'new-event',
                message: 'new response',
                occurred_at: '2026-08-03T10:12:07Z',
                severity: 'warning',
                category: 'watcher',
                details: { type: 'watcher_degraded', error: 'coverage gap' },
              },
            ]),
          )
        }
        return Promise.resolve(jsonResponse({ entries: [], invalid_entries: 0, truncated: false }))
      }),
    )
    const user = userEvent.setup()
    render(<App />)
    await screen.findByText('주기적 파일 탐지가 작동 중입니다')

    document.dispatchEvent(new Event('visibilitychange'))
    expect(callCount).toBe(6)
    await user.click(screen.getByRole('button', { name: '에이전트 데이터 새로고침' }))
    expect(await screen.findByText('보호 범위를 확인하세요')).toBeInTheDocument()
    expect(screen.getByText('파일 감시 제한: coverage gap')).toBeInTheDocument()

    staleStatus.resolve(jsonResponse(portableStatus))
    staleEvents.resolve(
      jsonResponse([
        {
          id: 'stale-event',
          message: 'stale response',
          occurred_at: '2026-08-03T10:12:07Z',
          severity: 'info',
          category: 'notice',
          details: { type: 'notice', message: '오래된 응답' },
        },
      ]),
    )
    staleQuarantine.resolve(jsonResponse({ entries: [], invalid_entries: 0, truncated: false }))

    await waitFor(() => {
      expect(screen.getByText('보호 범위를 확인하세요')).toBeInTheDocument()
      expect(screen.getByText('파일 감시 제한: coverage gap')).toBeInTheDocument()
      expect(screen.queryByText('오래된 응답')).not.toBeInTheDocument()
    })
  })

  it('uses tagged event details to present the backend event in Korean', async () => {
    installHealthyFetch({
      events: [
        {
          id: 'event-1',
          message: 'Scan /tmp: 3 files, 1 detections',
          occurred_at: '2026-08-03T10:12:07Z',
          severity: 'info',
          category: 'scan',
          details: {
            type: 'scan_completed',
            root: '/tmp',
            scanned_files: 3,
            detections: 1,
            truncated: false,
          },
        },
      ],
    })
    render(<App />)

    expect(await screen.findByText('검사 완료 · 3개 파일 · 탐지 1건')).toBeInTheDocument()
    expect(screen.queryByText('Scan /tmp: 3 files, 1 detections')).not.toBeInTheDocument()
  })

  it('explains a detection using the evidence the agent actually reported', async () => {
    installHealthyFetch({
      events: [
        {
          id: 'event-detect',
          message: 'high detection in /tmp/invoice.docx',
          occurred_at: '2026-08-03T10:12:07Z',
          severity: 'high',
          category: 'detection',
          details: {
            type: 'detection',
            source: 'on_demand',
            result: {
              path: '/tmp/invoice.docx',
              verdict: 'suspicious',
              sha256: 'a'.repeat(64),
              size_bytes: 2048,
              content_entropy: 7.81,
              content_inspection_truncated: true,
              signals: [
                {
                  code: 'archive_contains_executable_entry',
                  title: 'Executable entry inside a document container',
                  explanation: "The container holds the executable entry 'payload/setup.exe'.",
                  severity: 'medium',
                  confidence: 0.8,
                },
              ],
            },
          },
        },
      ],
    })
    const user = userEvent.setup()
    render(<App />)

    // Collapsed by default, then every field comes from the API payload.
    const disclosure = await screen.findByText('탐지 근거 1건')
    await user.click(disclosure)

    expect(
      screen.getByText('Executable entry inside a document container'),
    ).toBeInTheDocument()
    expect(screen.getByText(/payload\/setup\.exe/)).toBeInTheDocument()
    expect(screen.getByText(/신뢰도 80%/)).toBeInTheDocument()
    expect(screen.getByText('/tmp/invoice.docx')).toBeInTheDocument()
    expect(screen.getByText('a'.repeat(64))).toBeInTheDocument()
    expect(screen.getByText('7.81 bits/byte')).toBeInTheDocument()
    // A partial inspection must say so rather than implying a clean result.
    expect(screen.getByText(/앞부분만 분석했습니다/)).toBeInTheDocument()
  })

  it('shows no evidence disclosure for events that carry none', async () => {
    installHealthyFetch({
      events: [
        {
          id: 'event-watch',
          occurred_at: '2026-08-03T10:12:07Z',
          severity: 'info',
          category: 'watcher',
          details: { type: 'watcher_started', paths: ['/tmp'] },
        },
      ],
    })
    render(<App />)

    expect(await screen.findByText('파일 감시 시작')).toBeInTheDocument()
    expect(screen.queryByText(/탐지 근거/)).not.toBeInTheDocument()
  })
})
