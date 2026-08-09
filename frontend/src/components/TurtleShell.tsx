interface TurtleShellProps {
  state: 'loading' | 'healthy' | 'audit' | 'attention' | 'offline'
}

export function TurtleShell({ state }: TurtleShellProps) {
  return (
    <div className="shell-visual" data-state={state} aria-hidden="true">
      <svg viewBox="0 0 360 360" role="img">
        <defs>
          <linearGradient id="shellPlate" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="#263644" />
            <stop offset="1" stopColor="#172632" />
          </linearGradient>
          <radialGradient id="shellCore" cx="50%" cy="45%" r="70%">
            <stop offset="0" stopColor="#223b3b" />
            <stop offset="1" stopColor="#122430" />
          </radialGradient>
          <filter id="shellGlow" x="-40%" y="-40%" width="180%" height="180%">
            <feGaussianBlur stdDeviation="8" />
          </filter>
        </defs>
        <ellipse className="shell-glow" cx="180" cy="183" rx="127" ry="151" filter="url(#shellGlow)" />
        <path className="shell-outline" d="M180 22C100 22 53 88 53 180c0 91 47 158 127 158s127-67 127-158C307 88 260 22 180 22Z" />
        <g className="shell-plates" fill="url(#shellPlate)">
          <path d="m128 34 21-8c20-6 43-6 62 0l21 8-18 50h-68l-18-50Z" />
          <path d="m72 87 16-27c10-13 20-21 34-27l21 54-38 55-48-13c3-16 7-30 15-42Z" />
          <path d="m238 87 21-54c14 6 24 14 34 27l16 27c8 12 12 26 15 42l-48 13-38-55Z" />
          <path d="m57 137 47 13 19 61-36 45-30-14a191 191 0 0 1 0-105Z" />
          <path d="m303 137-47 13-19 61 36 45 30-14a191 191 0 0 0 0-105Z" />
          <path d="m91 263 36-43 54 29v79c-35 0-60-14-79-39l-11-26Z" />
          <path d="m269 263-36-43-54 29v79c35 0 60-14 79-39l11-26Z" />
          <path d="m151 92-40 58 20 62 49 28 49-28 20-62-40-58h-58Z" fill="url(#shellCore)" />
        </g>
        <g className="core-shield">
          <path d="M180 128c14 12 29 13 40 15v30c0 29-18 48-40 59-22-11-40-30-40-59v-30c11-2 26-3 40-15Z" />
          {state === 'healthy' && <path d="m162 178 13 13 25-28" />}
          {state === 'audit' && (
            <>
              <path d="M159 180c6-9 13-13 21-13s15 4 21 13c-6 9-13 13-21 13s-15-4-21-13Z" />
              <circle cx="180" cy="180" r="5" />
            </>
          )}
          {state === 'attention' && (
            <>
              <path d="M180 162v21" />
              <path d="M180 194h.01" />
            </>
          )}
          {(state === 'loading' || state === 'offline') && <path d="M164 180h32" />}
        </g>
      </svg>
    </div>
  )
}
