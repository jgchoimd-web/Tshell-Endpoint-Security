import type { SVGProps } from 'react'

export type IconName =
  | 'activity'
  | 'alert'
  | 'bell'
  | 'box'
  | 'check'
  | 'chevron'
  | 'close'
  | 'file'
  | 'folder'
  | 'lock-shield'
  | 'plus-shield'
  | 'refresh'
  | 'search'
  | 'settings'
  | 'shield'
  | 'sliders'
  | 'unplug'

interface IconProps extends SVGProps<SVGSVGElement> {
  name: IconName
  size?: number
}

export function Icon({ name, size = 24, ...props }: IconProps) {
  const paths: Record<IconName, React.ReactNode> = {
    activity: (
      <>
        <path d="M3 12h4l2.2-6 4.2 12 2.1-6H21" />
        <path d="M20.5 5.5A9 9 0 1 0 21 17" opacity=".45" />
      </>
    ),
    alert: (
      <>
        <path d="M10.25 4.2 2.6 17.6A1.6 1.6 0 0 0 4 20h16a1.6 1.6 0 0 0 1.4-2.4L13.75 4.2a2 2 0 0 0-3.5 0Z" />
        <path d="M12 9v4" />
        <path d="M12 17h.01" />
      </>
    ),
    bell: (
      <>
        <path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9Z" />
        <path d="M10 21h4" />
        <path d="M10 3a2 2 0 0 1 4 0" />
      </>
    ),
    box: (
      <>
        <path d="M3 7h18l-1.5 14h-15L3 7Z" />
        <path d="M5 3h14l2 4H3l2-4Z" />
        <path d="M9 12h6" />
      </>
    ),
    check: <path d="m5 12 4.25 4.25L19 6.5" />,
    chevron: <path d="m9 18 6-6-6-6" />,
    close: (
      <>
        <path d="m6 6 12 12" />
        <path d="M18 6 6 18" />
      </>
    ),
    file: (
      <>
        <path d="M6 2h8l4 4v16H6V2Z" />
        <path d="M14 2v5h5" />
      </>
    ),
    folder: (
      <>
        <path d="M3 6h7l2 2h9v12H3V6Z" />
        <path d="M3 6V4h7l2 2" />
      </>
    ),
    'lock-shield': (
      <>
        <path d="M12 2 4.5 5.2v5.2c0 5.1 3.1 9.4 7.5 11.6 4.4-2.2 7.5-6.5 7.5-11.6V5.2L12 2Z" />
        <rect x="9" y="10.5" width="6" height="5" rx="1" />
        <path d="M10.5 10.5V9a1.5 1.5 0 0 1 3 0v1.5" />
      </>
    ),
    'plus-shield': (
      <>
        <path d="M12 2 4.5 5.2v5.2c0 5.1 3.1 9.4 7.5 11.6 4.4-2.2 7.5-6.5 7.5-11.6V5.2L12 2Z" />
        <path d="M12 8v7M8.5 11.5h7" />
      </>
    ),
    refresh: (
      <>
        <path d="M20 6v5h-5" />
        <path d="M4 18v-5h5" />
        <path d="M18.5 9A7 7 0 0 0 6.2 6.2L4 8M5.5 15A7 7 0 0 0 17.8 17.8L20 16" />
      </>
    ),
    search: (
      <>
        <circle cx="10.5" cy="10.5" r="7.5" />
        <path d="m16 16 5 5" />
      </>
    ),
    settings: (
      <>
        <circle cx="12" cy="12" r="3" />
        <path d="M19.4 15a1.7 1.7 0 0 0 .34 1.88l.06.06-2.86 2.86-.06-.06A1.7 1.7 0 0 0 15 19.4a1.7 1.7 0 0 0-1 .6 1.7 1.7 0 0 0-.4 1v.1H9.55V21a1.7 1.7 0 0 0-1.05-1.58 1.7 1.7 0 0 0-1.88.34l-.06.06L3.7 16.94l.06-.06A1.7 1.7 0 0 0 4.1 15a1.7 1.7 0 0 0-1.58-1H2.4V9.95h.12A1.7 1.7 0 0 0 4.1 8.9a1.7 1.7 0 0 0-.34-1.88l-.06-.06L6.56 4.1l.06.06A1.7 1.7 0 0 0 8.5 4.5a1.7 1.7 0 0 0 1.05-1.58V2.8h4.05v.12A1.7 1.7 0 0 0 14.65 4.5a1.7 1.7 0 0 0 1.88-.34l.06-.06 2.86 2.86-.06.06a1.7 1.7 0 0 0-.34 1.88 1.7 1.7 0 0 0 1.58 1h.12V14h-.12A1.7 1.7 0 0 0 19.4 15Z" />
      </>
    ),
    shield: (
      <>
        <path d="M12 2 4.5 5.2v5.2c0 5.1 3.1 9.4 7.5 11.6 4.4-2.2 7.5-6.5 7.5-11.6V5.2L12 2Z" />
        <path d="m8.5 12 2.2 2.2 4.8-5" />
      </>
    ),
    sliders: (
      <>
        <path d="M4 6h16M4 12h16M4 18h16" />
        <circle cx="9" cy="6" r="2" />
        <circle cx="15" cy="12" r="2" />
        <circle cx="8" cy="18" r="2" />
      </>
    ),
    unplug: (
      <>
        <path d="m8 12 4-4 4 4-4 4-4-4Z" />
        <path d="M8.5 8.5 6 6m9.5 2.5L18 6M6 18l3-3m9 3-3-3" />
        <path d="M4 4 20 20" />
      </>
    ),
  }

  return (
    <svg
      aria-hidden="true"
      fill="none"
      height={size}
      viewBox="0 0 24 24"
      width={size}
      {...props}
    >
      <g stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.8">
        {paths[name]}
      </g>
    </svg>
  )
}
