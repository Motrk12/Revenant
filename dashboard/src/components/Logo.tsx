/** Revenant's mark: a file that comes back, drawn as a ghost (docs/brand/). It takes the colour of the
 *  text around it; `eyes` is the colour of the ground it sits on. */
export function LogoMark({ size = 32, eyes = 'var(--pane)' }: { size?: number; eyes?: string }) {
  return (
    <svg viewBox="12 6 40 52" width={size} height={Math.round(size * 1.3)} aria-hidden="true" focusable="false">
      <path d="M14 8 H40 L50 18 V56 L44 50 L38 56 L32 50 L26 56 L20 50 L14 56 Z" fill="currentColor" />
      <path d="M40 8 V18 H50 Z" fill={eyes} opacity="0.45" />
      <circle cx="26" cy="31" r="4" fill={eyes} />
      <circle cx="38" cy="31" r="4" fill={eyes} />
    </svg>
  )
}
