/** Revenant's mark: a file that comes back, drawn as a ghost (docs/brand/). Inline so it takes the
 *  theme's accent colour through `currentColor`; `eyes` is the colour of the ground it sits on. */
export function LogoMark({ size = 32, eyes = '#ffffff' }: { size?: number; eyes?: string }) {
  return (
    <svg className="rv-mark" viewBox="0 0 64 64" width={size} height={size} aria-hidden="true" focusable="false">
      <path d="M14 8 H40 L50 18 V56 L44 50 L38 56 L32 50 L26 56 L20 50 L14 56 Z" fill="currentColor" />
      <path d="M40 8 V18 H50 Z" fill="#ffffff" opacity="0.4" />
      <circle cx="26" cy="31" r="4" fill={eyes} />
      <circle cx="38" cy="31" r="4" fill={eyes} />
    </svg>
  )
}
