/** The pieces every page is made of. */
import { useState, type ReactNode } from 'react'
import type { Said } from '../words'

export function Pane({
  title,
  under,
  side,
  span = 12,
  className = '',
  children,
}: {
  title?: string
  under?: ReactNode
  side?: ReactNode
  /** Of the page's twelve columns. */
  span?: number
  className?: string
  children?: ReactNode
}) {
  return (
    <section className={`pane ${className}`.trim()} style={{ gridColumn: `span ${span}` }} aria-label={title}>
      {(title || side) && (
        <div className="head">
          {title && <h2>{title}</h2>}
          {side}
        </div>
      )}
      {under && <p className="soft">{under}</p>}
      {children}
    </section>
  )
}

/** A word in the colour of what it means. */
export const Word = ({ of }: { of: Said }) => <span className={of.tone}>{of.text}</span>

export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="facts">
      {rows.map(([name, value]) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  )
}

export function Figure({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="figure">
      <p className="soft small">{name}</p>
      <p>{children}</p>
    </div>
  )
}

/** `heads`: a label, or a label and its share of the width in per cent. */
export function Table({ heads, children }: { heads: (string | [string, number])[]; children: ReactNode }) {
  return (
    <div className="scroll">
      <table className="table">
        <thead>
          <tr>
            {heads.map((head, n) => {
              const [label, width] = typeof head === 'string' ? [head, undefined] : head
              return (
                <th key={label || n} scope="col" style={width ? { width: `${width}%` } : undefined}>
                  {label}
                </th>
              )
            })}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  )
}

export function Meter({ share, look = '' }: { share: number; look?: '' | 'plain-meter' | 'bad-meter' }) {
  return (
    <div className={`meter ${look}`.trim()} aria-hidden="true">
      <div style={{ width: `${Math.max(0, Math.min(1, share)) * 100}%` }} />
    </div>
  )
}

/** One of a few, always all visible. */
export function Choice<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string
  options: [T, string][]
  value: T
  onChange: (value: T) => void
}) {
  return (
    <div className="row" role="group" aria-label={label}>
      {options.map(([id, name]) => (
        <button key={id} type="button" className="btn" aria-pressed={value === id} onClick={() => onChange(id)}>
          {name}
        </button>
      ))}
    </div>
  )
}

export const Empty = ({ children }: { children: ReactNode }) => <p className="soft">{children}</p>

/** The answer to something the reader did. */
export function Answer({ failed = false, children }: { failed?: boolean; children: ReactNode }) {
  return (
    <p className={failed ? 'said failed' : 'said'} role={failed ? 'alert' : 'status'}>
      {children}
    </p>
  )
}

/** The first of many, and a button for more of them. */
export function useSome<T>(all: T[], step = 25): { some: T[]; more: ReactNode } {
  const [shown, setShown] = useState(step)
  const left = all.length - shown
  return {
    some: all.slice(0, shown),
    more:
      left > 0 ? (
        <div className="row" style={{ marginTop: 14 }}>
          <button type="button" className="btn" onClick={() => setShown(shown + step * 4)}>
            Show more
          </button>
          <span className="soft">{left.toLocaleString('en-US')} more</span>
        </div>
      ) : null,
  }
}
