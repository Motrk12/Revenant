/** A password box with a Show button, and the two warnings behind most "wrong password"s: Caps
 *  Lock, and a keyboard set to another language (an Arabic layout types Arabic letters where the
 *  person meant Latin ones, and a hidden box never shows it). */
import { useState, type KeyboardEvent } from 'react'

export function PasswordInput({
  value,
  onChange,
  autoComplete,
  disabled,
  autoFocus,
}: {
  value: string
  onChange: (value: string) => void
  autoComplete: 'current-password' | 'new-password'
  disabled?: boolean
  autoFocus?: boolean
}) {
  const [shown, setShown] = useState(false)
  const [capsLock, setCapsLock] = useState(false)
  const otherLanguage = /[^\x20-\x7E]/.test(value)
  const watchCaps = (e: KeyboardEvent<HTMLInputElement>) => setCapsLock(e.getModifierState('CapsLock'))

  return (
    <>
      <span className="au-password">
        <input
          type={shown ? 'text' : 'password'}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={watchCaps}
          onKeyUp={watchCaps}
          autoComplete={autoComplete}
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          disabled={disabled}
          autoFocus={autoFocus}
        />
        <button
          type="button"
          className="au-reveal"
          aria-pressed={shown}
          aria-label={shown ? 'Hide password' : 'Show password'}
          onClick={() => setShown(!shown)}
          disabled={disabled}
        >
          {shown ? 'Hide' : 'Show'}
        </button>
      </span>
      {capsLock && (
        <span className="au-warn" role="status">
          Caps Lock is on.
        </span>
      )}
      {otherLanguage && (
        <span className="au-warn" role="status">
          The keyboard is typing non-English letters. Switch the language (Windows key + Space) and type it
          again.
        </span>
      )}
    </>
  )
}
