/** A password box with a Show button, and the two warnings behind most "wrong password"s: Caps
 *  Lock, and a keyboard set to another language (an Arabic layout types Arabic letters where the
 *  person meant Latin ones, and a hidden box never shows it). */
import { useState, type KeyboardEvent } from 'react'

export function PasswordInput({
  value,
  onChange,
  autoComplete,
}: {
  value: string
  onChange: (value: string) => void
  autoComplete: 'current-password' | 'new-password'
}) {
  const [shown, setShown] = useState(false)
  const [capsLock, setCapsLock] = useState(false)
  const otherLanguage = /[^\x20-\x7E]/.test(value)
  const watchCaps = (e: KeyboardEvent<HTMLInputElement>) => setCapsLock(e.getModifierState('CapsLock'))

  return (
    <>
      <span className="password">
        <input
          className="field"
          type={shown ? 'text' : 'password'}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={watchCaps}
          onKeyUp={watchCaps}
          autoComplete={autoComplete}
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
        />
        <button type="button" className="btn" aria-pressed={shown} aria-label={shown ? 'Hide password' : 'Show password'} onClick={() => setShown(!shown)}>
          {shown ? 'Hide' : 'Show'}
        </button>
      </span>
      {capsLock && (
        <span className="warn" role="status">
          Caps Lock is on.
        </span>
      )}
      {otherLanguage && (
        <span className="warn" role="status">
          The keyboard is typing non-English letters. Switch the language (Windows key + Space) and type it again.
        </span>
      )}
    </>
  )
}
