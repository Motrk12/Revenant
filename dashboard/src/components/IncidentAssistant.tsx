// Incident assistant panel: a plain-English explanation of an incident from the assistant's model
// (Google Gemini, called by the backend; the key never reaches this page), plus a follow-up chat box.
//
// Three things this component must get right, because they are what make the feature safe:
//
// 1. The answer is labelled as AI-generated everywhere it appears, and the audit log sits beside it
//    as the source of truth. The model cannot act on the system, and the panel never implies it can.
// 2. Nothing here offers an action. There is no approve, delete or mode control in this panel — the
//    operator uses the real controls, which are elsewhere.
// 3. When the model is unavailable (no API key set, or no internet), the panel says so calmly and
//    the rest of the incident view keeps working.
//
// The model's output is rendered as plain text, never as HTML, so an injected string in a file path
// cannot become markup.

import { useState } from 'react'
import { api, type AssistantReply, type AssistantTurn } from '../api'

interface Props {
  incidentId: number
  /** Which assistant routes to call: the admin's (any incident) by default, or an endpoint's own. */
  explain?: (id: number) => Promise<AssistantReply>
  askAbout?: (id: number, question: string, history: AssistantTurn[]) => Promise<AssistantReply>
  /** What still works when the model is unavailable, shown with the unavailable notice. */
  fallback?: string
}

export function IncidentAssistant({
  incidentId,
  explain: explainFn = api.explainIncident,
  askAbout = api.askAboutIncident,
  fallback = 'The incident timeline below is unaffected.',
}: Props) {
  const [reply, setReply] = useState<AssistantReply | null>(null)
  const [history, setHistory] = useState<AssistantTurn[]>([])
  const [question, setQuestion] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const run = async (fn: () => Promise<AssistantReply>) => {
    setBusy(true)
    setError(null)
    try {
      setReply(await fn())
    } catch {
      setError('The assistant could not be reached.')
    } finally {
      setBusy(false)
    }
  }

  const explain = () => run(() => explainFn(incidentId))

  const ask = async (event: React.FormEvent) => {
    event.preventDefault()
    const asked = question.trim()
    if (!asked) return
    setQuestion('')
    const sent: AssistantTurn[] = [...history, { role: 'user', content: asked }]
    await run(async () => {
      const result = await askAbout(incidentId, asked, history)
      setHistory(
        result.answer ? [...sent, { role: 'assistant', content: result.answer }] : sent,
      )
      return result
    })
  }

  return (
    <section className="assistant" data-testid="incident-assistant">
      <div className="assistant-head">
        <h4>Incident assistant</h4>
        <span className="badge" data-testid="ai-badge">
          AI-generated
        </span>
      </div>

      <button onClick={explain} disabled={busy} data-testid="explain-button">
        {busy ? 'Thinking…' : 'Explain this incident'}
      </button>

      {error && (
        <p className="muted" role="status">
          {error}
        </p>
      )}

      {reply && !reply.available && (
        <p className="muted" data-testid="assistant-unavailable" role="status">
          Assistant unavailable: {reply.reason} {fallback}
        </p>
      )}

      {reply?.available && reply.answer && (
        <>
          {/* Plain text, never HTML: an injected string in a file path must not become markup. */}
          <p className="assistant-answer" data-testid="assistant-answer">
            {reply.answer}
          </p>
          <p className="assistant-disclaimer muted" data-testid="assistant-disclaimer">
            {reply.disclaimer}
          </p>
        </>
      )}

      {history.length > 0 && (
        <ul className="assistant-history" data-testid="assistant-history">
          {history.map((turn, index) => (
            <li key={index} className={`turn turn-${turn.role}`}>
              <strong>{turn.role === 'user' ? 'You' : 'Assistant'}:</strong> {turn.content}
            </li>
          ))}
        </ul>
      )}

      <form onSubmit={ask} className="assistant-ask">
        <input
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Ask a follow-up question…"
          aria-label="Ask a follow-up question"
          maxLength={500}
          disabled={busy}
        />
        <button type="submit" disabled={busy || !question.trim()}>
          Ask
        </button>
      </form>
    </section>
  )
}
