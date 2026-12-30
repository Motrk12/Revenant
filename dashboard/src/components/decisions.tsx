/** The two things a person decides about an incident: whether Revenant may act, and that it is over. */
import { useState } from 'react'
import { api, type Incident } from '../api'
import { useConsole } from '../console'
import { many } from '../format'
import { isOpen, waitingSteps } from '../words'
import { Answer } from './ui'

/** What the server takes at once. */
const MOST = 1000

function useRun() {
  const { refresh } = useConsole()
  const [busy, setBusy] = useState(false)
  const [answer, setAnswer] = useState<{ text: string; failed: boolean } | null>(null)
  const run = async (act: () => Promise<string>) => {
    setBusy(true)
    setAnswer(null)
    try {
      setAnswer({ text: await act(), failed: false })
      await refresh()
    } catch (e) {
      setAnswer({ text: (e as Error).message, failed: true })
    } finally {
      setBusy(false)
    }
  }
  return { busy, run, answer: answer && <Answer failed={answer.failed}>{answer.text}</Answer> }
}

function question(incident: Incident): string {
  const waits = (kind: string) => Boolean(incident.steps[kind]?.awaiting_approval)
  return [
    `Let Revenant do this?\n\n${waitingSteps(incident).map((step) => `  ${step}`).join('\n')}`,
    waits('delete') && 'Deleting cannot be undone.',
    waits('isolate') && 'A PC that is cut off reaches only this server. Connecting it again has to be done on the PC itself (see Network).',
  ]
    .filter(Boolean)
    .join('\n\n')
}

/** Yes or no to what an incident waits with. */
export function useDecide() {
  const { busy, run, answer } = useRun()
  return {
    busy,
    answer,
    yes: (incident: Incident) => {
      if (!window.confirm(question(incident))) return
      void run(async () => {
        await api.approve(incident.id)
        return 'On its way to the PC. The log says that a person approved it.'
      })
    },
    no: (incident: Incident) => {
      if (!window.confirm('Say no? Nothing of it is carried out. The incident stays open until you close it.')) return
      void run(async () => `Declined: ${many((await api.decline(incident.id)).declined, 'step')}. Nothing was carried out.`)
    },
  }
}

export function Decide({ incident, decide }: { incident: Incident; decide: ReturnType<typeof useDecide> }) {
  return (
    <div className="row">
      <button type="button" className="btn go" disabled={decide.busy} onClick={() => decide.yes(incident)}>
        Do it
      </button>
      <button type="button" className="btn" disabled={decide.busy} onClick={() => decide.no(incident)}>
        Don't
      </button>
    </div>
  )
}

/** Closes incidents, after asking. What still waits holds one open, unless it is declined with it. */
export function useClosing() {
  const { busy, run, answer } = useRun()
  const close = (incidents: Incident[], falseAlarm: boolean) => {
    const these = incidents.filter(isOpen).slice(0, MOST)
    if (these.length === 0) return
    const waits = these.some((i) => i.actions_awaiting_approval > 0)
    const what = these.length > 1 ? `these ${these.length} incidents` : `incident ${these[0].id}`
    const ask = [
      falseAlarm ? `Close ${what} as a false alarm? What was noticed is no longer counted as an attack.` : `Close ${what}?`,
      waits ? 'What still waits for your approval is not carried out.' : '',
    ]
    if (!window.confirm(ask.filter(Boolean).join('\n\n'))) return
    void run(async () => {
      const { closed, left } = await api.closeIncidents(
        these.map((i) => i.id),
        { decline_waiting: waits, false_alarm: falseAlarm },
      )
      const open = left.slice(0, 5).map((l) => `${l.id} (${l.reason})`)
      if (left.length > open.length) open.push(`${left.length - open.length} more`)
      return `Closed: ${closed.length}.${open.length ? ` Still open: ${open.join(', ')}.` : ''}`
    })
  }
  return { busy, answer, close }
}
