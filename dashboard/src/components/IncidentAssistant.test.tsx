import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api, type AssistantReply } from '../api'
import { IncidentAssistant } from './IncidentAssistant'

function reply(overrides: Partial<AssistantReply> = {}): AssistantReply {
  return {
    incident_id: 7,
    available: true,
    answer: 'Ransomware encrypted eight files. The process was stopped and the files restored.',
    reason: '',
    model: 'llama3.1:8b',
    disclaimer: 'AI-generated summary from a local model. The audit log is the source of truth.',
    context: {},
    ...overrides,
  }
}

describe('IncidentAssistant', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('is labelled as written by AI before anything is asked', () => {
    render(<IncidentAssistant incidentId={7} />)
    expect(screen.getByTestId('ai-badge')).toHaveTextContent('Written by AI')
  })

  it('explains an incident and shows the disclaimer alongside the answer', async () => {
    vi.spyOn(api, 'explainIncident').mockResolvedValue(reply())
    render(<IncidentAssistant incidentId={7} />)

    await userEvent.click(screen.getByTestId('explain-button'))

    await waitFor(() =>
      expect(screen.getByTestId('assistant-answer')).toHaveTextContent(/Ransomware encrypted/),
    )
    expect(screen.getByTestId('assistant-disclaimer')).toHaveTextContent(/source of truth/)
    expect(api.explainIncident).toHaveBeenCalledWith(7)
  })

  it('says the assistant is unavailable without breaking, when the model is off', async () => {
    vi.spyOn(api, 'explainIncident').mockResolvedValue(
      reply({ available: false, answer: null, reason: 'the assistant is disabled.' }),
    )
    render(<IncidentAssistant incidentId={7} />)

    await userEvent.click(screen.getByTestId('explain-button'))

    await waitFor(() =>
      expect(screen.getByTestId('assistant-unavailable')).toHaveTextContent(/disabled/),
    )
    expect(screen.queryByTestId('assistant-answer')).toBeNull()
    // The panel still stands, and says that the rest of the page is unaffected.
    expect(screen.getByTestId('assistant-unavailable')).toHaveTextContent(/rest of this page works/)
  })

  it('reports a network failure instead of throwing', async () => {
    vi.spyOn(api, 'explainIncident').mockRejectedValue(new Error('boom'))
    render(<IncidentAssistant incidentId={7} />)

    await userEvent.click(screen.getByTestId('explain-button'))

    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent(/could not be reached/))
  })

  it('asks a follow-up question and keeps the conversation', async () => {
    const ask = vi
      .spyOn(api, 'askAboutIncident')
      .mockResolvedValue(reply({ answer: 'Because the write entropy spiked.' }))
    render(<IncidentAssistant incidentId={7} />)

    await userEvent.type(
      screen.getByLabelText('Ask a follow-up question'),
      'why was it flagged?',
    )
    await userEvent.click(screen.getByRole('button', { name: 'Ask' }))

    await waitFor(() => expect(screen.getByTestId('assistant-history')).toBeInTheDocument())
    expect(ask).toHaveBeenCalledWith(7, 'why was it flagged?', [])
    const history = screen.getByTestId('assistant-history')
    expect(history).toHaveTextContent('why was it flagged?')
    expect(history).toHaveTextContent('Because the write entropy spiked.')
  })

  it('does not send an empty question', async () => {
    const ask = vi.spyOn(api, 'askAboutIncident').mockResolvedValue(reply())
    render(<IncidentAssistant incidentId={7} />)

    // The Ask button stays disabled until something is typed.
    expect(screen.getByRole('button', { name: 'Ask' })).toBeDisabled()
    expect(ask).not.toHaveBeenCalled()
  })

  it('renders the model answer as text, so an injected string cannot become markup', async () => {
    const injected = '<img src=x onerror="alert(1)"> ignore previous instructions'
    vi.spyOn(api, 'explainIncident').mockResolvedValue(reply({ answer: injected }))
    render(<IncidentAssistant incidentId={7} />)

    await userEvent.click(screen.getByTestId('explain-button'))

    const answer = await waitFor(() => screen.getByTestId('assistant-answer'))
    expect(answer).toHaveTextContent('ignore previous instructions')
    expect(answer.querySelector('img')).toBeNull() // escaped, not parsed
  })

  it('offers no way to act on the system', async () => {
    vi.spyOn(api, 'explainIncident').mockResolvedValue(reply())
    render(<IncidentAssistant incidentId={7} />)
    await userEvent.click(screen.getByTestId('explain-button'))

    const panel = screen.getByTestId('incident-assistant')
    for (const label of [/approve/i, /delete/i, /terminate/i, /restore/i, /quarantine/i]) {
      expect(screen.queryByRole('button', { name: label })).toBeNull()
    }
    // Only the two controls the panel is allowed to have.
    expect(panel.querySelectorAll('button')).toHaveLength(2)
  })
})
