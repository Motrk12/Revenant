import { fireEvent, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { incident, pc, session, show } from '../test/console'
import { Page, SideMenu } from './Shell'

afterEach(() => {
  location.hash = ''
})

describe('the menu', () => {
  it('marks the page, and counts what waits there', () => {
    show(<SideMenu page="incident" />, {
      endpoints: [pc({ last_seen: null })],
      incidents: [incident({ actions_awaiting_approval: 2 }), incident({ id: 5 })],
      vault: { available: false, reason: 'no answer' },
    })
    expect(screen.getByRole('link', { name: /^Incidents/ }).getAttribute('aria-current')).toBe('page') // one of them is open
    expect(screen.getByRole('link', { name: /^Incidents/ }).textContent).toBe('Incidents1')
    expect(screen.getByRole('link', { name: /^PCs/ }).textContent).toBe('PCs1')
    expect(screen.getByRole('link', { name: /^Files and backups/ }).textContent).toBe('Files and backups1')
    expect(screen.getByRole('link', { name: 'Network' }).textContent).toBe('Network')
  })

  it('says how many of the PCs are really being protected', () => {
    const { again } = show(<SideMenu page="overview" />, { endpoints: [pc(), pc({ id: 2, hostname: 'B', last_seen: null })] })
    expect(screen.getByText(/Protecting 1 of 2 PCs/)).toBeTruthy()
    again({ endpoints: [pc({ last_seen: null })] })
    expect(screen.getByText(/PC-01 is silent/)).toBeTruthy()
  })

  it('signs the network admin out, where there is anything to sign out of', () => {
    const { data, again } = show(<SideMenu page="overview" />)
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(data.signOut).toHaveBeenCalled()
    again({ session: session({ auth_required: false }) })
    expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull()
  })
})

describe('the search', () => {
  const type = (text: string) => fireEvent.change(screen.getByLabelText('Search'), { target: { value: text } })

  it('finds a page and goes there on Enter', () => {
    show(<Page title="Overview">x</Page>)
    type('back')
    expect(screen.getByRole('link', { name: 'Page Files and backups' })).toBeTruthy()
    fireEvent.keyDown(screen.getByLabelText('Search'), { key: 'Enter' })
    expect(location.hash).toBe('#/files')
    expect(screen.queryByRole('link', { name: 'Page Files and backups' })).toBeNull() // closed again
  })

  it('finds PCs and incidents, and hands the rest to the backups and the log', () => {
    show(<Page title="Overview">x</Page>, { endpoints: [pc()], incidents: [incident({ verdict: 'portscan', source_ip: '10.0.0.9' })] })
    type('10.0.0.9')
    expect(screen.getByRole('link', { name: /Incident Port scan on PC-01/ }).getAttribute('href')).toBe('#/incident/4')
    expect(screen.getByRole('link', { name: /Log entries with/ }).getAttribute('href')).toBe('#/log?q=10.0.0.9')
    type('agent-1')
    expect(screen.getByRole('link', { name: 'PC PC-01' }).getAttribute('href')).toBe('#/pcs/1')
    fireEvent.keyDown(screen.getByLabelText('Search'), { key: 'Escape' })
    expect(screen.queryByRole('link', { name: 'PC PC-01' })).toBeNull()
  })
})
