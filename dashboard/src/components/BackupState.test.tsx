import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { BackupStatus, Endpoint } from '../api'
import { pc } from '../test/console'
import { BackupState, describeBackup } from './BackupState'

const copying: BackupStatus = {
  state: 'copying',
  files_total: 12000,
  files_stored: 3400,
  bytes_total: 9e9,
  bytes_stored: 2e9,
  unreadable: 0,
  cloud_only: 0,
  problem: null,
}

const shown = (over: Partial<Endpoint>) => render(<BackupState endpoint={pc(over)} />).container.textContent

describe('backup of a PC', () => {
  it('says how far it is', () => {
    expect(describeBackup(copying)).toEqual({ tone: 'warn', text: 'Copying, 3,400 of 12,000 files', notes: [] })
    expect(describeBackup({ ...copying, state: 'done', files_stored: 12000 })).toMatchObject({ tone: 'good', text: 'All 12,000 files' })
  })

  it('says what it waits for', () => {
    const b = describeBackup({ ...copying, state: 'waiting', problem: "the server's backup disk is full" })
    expect(b).toEqual({ tone: 'warn', text: 'Waiting, 3,400 of 12,000 files', notes: ["the server's backup disk is full"] })
  })

  it('does not call it complete when files are missing', () => {
    const b = describeBackup({ ...copying, state: 'done', files_total: 5, files_stored: 4, unreadable: 1, cloud_only: 2 })
    expect(b.text).toBe('4 of 5 files')
    expect(b.notes.join(' ')).toContain('1 file in use')
    expect(b.notes.join(' ')).toContain('2 files only in the cloud')
  })

  it('warns when changes are waiting although the first backup is complete', () => {
    expect(describeBackup({ ...copying, state: 'done', files_stored: 12000, problem: 'the vault does not answer' }).tone).toBe('warn')
  })

  it('tells an old agent from a new one that has not reported yet', () => {
    expect(shown({ agent_version: '0.1.0.0' })).toContain('Changed files only')
    expect(shown({ agent_version: '0.2.0.0' })).toBe('Not reported yet')
    expect(shown({ agent_version: '1.0.0' })).toBe('Not reported yet')
    expect(shown({ agent_version: '' })).toBe('Not reported yet')
    expect(shown({ backup: copying })).toContain('3,400 of 12,000')
  })

  it('does not show old progress for a PC that is disconnected', () => {
    const text = shown({ backup: copying, status: 'disconnected', disconnected_at: '2026-12-26T03:00:00Z' })
    expect(text).toBe('Stoppedwhat is stored is kept')
  })
})
