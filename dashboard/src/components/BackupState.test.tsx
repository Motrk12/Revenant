import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { BackupStatus, Endpoint } from '../api'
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

const pc = (over: Partial<Endpoint>): Endpoint => ({
  id: 1,
  hostname: 'PC-01',
  client_cn: null,
  os_version: 'Windows 11',
  status: 'healthy',
  agent_version: '0.2.0.0',
  last_seen: null,
  disconnected_at: null,
  own_vault_key: true,
  backup: null,
  ...over,
})

const shown = (over: Partial<Endpoint>) => render(<BackupState endpoint={pc(over)} />).container.textContent

describe('backup of a PC', () => {
  it('says how far it is', () => {
    expect(describeBackup(copying)).toEqual({ level: 'info', text: 'copying, 3,400 of 12,000 files', notes: [] })
    expect(describeBackup({ ...copying, state: 'done', files_stored: 12000 })).toMatchObject({ level: 'ok', text: 'all 12,000 files' })
  })

  it('says what it waits for', () => {
    const b = describeBackup({ ...copying, state: 'waiting', problem: "the server's backup disk is full" })
    expect(b).toEqual({ level: 'warn', text: 'waiting, 3,400 of 12,000 files', notes: ["the server's backup disk is full"] })
  })

  it('does not call it complete when files are missing', () => {
    const b = describeBackup({ ...copying, state: 'done', files_total: 5, files_stored: 4, unreadable: 1, cloud_only: 2 })
    expect(b.text).toBe('4 of 5 files')
    expect(b.notes.join(' ')).toContain('1 file in use')
    expect(b.notes.join(' ')).toContain('2 files only in the cloud')
  })

  it('warns when changes are waiting although the first backup is complete', () => {
    expect(describeBackup({ ...copying, state: 'done', files_stored: 12000, problem: 'the vault does not answer' }).level).toBe('warn')
  })

  it('tells an old agent from a new one that has not reported yet', () => {
    expect(shown({ agent_version: '0.1.0.0' })).toContain('changed files only')
    expect(shown({ agent_version: '0.2.0.0' })).toBe('—')
    expect(shown({ agent_version: '1.0.0' })).toBe('—')
    expect(shown({ agent_version: '' })).toBe('—')
    expect(shown({ backup: copying })).toContain('3,400 of 12,000')
  })

  it('does not show old progress for a PC that is disconnected', () => {
    const text = shown({ backup: copying, status: 'disconnected', disconnected_at: '2026-12-26T03:00:00Z' })
    expect(text).toBe('stoppedwhat is stored is kept')
  })
})
