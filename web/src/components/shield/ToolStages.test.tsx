// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { ToolStages } from './shared'

afterEach(cleanup)

describe('ToolStages', () => {
  it('a request alone says not confirmed run and no result seen', () => {
    render(<ToolStages stages={{ requested: true, executed: false, result: false }} />)
    expect(screen.getByText('Requested').getAttribute('title')).toBe('Requested by the model; not confirmed run')
    expect(screen.getByText('Not confirmed run')).toBeTruthy()
    expect(screen.getByText('No result seen')).toBeTruthy()
    expect(screen.queryByText('Ran (observed by Shield)')).toBeNull()
  })
  it('an allowed call is not shown as run', () => {
    render(<ToolStages stages={{ requested: true, allowed: true, executed: false, result: false }} />)
    expect(screen.getByText('Allowed; run not confirmed')).toBeTruthy()
    expect(screen.queryByText('Ran (observed by Shield)')).toBeNull()
  })
  it('a confirmed run shows executed and a result', () => {
    render(<ToolStages stages={{ requested: true, executed: true, result: true }} />)
    expect(screen.getByText('Ran (observed by Shield)')).toBeTruthy()
    expect(screen.getByText('Result received')).toBeTruthy()
    expect(screen.queryByText('No result seen')).toBeNull()
  })
  it('executed without a result still shows no result seen', () => {
    render(<ToolStages stages={{ requested: true, executed: true, result: false }} />)
    expect(screen.getByText('Ran (observed by Shield)')).toBeTruthy()
    expect(screen.getByText('No result seen')).toBeTruthy()
  })
  it('an app report is labelled reported, never confirmed', () => {
    render(<ToolStages stages={{ requested: true, executed: false, result: false, reported: true }} />)
    expect(screen.getByText('Reported by the app')).toBeTruthy()
    expect(screen.getByText('Not confirmed by Shield')).toBeTruthy()
    expect(screen.queryByText('Ran (observed by Shield)')).toBeNull()
  })
  it('a server that never answered stays visibly allowed with no result', () => {
    render(<ToolStages childStatus="no_answer" stages={{ requested: true, allowed: true, executed: false, result: false }} />)
    expect(screen.getByText('Allowed; server gave no answer')).toBeTruthy()
    expect(screen.getByText('No result seen')).toBeTruthy()
  })
})
