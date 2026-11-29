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
    expect(screen.queryByText('Executed')).toBeNull()
  })
  it('an allowed call is not shown as run', () => {
    render(<ToolStages stages={{ requested: true, allowed: true, executed: false, result: false }} />)
    expect(screen.getByText('Allowed; run not confirmed')).toBeTruthy()
    expect(screen.queryByText('Executed')).toBeNull()
  })
  it('a confirmed run shows executed and a result', () => {
    render(<ToolStages stages={{ requested: true, executed: true, result: true }} />)
    expect(screen.getByText('Executed')).toBeTruthy()
    expect(screen.getByText('Result seen')).toBeTruthy()
    expect(screen.queryByText('No result seen')).toBeNull()
  })
  it('executed without a result still shows no result seen', () => {
    render(<ToolStages stages={{ requested: true, executed: true, result: false }} />)
    expect(screen.getByText('Executed')).toBeTruthy()
    expect(screen.getByText('No result seen')).toBeTruthy()
  })
})
