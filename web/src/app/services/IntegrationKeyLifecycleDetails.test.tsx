import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import IntegrationKeyLifecycleDetails from './IntegrationKeyLifecycleDetails'
import { IntegrationKeyLifecycle } from '../../schema'

const timestamps = {
  createdAt: '2026-01-01T00:00:00Z',
  expiresAt: '2026-04-01T00:00:00Z',
}

function details(
  status: IntegrationKeyLifecycle['status'],
  remainingSeconds: number,
  lastUsedAt?: string,
): string {
  return renderToStaticMarkup(
    <IntegrationKeyLifecycleDetails
      lifecycle={{ ...timestamps, status, remainingSeconds, lastUsedAt }}
    />,
  )
}

test('warns when a valid key is nearing expiration', () => {
  const view = details('expiring', 14 * 24 * 60 * 60)
  expect(view).toContain('Expiring')
  expect(view).toContain('14d 0h')
  expect(view).toContain('Create a replacement key')
  expect(view).not.toContain('Last used')
})

test.each(['expired', 'revoked'] as const)(
  'shows %s without a replacement warning',
  (status) => {
    const view = details(status, 0)
    expect(view).toContain(status === 'expired' ? 'Expired' : 'Revoked')
    expect(view).not.toContain('Create a replacement key')
  },
)

test('shows last used only with a timestamp', () => {
  const view = details('active', 1, '2026-03-31T23:59:59Z')
  expect(view).toContain('Active')
  expect(view).toContain('Less than a minute')
  expect(view).toContain('Last used')
  expect(view).toContain('2026-03-31T23:59:59Z')
})
