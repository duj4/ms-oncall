import React from 'react'
import { Chip, Stack, Typography } from '@mui/material'
import { IntegrationKeyLifecycle } from '../../schema'

const statusLabels = {
  active: 'Active',
  expiring: 'Expiring',
  expired: 'Expired',
  revoked: 'Revoked',
}

function remainingTime(seconds: number): string {
  if (seconds <= 0) return '0 minutes'
  const minutes = Math.floor(seconds / 60)
  if (minutes === 0) return 'Less than a minute'
  const days = Math.floor(minutes / (24 * 60))
  const hours = Math.floor((minutes / 60) % 24)
  if (days > 0) return `${days}d ${hours}h`
  return `${hours}h ${minutes % 60}m`
}

export default function IntegrationKeyLifecycleDetails({
  lifecycle,
}: {
  lifecycle: IntegrationKeyLifecycle
}): React.JSX.Element {
  const { status, createdAt, expiresAt, lastUsedAt, remainingSeconds } =
    lifecycle
  return (
    <Stack spacing={0.5} sx={{ mt: 1 }}>
      <span>
        <Chip
          size='small'
          label={statusLabels[status]}
          color={status === 'expiring' ? 'warning' : 'default'}
        />
      </span>
      <Typography variant='body2'>
        Created{' '}
        <time dateTime={createdAt}>{new Date(createdAt).toLocaleString()}</time>
      </Typography>
      <Typography variant='body2'>
        Expires{' '}
        <time dateTime={expiresAt}>{new Date(expiresAt).toLocaleString()}</time>
      </Typography>
      <Typography variant='body2'>
        Remaining {remainingTime(remainingSeconds)}
      </Typography>
      {lastUsedAt && (
        <Typography variant='body2'>
          Last used{' '}
          <time dateTime={lastUsedAt}>
            {new Date(lastUsedAt).toLocaleString()}
          </time>
        </Typography>
      )}
      {status === 'expiring' && (
        <Typography variant='body2'>
          Create a replacement key and update clients before expiration.
        </Typography>
      )}
    </Stack>
  )
}
