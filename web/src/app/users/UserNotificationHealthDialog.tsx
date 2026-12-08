import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  List,
  ListItem,
  ListItemText,
  Stack,
  Typography,
} from '@mui/material'
import React from 'react'
import { gql, useQuery } from 'urql'
import { UserNotificationHealth } from '../../schema'

const query = gql`
  query UserNotificationHealth($userID: ID!) {
    userNotificationHealth(userID: $userID) {
      applicable
      hasNotificationRules
      hasConfiguredRoute
      contactMethods {
        type
        disabled
        pending
        hasRule
        verification
        provider
      }
    }
  }
`

const context = { suspense: false }

export default function UserNotificationHealthDialog(props: {
  userID: string
  name: string
  onClose: () => void
}): JSX.Element {
  const [result] = useQuery<{
    userNotificationHealth: UserNotificationHealth | null
  }>({
    query,
    variables: { userID: props.userID },
    requestPolicy: 'network-only',
    context,
  })
  const health = result.data?.userNotificationHealth

  return (
    <Dialog open onClose={props.onClose} fullWidth maxWidth='sm'>
      <DialogTitle>{props.name} · Notification Health</DialogTitle>
      <DialogContent>
        {result.fetching || result.stale ? (
          <Typography>Loading notification configuration…</Typography>
        ) : result.error || !health ? (
          <Alert severity='error'>Notification health is unavailable.</Alert>
        ) : !health.applicable ? (
          <Typography>Not applicable outside a Normal Organization.</Typography>
        ) : (
          <Stack spacing={1}>
            <Typography>
              {health.hasNotificationRules
                ? 'Notification rules configured'
                : 'No notification rules configured'}
            </Typography>
            <Typography>
              {health.hasConfiguredRoute
                ? 'At least one route meets configuration checks'
                : 'No route meets configuration checks'}
            </Typography>
            <Typography color='text.secondary'>
              Provider availability and delivery status are unknown.
            </Typography>
            {health.contactMethods.length === 0 ? (
              <Typography>No contact methods configured.</Typography>
            ) : (
              <List dense>
                {health.contactMethods.map((method, index) => (
                  <ListItem key={index}>
                    <ListItemText
                      primary={method.type}
                      secondary={[
                        method.disabled ? 'Disabled' : 'Enabled',
                        method.verification === 'UNKNOWN'
                          ? 'Verification unknown'
                          : 'Verification pending',
                        'Provider configuration: ' +
                          method.provider.toLowerCase(),
                        method.hasRule ? 'Rule configured' : 'No rule',
                      ].join(' · ')}
                    />
                  </ListItem>
                ))}
              </List>
            )}
          </Stack>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={props.onClose}>Close</Button>
      </DialogActions>
    </Dialog>
  )
}
