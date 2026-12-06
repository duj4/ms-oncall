import React, { useState } from 'react'
import { gql, useClient, useQuery } from 'urql'
import {
  Alert,
  Button,
  Card,
  CardContent,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  Grid,
  Stack,
  TextField,
  Typography,
} from '@mui/material'
import type {
  CurrentOrganizationContext,
  MemberPersonalKey,
  PersonalKey,
  PersonalKeyStatus,
} from '../../schema'
import IntegrationKeyLifetimeField from '../services/IntegrationKeyLifetimeField'
import { sessionRequestHeaders } from '../sessionLifecycle'

const identityQuery = gql`
  query PersonalKeyManagementIdentity {
    currentOrganizationContext {
      userID
      homeClassification
      homeOrgRole
      isPlatformAdmin
    }
  }
`

const ownQuery = gql`
  query OwnPersonalKeys {
    personalKeys {
      id
      name
      createdAt
      expiresAt
      remainingSeconds
      status
      lastUsedAt
      revokedAt
    }
  }
`

const memberQuery = gql`
  query MemberPersonalKeys($userID: ID!) {
    memberPersonalKeys(userID: $userID) {
      id
      createdAt
      expiresAt
      status
    }
  }
`

const createMutation = gql`
  mutation CreatePersonalKey($name: String!, $days: Int!) {
    createPersonalKey(name: $name, lifetimeDays: $days) {
      key {
        id
        expiresAt
      }
      token
    }
  }
`

const revokeMutation = gql`
  mutation RevokePersonalKey($id: ID!, $userID: ID) {
    revokePersonalKey(id: $id, userID: $userID)
  }
`

const queryContext = { suspense: false }
const noStore = {
  fetchOptions: () => ({
    cache: 'no-store' as const,
    headers: sessionRequestHeaders(),
  }),
}

const statusLabels: Record<PersonalKeyStatus, string> = {
  ACTIVE: 'Active',
  EXPIRING: 'Expiring',
  EXPIRED: 'Expired',
  INVALIDATED: 'Invalidated',
  REVOKED: 'Revoked',
}

const dateTime = new Intl.DateTimeFormat(undefined, {
  dateStyle: 'medium',
  timeStyle: 'short',
})

function remaining(seconds: number): string {
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`
  if (hours > 0) return `${hours}h`
  if (seconds === 0) return '0 min'
  return `${Math.ceil(seconds / 60)} min`
}

function CreateKeyDialog(props: {
  onClose: () => void
  onRefresh: () => void
}): React.JSX.Element {
  const client = useClient()
  const [name, setName] = useState('')
  const [days, setDays] = useState(90)
  const [pending, setPending] = useState(false)
  const [unknown, setUnknown] = useState(false)
  const [receipt, setReceipt] = useState<{
    token: string
    key: { expiresAt: string }
  } | null>(null)
  const valid =
    name.trim().length > 0 && Number.isInteger(days) && days >= 1 && days <= 180

  async function create(): Promise<void> {
    if (pending || unknown || !valid) return
    setPending(true)
    try {
      const result = await client
        .mutation<{
          createPersonalKey: typeof receipt
        }>(createMutation, { name: name.trim(), days }, noStore)
        .toPromise()
      const created = result.data?.createPersonalKey
      if (result.error || !created?.token) setUnknown(true)
      else setReceipt(created)
    } catch {
      setUnknown(true)
    } finally {
      setPending(false)
      props.onRefresh()
    }
  }

  return (
    <Dialog
      open
      fullWidth
      maxWidth='sm'
      onClose={() => {
        if (!pending && receipt === null) props.onClose()
      }}
      aria-labelledby='personal-key-create-title'
    >
      <form
        onSubmit={(event) => {
          event.preventDefault()
          return create()
        }}
      >
        <DialogTitle id='personal-key-create-title'>
          {receipt ? 'Personal API Key created' : 'Create Personal API Key'}
        </DialogTitle>
        <DialogContent>
          {receipt ? (
            <Stack spacing={2}>
              <Alert severity='info'>
                Copy the key now. This is the only time it is shown.
              </Alert>
              <TextField
                fullWidth
                label='Personal API Key'
                value={receipt.token}
                InputProps={{ readOnly: true }}
                onFocus={(event) => event.target.select()}
              />
              <Typography>
                Expires {dateTime.format(new Date(receipt.key.expiresAt))} (
                {days} days)
              </Typography>
              <Typography>
                Use the key in the Authorization header as a Bearer credential.
              </Typography>
            </Stack>
          ) : (
            <Stack spacing={2} sx={{ pt: 1 }}>
              {unknown && (
                <Alert severity='error'>
                  Could not confirm creation. Check the key list before trying
                  again.
                </Alert>
              )}
              <TextField
                disabled={pending || unknown}
                required
                label='Name'
                value={name}
                inputProps={{ maxLength: 100 }}
                onChange={(event) => setName(event.target.value)}
              />
              <IntegrationKeyLifetimeField
                days={days}
                disabled={pending || unknown}
                onChange={setDays}
              />
            </Stack>
          )}
        </DialogContent>
        <DialogActions>
          <Button disabled={pending} onClick={props.onClose}>
            {receipt ? 'Done' : unknown ? 'Check key list' : 'Cancel'}
          </Button>
          {!receipt && !unknown && (
            <Button type='submit' disabled={pending || !valid}>
              Create key
            </Button>
          )}
        </DialogActions>
      </form>
    </Dialog>
  )
}

function KeyList(props: {
  userID: string
  own: boolean
}): React.JSX.Element | null {
  const client = useClient()
  const [create, setCreate] = useState(false)
  const [target, setTarget] = useState<string | null>(null)
  const [revoking, setRevoking] = useState(false)
  const [revokeError, setRevokeError] = useState(false)
  const [{ data, error, fetching }, refresh] = useQuery<{
    personalKeys?: PersonalKey[]
    memberPersonalKeys?: MemberPersonalKey[]
  }>({
    query: props.own ? ownQuery : memberQuery,
    variables: props.own ? {} : { userID: props.userID },
    context: queryContext,
    requestPolicy: 'network-only',
  })
  if (!props.own && !data?.memberPersonalKeys) return null
  const keys: (PersonalKey | MemberPersonalKey)[] =
    (props.own ? data?.personalKeys : data?.memberPersonalKeys) ?? []
  function refreshList(): void {
    refresh({ requestPolicy: 'network-only' })
  }

  async function revoke(): Promise<void> {
    if (revoking || target === null) return
    setRevoking(true)
    setRevokeError(false)
    try {
      const result = await client
        .mutation<{
          revokePersonalKey: boolean
        }>(
          revokeMutation,
          { id: target, userID: props.own ? null : props.userID },
          noStore,
        )
        .toPromise()
      if (result.error || !result.data?.revokePersonalKey) setRevokeError(true)
      else setTarget(null)
    } catch {
      setRevokeError(true)
    } finally {
      setRevoking(false)
      refreshList()
    }
  }

  return (
    <Grid item xs={12}>
      <Card>
        <CardContent>
          <Stack spacing={2}>
            <Typography variant='h6' component='h2'>
              Personal API Keys
            </Typography>
            {props.own && (
              <React.Fragment>
                <Typography variant='body2'>
                  To replace a key, create a new one, update your client, and
                  verify a GraphQL request before revoking the old key.
                </Typography>
                <Button
                  sx={{ alignSelf: 'flex-start' }}
                  onClick={() => setCreate(true)}
                >
                  Create key
                </Button>
              </React.Fragment>
            )}
            {error && (
              <Alert
                severity='error'
                action={<Button onClick={refreshList}>Retry</Button>}
              >
                Could not load Personal API Keys.
              </Alert>
            )}
            {fetching && <Typography role='status'>Loading keys…</Typography>}
            {!fetching && !error && keys.length === 0 && (
              <Typography>No Personal API Keys.</Typography>
            )}
            {!error &&
              keys.map((key) => (
                <Stack key={key.id} spacing={1}>
                  <Divider />
                  <Stack direction='row' spacing={1} alignItems='center'>
                    {'name' in key && (
                      <Typography fontWeight='medium'>{key.name}</Typography>
                    )}
                    <Chip
                      size='small'
                      label={statusLabels[key.status]}
                      color={key.status === 'EXPIRING' ? 'warning' : 'default'}
                    />
                  </Stack>
                  <Typography variant='body2' sx={{ overflowWrap: 'anywhere' }}>
                    ID {key.id}
                  </Typography>
                  <Typography variant='body2'>
                    Created {dateTime.format(new Date(key.createdAt))}
                  </Typography>
                  <Typography variant='body2'>
                    Expires {dateTime.format(new Date(key.expiresAt))}
                  </Typography>
                  {'name' in key && (
                    <React.Fragment>
                      <Typography variant='body2'>
                        Time remaining{' '}
                        {remaining(
                          key.status === 'ACTIVE' || key.status === 'EXPIRING'
                            ? key.remainingSeconds
                            : 0,
                        )}
                      </Typography>
                      <Typography variant='body2'>
                        Last used{' '}
                        {key.lastUsedAt
                          ? dateTime.format(new Date(key.lastUsedAt))
                          : 'No recorded use'}
                      </Typography>
                      {key.revokedAt && (
                        <Typography variant='body2'>
                          Revoked {dateTime.format(new Date(key.revokedAt))}
                        </Typography>
                      )}
                    </React.Fragment>
                  )}
                  {key.status !== 'REVOKED' && (
                    <Button
                      sx={{ alignSelf: 'flex-start' }}
                      color='error'
                      aria-label={`Revoke ${'name' in key ? key.name : key.id}`}
                      onClick={() => {
                        setRevokeError(false)
                        setTarget(key.id)
                      }}
                    >
                      Revoke
                    </Button>
                  )}
                </Stack>
              ))}
          </Stack>
        </CardContent>
      </Card>
      {create && (
        <CreateKeyDialog
          onClose={() => setCreate(false)}
          onRefresh={refreshList}
        />
      )}
      <Dialog
        open={target !== null}
        onClose={() => {
          if (!revoking) setTarget(null)
        }}
      >
        <DialogTitle>Revoke Personal API Key?</DialogTitle>
        <DialogContent>
          <Typography>
            Clients using this key will lose access. Revocation is permanent.
          </Typography>
          {revokeError && (
            <Alert severity='error'>
              Could not confirm revocation. Review the refreshed list or retry.
            </Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button disabled={revoking} onClick={() => setTarget(null)}>
            Cancel
          </Button>
          <Button
            color='error'
            disabled={revoking}
            onClick={() => {
              return revoke()
            }}
          >
            Revoke key
          </Button>
        </DialogActions>
      </Dialog>
    </Grid>
  )
}

export default function PersonalKeyManagement(props: {
  userID: string
  own: boolean
}): React.JSX.Element | null {
  const [{ data }] = useQuery<{
    currentOrganizationContext: Pick<
      CurrentOrganizationContext,
      'userID' | 'homeClassification' | 'homeOrgRole' | 'isPlatformAdmin'
    >
  }>({
    query: identityQuery,
    context: queryContext,
    requestPolicy: 'network-only',
  })
  const actor = data?.currentOrganizationContext
  if (!actor || (actor.userID === props.userID) !== props.own) return null
  if (
    props.own
      ? actor.homeClassification !== 'NORMAL' && !actor.isPlatformAdmin
      : actor.homeClassification !== 'NORMAL' ||
        actor.homeOrgRole !== 'ORG_ADMIN' ||
        actor.isPlatformAdmin
  )
    return null

  return <KeyList key={props.userID} {...props} />
}
