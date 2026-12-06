import React, { useState } from 'react'
import { gql, useMutation, useQuery } from 'urql'
import {
  Alert,
  Button,
  Card,
  CardContent,
  Stack,
  TextField,
  Typography,
} from '@mui/material'

const query = gql`
  query IntegrationKeyExpiryRecipients(
    $target: IntegrationKeyExpiryRecipientTarget!
  ) {
    integrationKeyExpiryRecipients(target: $target) {
      revision
      recipients {
        address
        allowed
      }
    }
  }
`

const mutation = gql`
  mutation SetIntegrationKeyExpiryRecipients(
    $target: IntegrationKeyExpiryRecipientTarget!
    $revision: Int!
    $addresses: [String!]!
  ) {
    setIntegrationKeyExpiryRecipients(
      target: $target
      revision: $revision
      addresses: $addresses
    ) {
      revision
      recipients {
        address
        allowed
      }
    }
  }
`

type Target = { scope: 'organization' | 'service'; id: string }
type Recipients = {
  revision: number
  recipients: { address: string; allowed: boolean }[]
}
const queryContext = { suspense: false }

export default function IntegrationKeyExpiryRecipients({
  id,
  scope,
}: Target): JSX.Element {
  const target = { id, scope }
  const [{ data, fetching, error }, refresh] = useQuery<{
    integrationKeyExpiryRecipients: Recipients
  }>({
    query,
    variables: { target },
    context: queryContext,
    requestPolicy: 'network-only',
  })
  const [{ fetching: saving }, save] = useMutation<{
    setIntegrationKeyExpiryRecipients: Recipients
  }>(mutation)
  const [draft, setDraft] = useState<{ text: string; revision: number } | null>(
    null,
  )
  const [failure, setFailure] = useState(false)
  const [saved, setSaved] = useState<Recipients | null>(null)
  const remote = data?.integrationKeyExpiryRecipients
  const current =
    saved && (!remote || saved.revision > remote.revision) ? saved : remote
  const invalid = current?.recipients.filter((entry) => !entry.allowed)
  const discardDraft = (): void => {
    setDraft(null)
    setFailure(false)
    refresh({ requestPolicy: 'network-only' })
  }
  const submit = async (): Promise<void> => {
    if (!draft || saving) return
    const addresses = draft.text
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
    const result = await save({ target, revision: draft.revision, addresses })
    const updated = result.data?.setIntegrationKeyExpiryRecipients
    if (result.error || !updated) {
      setFailure(true)
      return
    }
    setSaved(updated)
    discardDraft()
  }
  return (
    <Card>
      <CardContent>
        <Stack spacing={2}>
          <Typography variant='h6'>
            {scope === 'organization'
              ? 'Organization integration key expiry recipients'
              : 'Integration key expiry recipients'}
          </Typography>
          <Typography variant='body2'>
            Configure additional email addresses for expiry reminders. Eligible
            administrators and configured recipients at other applicable levels
            also receive reminders. Universal key reminders use addresses
            configured by administrators in the key’s Home Organization.
          </Typography>
          {error && (
            <Alert severity='warning'>
              Recipient settings could not be loaded.
            </Alert>
          )}
          {invalid && invalid.length > 0 && (
            <Alert severity='warning'>
              These addresses no longer match the allowed email domains:{' '}
              {invalid.map((entry) => entry.address).join(', ')}.
            </Alert>
          )}
          {failure && (
            <Alert severity='error'>
              Changes could not be saved. Check the allowed domains or reload if
              another administrator updated the recipients.
            </Alert>
          )}
          {current && !error && (
            <TextField
              multiline
              minRows={2}
              label='Email addresses'
              helperText='One address per line, up to 32. Leave empty to remove all addresses.'
              value={
                draft?.text ??
                current.recipients.map((entry) => entry.address).join('\n')
              }
              onChange={(event) =>
                setDraft({
                  text: event.target.value,
                  revision: draft?.revision ?? current.revision,
                })
              }
              disabled={saving}
            />
          )}
          <Stack direction='row' spacing={1}>
            <Button
              variant='contained'
              disabled={!draft || saving || !!error}
              onClick={submit}
            >
              Save recipients
            </Button>
            <Button disabled={saving || fetching} onClick={discardDraft}>
              Reload recipients
            </Button>
          </Stack>
        </Stack>
      </CardContent>
    </Card>
  )
}
