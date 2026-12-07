import React, { useState } from 'react'
import {
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from '@mui/material'
import {
  directoryRequest,
  useDirectoryQuery,
  DirectoryQueryResult,
} from './request'

const query = `
  query MyDirectoryPublications {
    myContactDirectoryPublications { contactMethodID state reason purpose availablePurposes }
  }
`
const update = `
  mutation SetContactDirectoryPublication($id: ID!, $purpose: ContactDirectoryPurpose) {
    setMyContactDirectoryPublication(contactMethodID: $id, purpose: $purpose) { contactMethodID state }
  }
`

export type ContactPublication = {
  contactMethodID: string
  state: string
  reason?: string
  purpose?: string
  availablePurposes: string[]
}

const purposeText: Record<string, string> = {
  office_phone: 'Office phone',
  work_mobile: 'Work mobile',
  on_call_phone: 'On-call phone',
  work_email: 'Work email',
}
const stateText: Record<string, string> = {
  published: 'Published',
  not_published: 'Not published',
  ineligible: 'Ineligible',
  temporarily_hidden: 'Temporarily hidden',
  reconfirmation_required: 'Reconfirmation required',
}
const reasonText: Record<string, string> = {
  authority_changed: 'Your organization authority changed.',
  private: 'The contact method is private.',
  unsupported: 'This contact method type cannot be published.',
  verify: 'Current verification is required.',
  address_policy: 'The address does not meet the Directory policy.',
  global_pause: 'New Directory publication is paused.',
}

export function useContactPublications(
  owner: string,
  refresh: number,
  enabled: boolean,
): DirectoryQueryResult<{
  myContactDirectoryPublications: ContactPublication[]
}> {
  return useDirectoryQuery<{
    myContactDirectoryPublications: ContactPublication[]
  }>(query, {}, owner, refresh, enabled)
}

export function ContactDirectoryAction({
  item,
  verify,
  refresh,
  reportFailure,
}: {
  item: ContactPublication
  verify: () => void
  refresh: () => void
  reportFailure: () => void
}): React.JSX.Element {
  const [open, setOpen] = useState(false)
  const [purpose, setPurpose] = useState('')
  const [busy, setBusy] = useState(false)
  const save = async (value?: string): Promise<void> => {
    setBusy(true)
    try {
      await directoryRequest(update, {
        id: item.contactMethodID,
        purpose: value || null,
      })
      setOpen(false)
    } catch {
      reportFailure()
    } finally {
      setBusy(false)
      refresh()
    }
  }
  return (
    <Stack spacing={1}>
      <Typography variant='caption'>
        Directory · {stateText[item.state]}
        {item.reason && reasonText[item.reason]
          ? ' · ' + reasonText[item.reason]
          : ''}
      </Typography>
      {item.reason === 'verify' && (
        <Button size='small' onClick={verify}>
          Verify for directory
        </Button>
      )}
      {item.availablePurposes.length > 0 && (
        <Button
          size='small'
          disabled={busy}
          onClick={() => {
            setPurpose(item.availablePurposes[0])
            setOpen(true)
          }}
        >
          {item.state === 'reconfirmation_required'
            ? 'Reconfirm publication'
            : item.purpose
              ? 'Confirm publication settings'
              : 'Publish'}
        </Button>
      )}
      {item.purpose && (
        <Button size='small' disabled={busy} onClick={() => save()}>
          Withdraw publication
        </Button>
      )}
      <Dialog
        open={open}
        onClose={() => {
          if (!busy) setOpen(false)
        }}
      >
        <DialogTitle>Share this contact method?</DialogTitle>
        <DialogContent>
          <Typography>
            Signed-in colleagues can see this address while you are listed on a
            published on-call schedule.
          </Typography>
          <TextField
            select
            label='Purpose'
            value={purpose}
            fullWidth
            margin='normal'
            onChange={(event) => setPurpose(event.target.value)}
          >
            {item.availablePurposes.map((option) => (
              <MenuItem key={option} value={option}>
                {purposeText[option]}
              </MenuItem>
            ))}
          </TextField>
        </DialogContent>
        <DialogActions>
          <Button disabled={busy} onClick={() => setOpen(false)}>
            Cancel
          </Button>
          <Button disabled={busy || !purpose} onClick={() => save(purpose)}>
            Confirm publication
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  )
}
