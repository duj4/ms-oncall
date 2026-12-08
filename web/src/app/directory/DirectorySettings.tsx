import React, { useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Checkbox,
  FormControlLabel,
  Stack,
  TextField,
  Typography,
} from '@mui/material'
import { useSessionInfo } from '../util/RequireConfig'
import { directoryRequest, useDirectoryQuery } from './request'

const platformQuery =
  'query DirectoryPlatform { onCallDirectoryPlatformSettings { enabled allowedWorkDomains revision } }'
const platformSave = `
  mutation SetDirectoryPlatform($enabled: Boolean!, $domains: [String!]!) {
    setOnCallDirectoryPlatformSettings(enabled: $enabled, allowedWorkDomains: $domains) { enabled allowedWorkDomains revision }
  }
`
const organizationQuery = `
  query DirectoryOrganizationSettings {
    onCallDirectoryOrganizationSettings {
      enabled platformEnabled schedules { id name published }
    }
  }
`
const organizationSave =
  'mutation SetDirectoryOrganization($enabled: Boolean!) { setOnCallDirectoryOrganizationEnabled(enabled: $enabled) }'
const scheduleSave =
  'mutation SetDirectorySchedules($ids: [ID!]!) { setOnCallDirectorySchedules(scheduleIDs: $ids) }'

export function DirectoryPlatformSettings(): React.JSX.Element {
  const { userID } = useSessionInfo()
  const [refresh, setRefresh] = useState(0)
  const [enabled, setEnabled] = useState(false)
  const [domains, setDomains] = useState('')
  const [dirty, setDirty] = useState(false)
  const [loading, setLoading] = useState(false)
  const [message, setMessage] = useState('')
  const result = useDirectoryQuery<{
    onCallDirectoryPlatformSettings: {
      enabled: boolean
      allowedWorkDomains: string[]
      revision: number
    }
  }>(platformQuery, {}, userID, refresh)
  const settings = result.data?.onCallDirectoryPlatformSettings
  useEffect(() => {
    if (settings && !dirty) {
      setEnabled(settings.enabled)
      setDomains(settings.allowedWorkDomains.join('\n'))
    }
  }, [settings, dirty])
  const save = async (): Promise<void> => {
    setLoading(true)
    setMessage('')
    try {
      await directoryRequest(platformSave, {
        enabled,
        domains: domains.split(/\s+/).filter(Boolean),
      })
      setMessage('Directory platform settings saved.')
    } catch {
      setMessage('Save could not be confirmed. Check the current settings.')
    } finally {
      setDirty(false)
      setLoading(false)
      setRefresh((value) => value + 1)
    }
  }
  return (
    <Stack spacing={2} maxWidth={560}>
      <Typography variant='h5' component='h2'>
        On-Call Directory
      </Typography>
      {result.failed && (
        <Alert severity='error'>Platform settings are unavailable.</Alert>
      )}
      {settings && (
        <React.Fragment>
          <FormControlLabel
            label='Enable On-Call Directory'
            control={
              <Checkbox
                checked={enabled}
                disabled={loading}
                onChange={(event) => {
                  setDirty(true)
                  setEnabled(event.target.checked)
                }}
              />
            }
          />
          {!settings.enabled && (
            <Alert severity='info'>
              Directory search and new publication are paused. Existing
              selections are kept and can still be withdrawn.
            </Alert>
          )}
          <TextField
            label='Directory Allowed Work Domains'
            multiline
            minRows={3}
            value={domains}
            disabled={loading}
            onChange={(event) => {
              setDirty(true)
              setDomains(event.target.value)
            }}
          />
          <Button
            variant='contained'
            disabled={loading || !dirty}
            onClick={() => save()}
          >
            Save Directory settings
          </Button>
        </React.Fragment>
      )}
      <Typography role='status'>{message}</Typography>
    </Stack>
  )
}

export function DirectoryOrganizationSettings(): React.JSX.Element {
  const { userID } = useSessionInfo()
  const [refresh, setRefresh] = useState(0)
  const [chosen, setChosen] = useState<string[]>([])
  const [dirty, setDirty] = useState(false)
  const [loading, setLoading] = useState(false)
  const [message, setMessage] = useState('')
  const result = useDirectoryQuery<{
    onCallDirectoryOrganizationSettings: {
      enabled: boolean
      platformEnabled: boolean
      schedules: { id: string; name: string; published: boolean }[]
    }
  }>(organizationQuery, {}, userID, refresh)
  const settings = result.data?.onCallDirectoryOrganizationSettings
  useEffect(() => {
    if (settings && !dirty)
      setChosen(
        settings.schedules
          .filter((schedule) => schedule.published)
          .map((schedule) => schedule.id),
      )
  }, [settings, dirty])
  const save = async (
    query: string,
    variables: Record<string, unknown>,
  ): Promise<void> => {
    setLoading(true)
    setMessage('')
    try {
      await directoryRequest(query, variables)
      setMessage('Publication settings saved.')
    } catch {
      setMessage('Save could not be confirmed. Check the current settings.')
    } finally {
      setLoading(false)
      setDirty(false)
      setRefresh((value) => value + 1)
    }
  }
  return (
    <Stack spacing={2} maxWidth={650}>
      <Typography variant='h4' component='h1'>
        Organization Directory
      </Typography>
      {result.failed && (
        <Alert severity='error'>
          Organization publication settings are unavailable.
        </Alert>
      )}
      {settings && (
        <React.Fragment>
          {!settings.platformEnabled && (
            <Alert severity='info'>
              New publication is paused. You can still remove schedules or turn
              off publication.
            </Alert>
          )}
          <FormControlLabel
            label='Enable Organization Directory'
            control={
              <Checkbox
                checked={settings.enabled}
                disabled={
                  loading || (!settings.enabled && !settings.platformEnabled)
                }
                onChange={(event) => {
                  const turnOn = event.target.checked
                  if (
                    !turnOn &&
                    !window.confirm(
                      'Turn off publication and clear all selected schedules?',
                    )
                  )
                    return
                  save(organizationSave, { enabled: turnOn })
                }}
              />
            }
          />
          <Typography variant='h6' component='h2'>
            Published Schedules
          </Typography>
          {settings.schedules.length === 0 && (
            <Typography>No schedules are available.</Typography>
          )}
          {settings.schedules.map((schedule) => (
            <FormControlLabel
              key={schedule.id}
              label={schedule.name}
              control={
                <Checkbox
                  checked={chosen.includes(schedule.id)}
                  disabled={
                    loading ||
                    !settings.enabled ||
                    (!settings.platformEnabled && !schedule.published) ||
                    (!chosen.includes(schedule.id) && chosen.length >= 32)
                  }
                  onChange={(event) => {
                    const selected = event.target.checked
                    setDirty(true)
                    setChosen((previous) =>
                      selected
                        ? [...previous, schedule.id]
                        : previous.filter((id) => id !== schedule.id),
                    )
                  }}
                />
              }
            />
          ))}
          <Button
            variant='contained'
            disabled={!dirty || loading}
            onClick={() => save(scheduleSave, { ids: chosen })}
          >
            Save published schedules
          </Button>
        </React.Fragment>
      )}
      <Typography role='status'>{message}</Typography>
    </Stack>
  )
}
