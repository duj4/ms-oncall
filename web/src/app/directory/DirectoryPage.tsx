import React, { useEffect, useState } from 'react'
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from '@mui/material'
import { useSessionInfo } from '../util/RequireConfig'
import { useDirectoryQuery } from './request'
import { directoryContactLink } from './contactLink'

const searchQuery = `
  query DirectoryOrganizations($search: String!, $after: String) {
    onCallDirectoryOrganizations(search: $search, after: $after) {
      organizations { locator displayName }
      nextCursor
    }
  }
`

const detailQuery = `
  query DirectoryToday($locator: ID!, $after: String) {
    onCallDirectory(locator: $locator, after: $after) {
      organization { locator displayName }
      localDate timeZone asOf nextDay nextCursor
      people {
        displayKey displayName onCallNow
        intervals { start end startConfirmed onCallNow }
        contacts { address label purpose }
      }
    }
  }
`

type Organization = { locator: string; displayName: string }
type DirectoryContact = { address: string; label: string; purpose: string }
type Interval = {
  start: string
  end?: string
  startConfirmed: boolean
  onCallNow: boolean
}
type Person = {
  displayKey: string
  displayName: string
  onCallNow: boolean
  intervals: Interval[]
  contacts: DirectoryContact[]
}
type Directory = {
  organization: Organization
  localDate: string
  timeZone: string
  asOf: string
  nextDay: string
  nextCursor?: string
  people: Person[]
}

function DirectoryPerson({
  person,
  timeZone,
}: {
  person: Person
  timeZone: string
}): React.JSX.Element {
  const [status, setStatus] = useState('')
  const time = new Intl.DateTimeFormat(undefined, {
    timeZone,
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    second: '2-digit',
    timeZoneName: 'shortOffset',
  })
  return (
    <Card variant='outlined'>
      <CardContent>
        <Typography variant='h6' component='h3'>
          {person.displayName}
        </Typography>
        {person.intervals.map((span, i) => (
          <Typography key={span.start + ':' + i}>
            {span.onCallNow ? 'On call now' : 'Upcoming'} ·{' '}
            {span.startConfirmed
              ? time.format(new Date(span.start))
              : 'Confirmed at ' + time.format(new Date(span.start))}
            {' – '}
            {span.end ? time.format(new Date(span.end)) : 'end unconfirmed'}
          </Typography>
        ))}
        {!person.contacts.length && (
          <Typography color='text.secondary'>
            No published contact methods
          </Typography>
        )}
        {person.contacts.map((contact) => {
          const href = directoryContactLink(contact)
          return (
            <Stack
              key={contact.purpose + contact.address}
              direction={{ xs: 'column', sm: 'row' }}
              spacing={1}
            >
              <Typography>{contact.label}</Typography>
              {href ? (
                <a href={href}>{contact.address}</a>
              ) : (
                <Typography>{contact.address}</Typography>
              )}
              <Button
                size='small'
                onClick={() => {
                  navigator.clipboard
                    ?.writeText(contact.address)
                    .then(() => setStatus('Copied'))
                    .catch(() => setStatus('Copy unavailable'))
                }}
              >
                Copy
              </Button>
            </Stack>
          )
        })}
        <Typography role='status' variant='caption'>
          {status}
        </Typography>
      </CardContent>
    </Card>
  )
}

export default function DirectoryPage(): React.JSX.Element {
  const { userID } = useSessionInfo()
  const [input, setInput] = useState('')
  const [search, setSearch] = useState('')
  const [selection, setSelection] = useState<Organization>()
  const [searchCursor, setSearchCursor] = useState<string>()
  const [pageCursor, setPageCursor] = useState<string>()
  const [refresh, setRefresh] = useState(0)
  useEffect(() => {
    const timer = window.setTimeout(() => {
      setSearch(input)
      setSearchCursor(undefined)
    }, 225)
    return () => window.clearTimeout(timer)
  }, [input])
  const organizations = useDirectoryQuery<{
    onCallDirectoryOrganizations: {
      organizations: Organization[]
      nextCursor?: string
    }
  }>(searchQuery, { search, after: searchCursor }, userID, refresh)
  const detail = useDirectoryQuery<{ onCallDirectory: Directory }>(
    detailQuery,
    { locator: selection?.locator, after: pageCursor },
    userID,
    refresh,
    Boolean(selection) && !organizations.failed,
  )
  const directory = detail.data?.onCallDirectory
  const nextDay = directory?.nextDay
  useEffect(() => {
    if (!nextDay) return
    const until = new Date(nextDay).getTime() - Date.now()
    if (until < 0) return
    const timer = window.setTimeout(() => {
      setPageCursor(undefined)
      setRefresh((value) => value + 1)
    }, until + 100)
    return () => window.clearTimeout(timer)
  }, [nextDay])
  const page = organizations.data?.onCallDirectoryOrganizations
  const options =
    page?.organizations.filter((org) => org.locator !== selection?.locator) ||
    []
  return (
    <Stack spacing={2} maxWidth={900} sx={{ overflowWrap: 'anywhere' }}>
      <Typography variant='h4' component='h1'>
        On-Call Directory
      </Typography>
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}>
        <TextField
          label='Search organizations'
          size='small'
          value={input}
          onChange={(event) => setInput(event.target.value)}
        />
        <TextField
          select
          label='Organization'
          size='small'
          sx={{ minWidth: 220 }}
          value={selection?.locator || ''}
          onChange={(event) => {
            const next = options.find(
              (org) => org.locator === event.target.value,
            )
            if (next) setSelection(next)
            setPageCursor(undefined)
          }}
        >
          <MenuItem value='' disabled>
            Select an organization
          </MenuItem>
          {selection && (
            <MenuItem value={selection.locator}>
              {selection.displayName}
            </MenuItem>
          )}
          {options.map((org) => (
            <MenuItem key={org.locator} value={org.locator}>
              {org.displayName}
            </MenuItem>
          ))}
        </TextField>
        <Button
          onClick={() => {
            setSearchCursor(undefined)
            setPageCursor(undefined)
            setRefresh((value) => value + 1)
          }}
        >
          Refresh
        </Button>
      </Stack>
      {page?.nextCursor && (
        <Box>
          <Button onClick={() => setSearchCursor(page.nextCursor)}>
            More organizations
          </Button>
        </Box>
      )}
      {(organizations.loading || detail.loading) && (
        <CircularProgress size={24} aria-label='Loading directory' />
      )}
      {(organizations.failed || detail.failed) && (
        <Alert severity='error'>
          The on-call directory is unavailable. Refresh to try again.
        </Alert>
      )}
      {detail.organizationUnavailable && (
        <Alert severity='info'>
          This organization is no longer available in the directory.
        </Alert>
      )}
      {page?.organizations.length === 0 && (
        <Typography>No matching published organizations</Typography>
      )}
      {directory && (
        <React.Fragment>
          <Typography>
            {directory.organization.displayName} · {directory.localDate} ·{' '}
            {directory.timeZone}
          </Typography>
          <Typography color='text.secondary'>
            As of{' '}
            {new Date(directory.asOf).toLocaleTimeString(undefined, {
              timeZone: directory.timeZone,
            })}
          </Typography>
          {directory.people.length === 0 &&
            (pageCursor ? (
              <Stack spacing={1}>
                <Typography>No more people on this page.</Typography>
                <Button onClick={() => setPageCursor(undefined)}>
                  Return to first page
                </Button>
              </Stack>
            ) : (
              <Typography>
                No published shifts for this organization today.
              </Typography>
            ))}
          {[true, false].map((active) => {
            const people = directory.people.filter(
              (person) => person.onCallNow === active,
            )
            if (!people.length) return null
            return (
              <Stack key={String(active)} spacing={1}>
                <Typography variant='h5' component='h2'>
                  {active ? 'On Call Now' : 'Upcoming'}
                </Typography>
                {people.map((person) => (
                  <DirectoryPerson
                    key={person.displayKey}
                    person={person}
                    timeZone={directory.timeZone}
                  />
                ))}
              </Stack>
            )
          })}
          {directory.nextCursor && (
            <Box>
              <Button onClick={() => setPageCursor(directory.nextCursor)}>
                More people
              </Button>
            </Box>
          )}
        </React.Fragment>
      )}
    </Stack>
  )
}
