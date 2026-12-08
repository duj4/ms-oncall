import React, { Suspense, useState } from 'react'
import { gql, useQuery } from 'urql'
import { IconButton, Stack, TextField, Tooltip } from '@mui/material'
import MonitorHeartIcon from '@mui/icons-material/MonitorHeart'
import { UserAvatar } from '../util/avatars'
import UserPhoneNumberFilterContainer from './UserPhoneNumberFilterContainer'
import UserCreateDialog from './UserCreateDialog'
import { useSessionInfo } from '../util/RequireConfig'
import ListPageControls from '../lists/ListPageControls'
import Search from '../util/Search'
import { CurrentOrganizationContext, UserConnection } from '../../schema'
import { useURLParam } from '../actions'
import { FavoriteIcon } from '../util/SetFavoriteButton'
import { CompListItemNav, CompListItemText } from '../lists/CompListItems'
import AppLink from '../util/AppLink'
import UserNotificationHealthDialog from './UserNotificationHealthDialog'
import CompList from '../lists/CompList'

import { userListQuery as query } from './userListQuery'

const context = { suspense: false }

const authorityQuery = gql`
  query UserListNotificationHealthAuthority {
    currentOrganizationContext {
      userID
      homeClassification
      homeOrgRole
      isPlatformAdmin
    }
  }
`

function UserList({
  notificationHealthActorID,
}: {
  notificationHealthActorID?: string
}): JSX.Element {
  const { isAdmin, userID } = useSessionInfo()
  const notificationHealthOnly = !!notificationHealthActorID
  const [healthTarget, setHealthTarget] = useState<{
    id: string
    name: string
  } | null>(null)
  const [authority] = useQuery<{
    currentOrganizationContext: Pick<
      CurrentOrganizationContext,
      'userID' | 'homeClassification' | 'homeOrgRole' | 'isPlatformAdmin'
    >
  }>({ query: authorityQuery, requestPolicy: 'network-only', context })
  const actor = authority.data?.currentOrganizationContext
  const showHealth =
    !authority.error &&
    !authority.fetching &&
    !authority.stale &&
    actor?.userID === (notificationHealthActorID || userID) &&
    (actor.isPlatformAdmin ||
      (actor.homeClassification === 'NORMAL' &&
        actor.homeOrgRole === 'ORG_ADMIN'))

  const [create, setCreate] = useState(false)
  const [search, setSearch] = useURLParam<string>('search', '')
  const [cursor, setCursor] = useState('')

  const inputVars = {
    favoritesFirst: true,
    search,
    CMValue: '',
    after: cursor,
  }
  if (!notificationHealthOnly && search.startsWith('phone=')) {
    inputVars.CMValue = search.replace(/^phone=/, '')
    inputVars.search = ''
  }

  const [q] = useQuery<{ users: UserConnection }>({
    query,
    variables: { input: inputVars },
    context,
  })
  const nextCursor = q.data?.users.pageInfo.hasNextPage
    ? q.data?.users.pageInfo.endCursor
    : ''
  // cache the next page
  useQuery({
    query,
    variables: { input: { ...inputVars, after: nextCursor } },
    context,
    pause: !nextCursor,
  })

  return (
    <React.Fragment>
      <Suspense>
        {create && <UserCreateDialog onClose={() => setCreate(false)} />}
      </Suspense>
      {showHealth && healthTarget && (
        <UserNotificationHealthDialog
          key={healthTarget.id}
          userID={healthTarget.id}
          name={healthTarget.name}
          onClose={() => setHealthTarget(null)}
        />
      )}
      <ListPageControls
        createLabel='User'
        nextCursor={nextCursor}
        onCursorChange={setCursor}
        loading={q.fetching}
        onCreateClick={
          isAdmin && !notificationHealthOnly ? () => setCreate(true) : undefined
        }
        slots={{
          search: notificationHealthOnly ? (
            <TextField
              label='Search users'
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              size='small'
            />
          ) : (
            <Search endAdornment={<UserPhoneNumberFilterContainer />} />
          ),
          list: (
            <CompList emptyMessage='No results'>
              {q.data?.users.nodes.map((u) => {
                const item = {
                  subText: u.email,
                  icon: notificationHealthOnly ? undefined : (
                    <UserAvatar userID={u.id} />
                  ),
                }
                if (showHealth || notificationHealthOnly) {
                  return (
                    <CompListItemText
                      key={u.id}
                      {...item}
                      title={
                        notificationHealthOnly ? (
                          u.name
                        ) : (
                          <AppLink to={u.id}>{u.name}</AppLink>
                        )
                      }
                      action={
                        showHealth && (
                          <Stack direction='row' alignItems='center'>
                            {u.isFavorite && <FavoriteIcon />}
                            <Tooltip title='Notification Health'>
                              <IconButton
                                aria-label={`Notification Health for ${u.name}`}
                                onClick={() =>
                                  setHealthTarget({ id: u.id, name: u.name })
                                }
                              >
                                <MonitorHeartIcon />
                              </IconButton>
                            </Tooltip>
                          </Stack>
                        )
                      }
                    />
                  )
                }
                return (
                  <CompListItemNav
                    key={u.id}
                    {...item}
                    title={u.name}
                    url={u.id}
                    action={u.isFavorite ? <FavoriteIcon /> : undefined}
                  />
                )
              })}
            </CompList>
          ),
        }}
      />
    </React.Fragment>
  )
}

export default UserList
