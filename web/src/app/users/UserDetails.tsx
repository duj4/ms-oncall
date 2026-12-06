import React, { Suspense, useState } from 'react'
import { useQuery, gql } from 'urql'
import Delete from '@mui/icons-material/Delete'
import LockOpenIcon from '@mui/icons-material/LockOpen'
import DetailsPage from '../details/DetailsPage'
import { UserAvatar } from '../util/avatars'
import UserContactMethodList from './UserContactMethodList'
import { AddAlarm, SettingsPhone } from '@mui/icons-material'
import SpeedDial from '../util/SpeedDial'
import UserNotificationRuleList from './UserNotificationRuleList'
import { Grid } from '@mui/material'
import UserNotificationRuleCreateDialog from './UserNotificationRuleCreateDialog'
import UserContactMethodVerificationDialog from './UserContactMethodVerificationDialog'
import { GenericError, ObjectNotFound } from '../error-pages'
import { useConfigValue, useSessionInfo } from '../util/RequireConfig'
import UserEditDialog from './UserEditDialog'
import UserDeleteDialog from './UserDeleteDialog'
import { QuerySetFavoriteButton } from '../util/QuerySetFavoriteButton'
import { User } from '../../schema'
import { useIsWidthDown } from '../util/useWidth'
import UserShiftsCalendar from './UserShiftsCalendar'
import UserContactMethodCreateDialog from './UserContactMethodCreateDialog'
import UserNotificationRuleDeleteDialog from './UserNotificationRuleDeleteDialog'
import UserContactMethodDeleteDialog from './UserContactMethodDeleteDialog'
import PersonalKeyManagement from './PersonalKeyManagement'

const deletionQueryContext = { suspense: false }

const userQuery = gql`
  query userInfo($id: ID!) {
    user(id: $id) {
      id
      role
      name
      email
      contactMethods {
        id
      }
      onCallOverview {
        serviceCount
      }
    }
  }
`

const profileQuery = gql`
  query profileInfo($id: ID!) {
    user(id: $id) {
      id
      role
      name
      email
      contactMethods {
        id
      }
      onCallOverview {
        serviceCount
      }
      sessions {
        id
      }
    }
  }
`

export default function UserDetails(props: {
  userID: string
  readOnly: boolean
}): JSX.Element {
  const userID = props.userID
  const { userID: currentUserID, isAdmin } = useSessionInfo()
  const [calendarSubscriptionsDisabled] = useConfigValue(
    'General.DisableCalendarSubscriptions',
  )

  const [createCM, setCreateCM] = useState(false)
  const [createNR, setCreateNR] = useState(false)
  const [showEdit, setShowEdit] = useState(false)
  const [showVerifyDialogByID, setShowVerifyDialogByID] = useState<
    string | null | undefined
  >(null)
  const [showUserDeleteDialog, setShowUserDeleteDialog] = useState(false)
  const [deleteRule, setDeleteRule] = useState<{
    userID: string
    ruleID: string
  } | null>(null)
  const [deleteContact, setDeleteContact] = useState<{
    userID: string
    contactMethodID: string
  } | null>(null)
  const deletionActive = showUserDeleteDialog || !!deleteRule || !!deleteContact
  const mobile = useIsWidthDown('md')

  const [{ data, error }] = useQuery<{ user: User }>({
    query: isAdmin || userID === currentUserID ? profileQuery : userQuery,
    variables: { id: userID },
    context: deletionActive ? deletionQueryContext : undefined,
  })

  const user = data?.user
  // Keep each active controller at the same tree position through User/list
  // refetch/error/null states. Missing User, contact or rule data is never
  // a receipt. Changing User invalidates the selection without remounting a
  // pending/unknown commit into a fresh deletion.
  const deleteDialog = (
    <React.Fragment>
      {showUserDeleteDialog && (
        <UserDeleteDialog
          userID={userID}
          onClose={() => setShowUserDeleteDialog(false)}
        />
      )}
      {deleteContact && (
        <UserContactMethodDeleteDialog
          contactMethodID={
            deleteContact.userID === userID ? deleteContact.contactMethodID : ''
          }
          onClose={() => setDeleteContact(null)}
        />
      )}
      {deleteRule && (
        <UserNotificationRuleDeleteDialog
          ruleID={deleteRule.userID === userID ? deleteRule.ruleID : ''}
          onClose={() => setDeleteRule(null)}
        />
      )}
    </React.Fragment>
  )
  if (error || !user)
    return (
      <React.Fragment>
        {deleteDialog}
        {error ? <GenericError error={error.message} /> : <ObjectNotFound />}
      </React.Fragment>
    )

  const svcCount = user.onCallOverview.serviceCount
  const sessCount = user?.sessions?.length ?? 0

  const disableNR = user.contactMethods.length === 0

  const links = [
    {
      label: 'On-Call Assignments',
      url: 'on-call-assignments',
      subText: svcCount
        ? `On-call for ${svcCount} service${svcCount > 1 ? 's' : ''}`
        : 'Not currently on-call',
    },
  ]

  if (userID === currentUserID && calendarSubscriptionsDisabled === false) {
    links.push({
      label: 'Schedule Calendar Subscriptions',
      url: 'schedule-calendar-subscriptions',
      subText: 'Manage schedules you have subscribed to',
    })
  }

  if (isAdmin || userID === currentUserID) {
    links.push({
      label: 'Active Sessions',
      url: 'sessions',
      subText: `${sessCount || 'No'} active session${
        sessCount === 1 ? '' : 's'
      }`,
    })
  }

  const options: (
    | JSX.Element
    | {
        label: string
        icon: JSX.Element
        handleOnClick: () => void
      }
  )[] = [
    <QuerySetFavoriteButton
      key='secondary-action-favorite'
      id={userID}
      type='user'
    />,
  ]

  if (isAdmin || userID === currentUserID) {
    options.unshift({
      label: 'Edit Access',
      icon: <LockOpenIcon />,
      handleOnClick: () => setShowEdit(true),
    })
  }
  if (isAdmin) {
    options.unshift({
      label: 'Delete',
      icon: <Delete />,
      handleOnClick: () => setShowUserDeleteDialog(true),
    })
  }

  return (
    <React.Fragment>
      {deleteDialog}
      {/* dialogs only shown on mobile via FAB button */}
      {mobile && !props.readOnly ? (
        <SpeedDial
          label='Add Items'
          actions={[
            {
              label: 'Create Contact Method',
              icon: <SettingsPhone />,
              onClick: () => setCreateCM(true),
            },
            {
              label: 'Add Notification Rule',
              icon: <AddAlarm />,
              disabled: disableNR,
              onClick: () => setCreateNR(true),
            },
          ]}
        />
      ) : null}
      <Suspense>
        {showEdit && (
          <UserEditDialog
            onClose={() => setShowEdit(false)}
            userID={userID}
            role={user.role}
          />
        )}
        {createCM && (
          <UserContactMethodCreateDialog
            userID={userID}
            onClose={(contactMethodID) => {
              setCreateCM(false)
              setShowVerifyDialogByID(contactMethodID)
            }}
          />
        )}
        {showVerifyDialogByID && (
          <UserContactMethodVerificationDialog
            contactMethodID={showVerifyDialogByID}
            onClose={() => setShowVerifyDialogByID(null)}
          />
        )}
        {createNR && (
          <UserNotificationRuleCreateDialog
            userID={userID}
            onClose={() => setCreateNR(false)}
          />
        )}
      </Suspense>

      <DetailsPage
        avatar={<UserAvatar userID={userID} />}
        title={user.name + (svcCount ? ' (On-Call)' : '')}
        subheader={user.email}
        pageContent={
          <Grid container spacing={2}>
            <UserContactMethodList
              userID={userID}
              readOnly={props.readOnly}
              deletionActive={deletionActive}
              onDelete={(contactMethodID) =>
                setDeleteContact({ userID, contactMethodID })
              }
            />
            <UserNotificationRuleList
              userID={userID}
              readOnly={props.readOnly}
              deletionActive={deletionActive}
              onDelete={(ruleID) => setDeleteRule({ userID, ruleID })}
            />
            {!props.readOnly && (
              <PersonalKeyManagement
                userID={userID}
                own={userID === currentUserID}
              />
            )}
            {!mobile && (
              <Suspense>
                <Grid item xs={12}>
                  <UserShiftsCalendar userID={userID} />
                </Grid>
              </Suspense>
            )}
          </Grid>
        }
        secondaryActions={options}
        links={links}
      />
    </React.Fragment>
  )
}
