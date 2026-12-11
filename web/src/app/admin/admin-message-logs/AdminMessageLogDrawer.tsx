import React from 'react'
import {
  ClickAwayListener,
  Divider,
  Drawer,
  Grid,
  List,
  ListItem,
  ListItemText,
  Toolbar,
  Typography,
} from '@mui/material'
import makeStyles from '@mui/styles/makeStyles'
import { Theme } from '@mui/material/styles'
import { OpenInNew } from '@mui/icons-material'
import { DateTime } from 'luxon'
import AppLink from '../../util/AppLink'
import { AlertNotificationEvidence, DebugMessage } from '../../../schema'
import { gql, useQuery } from 'urql'
import { useOrganizationManagement } from '../../main/OrganizationManagement'
import { MessageHistory } from '../../alerts/AlertDetailLogs'

const notificationEvidenceQuery = gql`
  query alertNotificationEvidence($messageID: ID!) {
    alertNotificationEvidence(messageID: $messageID) {
      originalMemberCount
      members {
        alertID
        serviceID
      }
      deliveryAttempts {
        id
        state
        startedAt
        confirmedAt
      }
      responses {
        alertID
        deliveryAttemptID
        action
        outcome
        recordedAt
      }
    }
  }
`

interface Props {
  onClose: () => void
  log: DebugMessage | null
}

const useStyles = makeStyles((theme: Theme) => ({
  appLink: {
    display: 'flex',
    alignItems: 'center',
  },
  appLinkIcon: {
    paddingLeft: theme.spacing(0.5),
  },
}))

export default function AdminMessageLogDrawer(props: Props): React.JSX.Element {
  const { onClose, log } = props
  const classes = useStyles()
  const isDefaultHome =
    useOrganizationManagement()?.identity.homeClassification === 'DEFAULT'
  const [{ data, fetching, error }] = useQuery<{
    alertNotificationEvidence: AlertNotificationEvidence | null
  }>({
    query: notificationEvidenceQuery,
    variables: { messageID: log?.id },
    pause: !log?.hasAlertNotificationEvidence,
    context: { suspense: false },
  })
  const evidence = data?.alertNotificationEvidence

  const isOpen = Boolean(log)

  const sentAtText = (): string => {
    return log?.sentAt
      ? DateTime.fromISO(log.sentAt).toFormat('fff')
      : 'Not Sent'
  }

  return (
    <ClickAwayListener onClickAway={onClose} mouseEvent='onMouseUp'>
      <Drawer
        anchor='right'
        open={isOpen}
        variant='persistent'
        data-cy='debug-message-details'
      >
        <Toolbar />
        <Grid sx={{ width: { xs: '85vw', md: '32vw' } }}>
          <Typography variant='h6' style={{ margin: '16px' }}>
            Log Details
          </Typography>
          <Divider />
          <List disablePadding>
            {!!log?.id && (
              <ListItem divider>
                <ListItemText primary='ID' secondary={log.id} />
              </ListItem>
            )}
            {!!log?.createdAt && (
              <ListItem divider>
                <ListItemText
                  primary='Created At'
                  secondary={DateTime.fromISO(log.createdAt).toFormat('fff')}
                />
              </ListItem>
            )}
            {!!log?.updatedAt && (
              <ListItem divider>
                <ListItemText
                  primary='Updated At'
                  secondary={DateTime.fromISO(log.updatedAt).toFormat('fff')}
                />
              </ListItem>
            )}
            <ListItem divider>
              <ListItemText primary='Sent At' secondary={sentAtText()} />
            </ListItem>
            {!!log?.retryCount && (
              <ListItem divider>
                <ListItemText
                  primary='Retry Count'
                  secondary={log.retryCount}
                />
              </ListItem>
            )}

            {!!log?.type && (
              <ListItem divider>
                <ListItemText
                  primary='Notification Type'
                  secondary={log.type}
                />
              </ListItem>
            )}
            {!!log?.status && (
              <ListItem divider>
                <ListItemText primary='Current Status' secondary={log.status} />
              </ListItem>
            )}

            {!!log?.userID && !!log?.userName && (
              <ListItem divider>
                <ListItemText
                  primary='User'
                  secondary={
                    <AppLink
                      className={classes.appLink}
                      to={`/users/${log?.userID}`}
                      newTab
                    >
                      {log.userName}
                      <OpenInNew
                        className={classes.appLinkIcon}
                        fontSize='small'
                      />
                    </AppLink>
                  }
                  secondaryTypographyProps={{ component: 'div' }}
                />
              </ListItem>
            )}
            {!!log?.serviceID && !!log?.serviceName && (
              <ListItem divider>
                <ListItemText
                  primary='Service'
                  secondary={
                    <AppLink
                      className={classes.appLink}
                      to={`/services/${log.serviceID}`}
                      newTab
                    >
                      {log.serviceName}
                      <OpenInNew
                        className={classes.appLinkIcon}
                        fontSize='small'
                      />
                    </AppLink>
                  }
                  secondaryTypographyProps={{ component: 'div' }}
                />
              </ListItem>
            )}
            {!!log?.alertID && (
              <ListItem divider>
                <ListItemText
                  primary='Alert'
                  secondary={
                    <AppLink
                      className={classes.appLink}
                      to={`/alerts/${log.alertID}`}
                      newTab
                    >
                      {log.alertID}
                      <OpenInNew
                        className={classes.appLinkIcon}
                        fontSize='small'
                      />
                    </AppLink>
                  }
                  secondaryTypographyProps={{ component: 'div' }}
                />
              </ListItem>
            )}

            {!!log?.source && (
              <ListItem divider>
                <ListItemText primary='Source' secondary={log.source} />
              </ListItem>
            )}
            {!!log?.destination && (
              <ListItem divider>
                <ListItemText
                  primary='Destination'
                  secondary={log.destination}
                />
              </ListItem>
            )}
            {!!log?.providerID && (
              <ListItem divider>
                <ListItemText
                  primary='Provider ID'
                  secondary={log.providerID}
                />
              </ListItem>
            )}
            {log?.hasAlertNotificationEvidence && fetching && (
              <ListItem>
                <ListItemText primary='Loading notification evidence…' />
              </ListItem>
            )}
            {log?.hasAlertNotificationEvidence &&
              (error || (!fetching && !evidence)) && (
                <ListItem>
                  <ListItemText primary='Notification evidence is unavailable' />
                </ListItem>
              )}
            {log?.hasAlertNotificationEvidence && evidence && (
              <React.Fragment>
                <ListItem divider>
                  <ListItemText
                    primary='Alert members'
                    secondary={`${evidence.originalMemberCount} originally notified, ${evidence.originalMemberCount - evidence.members.length} removed`}
                  />
                </ListItem>
                {evidence.members.map((member) => (
                  <ListItem key={member.alertID}>
                    <AppLink
                      to={`/services/${member.serviceID}/alerts/${member.alertID}`}
                    >
                      Alert #{member.alertID}
                    </AppLink>
                  </ListItem>
                ))}
                <ListItem divider>
                  <ListItemText primary='Delivery attempts' />
                </ListItem>
                {evidence.deliveryAttempts.map((attempt) => (
                  <ListItem key={attempt.id}>
                    <ListItemText
                      primary={attempt.state}
                      secondary={`${DateTime.fromISO(attempt.startedAt).toFormat('fff')} · ${attempt.id}`}
                    />
                  </ListItem>
                ))}
                <ListItem divider>
                  <ListItemText
                    primary='Response results'
                    secondary={
                      evidence.responses.length === 0
                        ? 'No results recorded'
                        : undefined
                    }
                  />
                </ListItem>
                {evidence.responses.map((response) => (
                  <ListItem key={`${response.alertID}-${response.action}`}>
                    <ListItemText
                      primary={`Alert #${response.alertID} · ${response.action} · ${response.outcome}`}
                      secondary={`${DateTime.fromISO(response.recordedAt).toFormat('fff')} · ${response.deliveryAttemptID}`}
                    />
                  </ListItem>
                ))}
              </React.Fragment>
            )}
            {!!log?.id &&
              !log.hasAlertNotificationEvidence &&
              !isDefaultHome && (
                <ListItem divider>
                  <ListItemText
                    primary='Status History'
                    secondary={<MessageHistory noIndent messageID={log.id} />}
                  />
                </ListItem>
              )}
          </List>
        </Grid>
      </Drawer>
    </ClickAwayListener>
  )
}
