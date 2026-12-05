import React, { useEffect, useSyncExternalStore } from 'react'
import { GenericError } from '../error-pages'
import Spinner from '../loading/components/Spinner'
import {
  sessionState,
  startSessionLifecycle,
  subscribeSession,
} from '../sessionLifecycle'

type RequireAuthProps = {
  children: React.ReactNode
  fallback: React.ReactNode
}

export default function RequireAuth(props: RequireAuthProps): React.ReactNode {
  const state = useSyncExternalStore(subscribeSession, sessionState)
  useEffect(startSessionLifecycle, [])

  switch (state) {
    case 'ready':
      return props.children
    case 'signed-out':
      return props.fallback
    case 'blocked':
      return <GenericError error='Session verification could not complete.' />
    default:
      return <Spinner />
  }
}
