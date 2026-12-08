import { useEffect, useRef, useState } from 'react'
import { pathPrefix } from '../env'
import {
  sessionRequestHeaders,
  subscribeSession,
  verifySessionAfterUnauthorized,
} from '../sessionLifecycle'

class OrganizationUnavailable extends Error {}

export async function directoryRequest<T>(
  query: string,
  variables: Record<string, unknown> = {},
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch(pathPrefix + '/api/graphql', {
    method: 'POST',
    credentials: 'same-origin',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json', ...sessionRequestHeaders() },
    body: JSON.stringify({ query, variables }),
    signal,
  })
  if (response.status === 401) verifySessionAfterUnauthorized()
  if (!response.ok) throw new Error('The request could not be completed.')
  const result = (await response.json()) as {
    data?: T
    errors?: { extensions?: { code?: string } }[]
  }
  if (
    result.errors?.some(
      (error) =>
        error.extensions?.code === 'DIRECTORY_ORGANIZATION_UNAVAILABLE',
    )
  ) {
    throw new OrganizationUnavailable()
  }
  if (!result.data || result.errors?.length) {
    throw new Error('The request could not be completed.')
  }
  return result.data
}

export type DirectoryQueryResult<T> = {
  data?: T
  loading: boolean
  failed: boolean
  organizationUnavailable?: boolean
}

export function useDirectoryQuery<T>(
  query: string,
  variables: Record<string, unknown>,
  key: string,
  refresh: number,
  enabled = true,
): DirectoryQueryResult<T> {
  const input = JSON.stringify(variables)
  const identity = JSON.stringify([key, refresh, input])
  const [result, setResult] = useState<{
    identity: string
    data?: T
    loading: boolean
    failed: boolean
    organizationUnavailable?: boolean
  }>()
  const sequence = useRef(0)
  useEffect(() => {
    if (!enabled) return
    let controller: AbortController | undefined
    const clear = (): void => {
      sequence.current++
      controller?.abort()
      setResult({ identity, loading: true, failed: false })
    }
    const read = (): void => {
      clear()
      if (document.visibilityState === 'hidden') return
      const attempt = sequence.current
      controller = new AbortController()
      directoryRequest<T>(query, JSON.parse(input), controller.signal)
        .then((data) => {
          if (attempt === sequence.current) {
            setResult({ identity, data, loading: false, failed: false })
          }
        })
        .catch((error: unknown) => {
          if (attempt === sequence.current) {
            const organizationUnavailable =
              error instanceof OrganizationUnavailable
            setResult({
              identity,
              loading: false,
              failed: !organizationUnavailable,
              organizationUnavailable,
            })
          }
        })
    }
    read()
    const timer = window.setInterval(read, 30000)
    document.addEventListener('visibilitychange', read)
    window.addEventListener('pageshow', read)
    window.addEventListener('pagehide', clear)
    const unsubscribe = subscribeSession(read)
    return () => {
      sequence.current++
      controller?.abort()
      window.clearInterval(timer)
      window.removeEventListener('pageshow', read)
      window.removeEventListener('pagehide', clear)
      document.removeEventListener('visibilitychange', read)
      unsubscribe()
    }
  }, [enabled, identity, input, query])
  return enabled && result?.identity === identity
    ? result
    : { loading: enabled, failed: false }
}

const accessQuery =
  'query DirectoryAccess { onCallDirectoryAccess { enabled manageHome managePlatform manageContacts } }'
type DirectoryAccess = {
  enabled: boolean
  manageHome: boolean
  managePlatform: boolean
  manageContacts: boolean
}

export function useDirectoryAccess(
  identity: string,
  enabled: boolean,
): DirectoryAccess | undefined {
  return useDirectoryQuery<{ onCallDirectoryAccess: DirectoryAccess }>(
    accessQuery,
    {},
    identity,
    0,
    enabled,
  ).data?.onCallDirectoryAccess
}
