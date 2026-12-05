import { pathPrefix } from './env'

type SessionState =
  | 'checking'
  | 'ready'
  | 'unavailable'
  | 'signed-out'
  | 'blocked'

const identityHeader = 'X-GoAlert-Session-ID'
const sessionURL = pathPrefix + '/api/v2/identity/session'
const coordinationKey = 'goalert-session:' + pathPrefix
const listeners = new Set<() => void>()
let state: SessionState = 'checking'
let verifySession: (() => void) | undefined
let pageSessionID: string | undefined

export function sessionState(): SessionState {
  return state
}

export function sessionRequestHeaders(): Record<string, string> {
  return pageSessionID ? { [identityHeader]: pageSessionID } : {}
}

export function subscribeSession(listener: () => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

function setSessionState(value: SessionState): void {
  if (value === state) return
  state = value
  listeners.forEach((listener) => listener())
}

function notifyOtherTabs(): void {
  try {
    localStorage.setItem(coordinationKey, String(Date.now()))
  } catch {
    // The server checks every request even when tab notifications are blocked.
  }
}

export function verifySessionAfterUnauthorized(): void {
  if (state === 'ready') verifySession?.()
}

async function withSessionLock<T>(task: () => Promise<T>): Promise<T> {
  if (!navigator.locks) return task()
  const result = await navigator.locks.request(coordinationKey, task)
  return result
}

export async function endBrowserSession(): Promise<void> {
  await withSessionLock(async () => {
    const response = await fetch(pathPrefix + '/api/v2/identity/logout', {
      credentials: 'same-origin',
      method: 'POST',
      redirect: 'error',
      headers: sessionRequestHeaders(),
    })
    if (response.status === 401) verifySessionAfterUnauthorized()
    if (!response.ok) throw new Error('The session could not be ended.')
    setSessionState('signed-out')
    notifyOtherTabs()
  })
}

type SessionResponse = {
  status: number
  sessionID?: string
  next?: number
}

async function requestSession(check: boolean): Promise<SessionResponse> {
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 10000)
  try {
    const response = await fetch(check ? sessionURL : sessionURL + '/rotate', {
      credentials: 'same-origin',
      method: check ? 'GET' : 'POST',
      redirect: 'error',
      headers: {
        'X-GoAlert-Session': 'browser',
        ...(check ? {} : sessionRequestHeaders()),
      },
      signal: controller.signal,
    })
    const result: SessionResponse = {
      status: response.status,
      sessionID: response.headers.get(identityHeader) ?? undefined,
    }
    if (check || (response.status !== 200 && response.status !== 409)) {
      return result
    }
    const body = (await response.json()) as { retryAfterMs?: unknown }
    const next =
      typeof body.retryAfterMs === 'number' &&
      Number.isFinite(body.retryAfterMs)
        ? Math.min(600000, Math.max(1, body.retryAfterMs))
        : 1000
    return { ...result, next }
  } finally {
    clearTimeout(timeout)
  }
}

export function startSessionLifecycle(): () => void {
  let stopped = false
  let busy = false
  let checkPending = true
  let wakePending = false
  let timer: ReturnType<typeof setTimeout>
  let conflictStarted: number | undefined
  let unauthenticatedChecks = 0

  function schedule(task: () => Promise<void>, delay: number): void {
    clearTimeout(timer)
    if (!stopped && state !== 'signed-out' && state !== 'blocked') {
      timer = setTimeout(task, delay)
    }
  }

  function signOut(): void {
    setSessionState('signed-out')
    notifyOtherTabs()
  }

  async function tick(): Promise<void> {
    if (stopped || busy || state === 'signed-out' || state === 'blocked') return
    busy = true
    const check = checkPending
    checkPending = false
    wakePending = false
    let next = 5000
    try {
      const result = await withSessionLock(() =>
        stopped || sessionState() === 'signed-out'
          ? Promise.resolve({ status: 0 } as SessionResponse)
          : requestSession(check),
      )
      if (stopped || sessionState() === 'signed-out') return
      switch (result.status) {
        case 204:
        case 200:
          if (!result.sessionID) {
            setSessionState('blocked')
            return
          }
          if (pageSessionID && pageSessionID !== result.sessionID) {
            // A different login may have installed a valid Cookie while this
            // document still owns caches and pending work for its old user.
            setSessionState('unavailable')
            stopped = true
            window.location.reload()
            return
          }
          pageSessionID = result.sessionID
          unauthenticatedChecks = 0
          conflictStarted = undefined
          setSessionState('ready')
          next = check ? 0 : (result.next ?? 1000)
          break
        case 409:
          // Only the response that actually rotated the Session sets a
          // Cookie. Allow the browser time to receive that response.
          conflictStarted ??= performance.now()
          if (performance.now() - conflictStarted >= 16000) signOut()
          next = result.next ?? 1000
          break
        case 401:
          if (!pageSessionID || ++unauthenticatedChecks >= 3) {
            signOut()
          } else {
            setSessionState('unavailable')
            checkPending = true
            next = 1000
          }
          break
        default:
          if (
            result.status >= 400 &&
            result.status < 500 &&
            result.status !== 429
          ) {
            setSessionState('blocked')
            return
          }
          setSessionState('unavailable')
          checkPending = true
      }
    } catch {
      if (stopped || sessionState() === 'signed-out') return
      setSessionState('unavailable')
      checkPending = true
    } finally {
      busy = false
      schedule(tick, wakePending ? 0 : next)
    }
  }

  function verify(): void {
    checkPending = true
    wakePending = true
    if (!busy) schedule(tick, 0)
  }

  function onStorage(event: StorageEvent): void {
    if (event.key === coordinationKey) verify()
  }

  function onVisibility(): void {
    if (document.visibilityState === 'visible') verify()
  }

  verifySession = verify
  window.addEventListener('online', verify)
  window.addEventListener('storage', onStorage)
  document.addEventListener('visibilitychange', onVisibility)
  schedule(tick, 0)
  return () => {
    stopped = true
    clearTimeout(timer)
    if (verifySession === verify) verifySession = undefined
    window.removeEventListener('online', verify)
    window.removeEventListener('storage', onStorage)
    document.removeEventListener('visibilitychange', onVisibility)
  }
}
