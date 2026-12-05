// Run with node from the repository root after installing locked dependencies
// and Playwright Chromium. The fixture owns only a loopback HTTP listener.
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { chromium, expect } from '@playwright/test'
import { build } from 'esbuild'

const asset = await build({
  stdin: {
    contents: `
      import React from 'react'
      import { createRoot } from 'react-dom/client'
      import RequireAuth from './web/src/app/main/RequireAuth'
      import Login from './web/src/app/main/components/Login'
      import { ThemeProvider, createTheme } from '@mui/material/styles'
      import { endBrowserSession } from './web/src/app/sessionLifecycle'
      import { GraphQLClient } from './web/src/app/apollo'
      import { client } from './web/src/app/urql'
      import { gql } from '@apollo/client'
      createRoot(document.querySelector('main')).render(
        <ThemeProvider theme={createTheme()}>
          <RequireAuth fallback={<Login />}><p>Authenticated</p></RequireAuth>
        </ThemeProvider>
      )
      window.fixture = {
        end: endBrowserSession,
        apollo: () => GraphQLClient.mutate({ mutation: gql('mutation A { change }') }),
        urql: () => client.mutation(gql('mutation U { change }'), {}).toPromise(),
      }
    `,
    loader: 'jsx',
    resolveDir: process.cwd(),
  },
  define: { global: 'window', 'process.env.NODE_ENV': '"production"' },
  bundle: true,
  loader: { '.svg': 'dataurl' },
  write: false,
})

let generation = 0
let sessionID = 'synthetic-session-a'
let documents = 0
let crossSessionDenials = 0
let rotateRequests = 0
let phase = 'normal'
let nextDue = 0
let rotations = 0
let mutations = 0
let checks = 0
let active = 0
let maxActive = 0
let allowDelayedResponse
let enteredDelay
const server = createServer(async (req, res) => {
  // eslint-disable-next-line @typescript-eslint/explicit-function-return-type -- JavaScript fixture
  const respond = (status, json) => {
    res.statusCode = status
    if (json) res.setHeader('Content-Type', 'application/json')
    res.end(json ? JSON.stringify(json) : undefined)
  }
  const cookieMatches = req.headers.cookie
    ?.split('; ')
    .includes('browser-session=synthetic-' + generation)
  const expected = req.headers['x-goalert-session-id']
  const path = new URL(req.url, 'http://127.0.0.1').pathname
  switch (path) {
    case '/':
      documents++
      res.setHeader('Content-Type', 'text/html')
      res.end('<main></main><script src="/fixture.js"></script>')
      return
    case '/fixture.js':
      res.setHeader('Content-Type', 'text/javascript')
      res.end(asset.outputFiles[0].text)
      return
    case '/api/graphql':
      if (expected !== sessionID) {
        crossSessionDenials++
        respond(401)
        return
      }
      mutations++
      respond(503)
      return
    case '/api/v2/identity/providers':
      respond(200, [
        {
          ID: 'fixture',
          Title: 'Browser Test',
          URL: '/api/v2/identity/providers/fixture',
        },
      ])
      return
    case '/api/v2/identity/providers/fixture':
      assert.equal(req.method, 'POST')
      phase = 'normal'
      generation++
      sessionID = 'synthetic-session-login'
      res.setHeader(
        'Set-Cookie',
        'browser-session=synthetic-' +
          generation +
          '; Path=/; HttpOnly; SameSite=Strict',
      )
      res.setHeader('Location', '/?poll=0')
      respond(303)
      return
    case '/api/v2/identity/logout':
      assert.equal(expected, sessionID)
      phase = 'expired'
      res.setHeader('Set-Cookie', 'browser-session=; Path=/; Max-Age=0')
      respond(200)
      return
    case '/api/v2/identity/session':
      checks++
      if (phase === 'expired' || !cookieMatches) {
        respond(401)
      } else {
        res.setHeader('X-GoAlert-Session-ID', sessionID)
        respond(204)
      }
      return
    case '/api/v2/identity/session/rotate':
      assert.equal(req.headers['x-goalert-session'], 'browser')
      rotateRequests++
      active++
      maxActive = Math.max(active, maxActive)
      try {
        if (phase === 'expired' || expected !== sessionID) return respond(401)
        if (phase === 'forbidden') return respond(403)
        if (!cookieMatches) return respond(409, { retryAfterMs: 1000 })
        res.setHeader('X-GoAlert-Session-ID', sessionID)
        if (phase === 'short_deadline')
          return respond(200, { retryAfterMs: 2000 })
        if (generation >= nextDue) return respond(200, { retryAfterMs: 600000 })
        if (phase === 'delay') {
          enteredDelay()
          await new Promise((resolve) => {
            allowDelayedResponse = resolve
          })
        }
        generation++
        rotations++
        res.setHeader(
          'Set-Cookie',
          'browser-session=synthetic-' +
            generation +
            '; Path=/; HttpOnly; SameSite=Strict',
        )
        respond(200, { retryAfterMs: 600000 })
      } finally {
        active--
      }
      return
    default:
      respond(404)
  }
})
server.listen(0, '127.0.0.1')
await once(server, 'listening')
const origin = 'http://127.0.0.1:' + server.address().port
let browser
try {
  browser = await chromium.launch()
  const context = await browser.newContext()
  await context.addCookies([
    {
      name: 'browser-session',
      value: 'synthetic-0',
      url: origin,
      httpOnly: true,
      sameSite: 'Strict',
    },
  ])
  const first = await context.newPage()
  const second = await context.newPage()
  for (const page of [first, second]) {
    await page.clock.install()
    await page.goto(origin + '/?poll=0')
    await expect(page.getByText('Authenticated')).toBeVisible()
    await page.waitForFunction(() => !!window.fixture)
  }

  // Initial checks discover the server's schedule. Then two tabs become due
  // together, with the winning response held long enough to overlap.
  await expect.poll(() => checks).toBeGreaterThanOrEqual(2)
  for (const page of [first, second]) {
    await page.clock.runFor(50)
  }
  nextDue = 1
  phase = 'delay'
  const delayEntered = new Promise((resolve) => {
    enteredDelay = resolve
  })
  const firstWake = first.clock.fastForward(601000)
  const secondWake = second.clock.fastForward(601000)
  await delayEntered
  allowDelayedResponse()
  await Promise.all([firstWake, secondWake])
  phase = 'normal'
  await expect.poll(() => rotations).toBe(1)
  assert.equal(maxActive, 1)
  assert.equal(documents, 2, 'credential rotation keeps the active documents')

  // Neither GraphQL client replays a write when its response is uncertain.
  await first.evaluate(async () => {
    await Promise.allSettled([window.fixture.apollo(), window.fixture.urql()])
  })
  await first.clock.fastForward(10000)
  assert.equal(mutations, 2)

  // Offline and suspended tabs cannot rotate. On recovery the queued
  // lifecycle validates the Cookie and resumes without requiring user input.
  await context.setOffline(true)
  nextDue = 2
  await first.clock.fastForward(601000)
  await second.clock.fastForward(601000)
  assert.equal(rotations, 1)
  await context.setOffline(false)
  await first.evaluate(() => window.dispatchEvent(new Event('online')))
  await first.clock.runFor(100)
  await expect.poll(() => rotations).toBe(2)

  // Logging out in one tab causes both to leave the protected view. Advancing
  // well past the next rotation confirms the automatic work has stopped.
  await first.evaluate(() => window.fixture.end())
  await second.clock.runFor(5000)
  await expect(
    first.getByRole('button', { name: 'Login with Browser Test' }),
  ).toBeVisible()
  await expect(
    second.getByRole('button', { name: 'Login with Browser Test' }),
  ).toBeVisible()
  await first.clock.fastForward(1800000)
  await second.clock.fastForward(1800000)
  assert.equal(rotations, 2)
  await context.close()

  // An open Session that expires leaves the protected view. A refreshed
  // page with the same expired Cookie also enters Login directly.
  phase = 'short_deadline'
  const expired = await browser.newContext()
  await expired.addCookies([
    { name: 'browser-session', value: 'synthetic-2', url: origin },
  ])
  const page = await expired.newPage()
  await page.clock.install()
  await page.goto(origin + '/?poll=0')
  await expect(page.getByText('Authenticated')).toBeVisible()
  const baseline = rotateRequests
  await page.clock.runFor(100)
  await expect.poll(() => rotateRequests).toBeGreaterThan(baseline)
  phase = 'expired'
  await page.clock.runFor(8000)
  await expect(
    page.getByRole('button', { name: 'Login with Browser Test' }),
  ).toBeVisible()
  await page.reload()
  await expect(
    page.getByRole('button', { name: 'Login with Browser Test' }),
  ).toBeVisible()
  await page.clock.fastForward(1800000)
  assert.equal(rotations, 2)
  await page.getByRole('button', { name: 'Login with Browser Test' }).click()
  await expect(page).toHaveURL(origin + '/?poll=0')
  await expect(page.getByText('Authenticated')).toBeVisible()
  await expired.close()

  // A new login can change the shared Cookie while an old page still
  // has mounted data. The old GraphQL clients cannot act as the new user.
  const swapped = await browser.newContext()
  const previousGeneration = generation
  await swapped.addCookies([
    {
      name: 'browser-session',
      value: 'synthetic-' + previousGeneration,
      url: origin,
    },
  ])
  phase = 'normal'
  const oldTab = await swapped.newPage()
  await oldTab.clock.install()
  await oldTab.goto(origin + '/?poll=0')
  await expect(oldTab.getByText('Authenticated')).toBeVisible()
  await oldTab.clock.runFor(100)
  sessionID = 'synthetic-session-b'
  generation++
  await swapped.addCookies([
    { name: 'browser-session', value: 'synthetic-' + generation, url: origin },
  ])
  const documentsBeforeSwitch = documents
  await oldTab.evaluate(async () => {
    await Promise.allSettled([window.fixture.apollo(), window.fixture.urql()])
  })
  await expect.poll(() => crossSessionDenials).toBe(2)
  await oldTab.clock.runFor(100)
  await expect.poll(() => documents).toBe(documentsBeforeSwitch + 1)
  await expect(oldTab.getByText('Authenticated')).toBeVisible()
  assert.equal(mutations, 2)
  await swapped.close()

  // A permanent endpoint rejection must terminate scheduling.
  const forbidden = await browser.newContext()
  phase = 'forbidden'
  await forbidden.addCookies([
    { name: 'browser-session', value: 'synthetic-' + generation, url: origin },
  ])
  const blocked = await forbidden.newPage()
  await blocked.clock.install()
  const beforeRejection = rotateRequests
  await blocked.goto(origin + '/?poll=0')
  await expect.poll(() => rotateRequests).toBe(beforeRejection + 1)
  await expect(blocked.getByText('Authenticated')).toBeHidden()
  await blocked.clock.fastForward(1800000)
  assert.equal(rotateRequests, beforeRejection + 1)
  await forbidden.close()
  console.log('Chromium Human Session Lifecycle passed')
} finally {
  await browser?.close()
  await new Promise((resolve) => server.close(resolve))
}
