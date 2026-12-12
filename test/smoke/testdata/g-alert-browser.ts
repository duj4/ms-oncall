import {
  chromium,
  expect,
  type Locator,
  type Page,
  type Route,
} from '@playwright/test'

type Fixture = {
  url: string
  cookieName: string
  actors: Record<string, string>
  homeService: string
  foreignOrg: string
  homePolicy: string
  logStart: string
  logEnd: string
  evidence: {
    Bundle: string
    Single: string
    Retained: number
    Removed: number
    Foreign: number
  }
}

async function main(): Promise<void> {
  let input = ''
  for await (const chunk of process.stdin) input += chunk
  const f = JSON.parse(input) as Fixture
  const base = new URL(f.url)
  const browser = await chromium.launch({
    executablePath: process.env.G_ALERT_CHROMIUM,
    headless: true,
  })
  const uncaught: string[] = []
  const serviceAlerts = '/services/' + f.homeService + '/alerts?filter=all'
  const logsPath =
    '/admin/message-logs?' +
    new URLSearchParams({
      start: f.logStart,
      end: f.logEnd,
      graphInterval: 'PT15M',
    })
  const endpoint = '**/api/graphql'

  async function go(page: Page, path: string): Promise<void> {
    await page.goto(new URL(path, base).toString())
  }

  async function open(actor: string, path: string): Promise<Page> {
    const context = await browser.newContext({
      viewport: { width: 1440, height: 960 },
      serviceWorkers: 'block',
    })
    await context.route('**/*', (route) =>
      new URL(route.request().url()).origin === base.origin
        ? route.continue()
        : route.abort(),
    )
    await context.addCookies([
      {
        name: f.cookieName,
        value: f.actors[actor],
        url: f.url,
        httpOnly: true,
      },
    ])
    const page = await context.newPage()
    page.on('pageerror', (error) => uncaught.push(error.message))
    page.setDefaultTimeout(12000)
    await go(page, path)
    return page
  }

  function alertStatus(page: Page): Locator {
    return page.locator('[data-cy=alert-status]')
  }

  async function selectAlert(page: Page, id: string): Promise<void> {
    const checkbox = page.locator(`[data-cy="item-${id}"]`)
    await checkbox.click()
    await expect(checkbox).toHaveClass(/Mui-checked/)
  }

  async function createAlert(page: Page, summary: string): Promise<string> {
    await page.getByRole('button', { name: 'Create Alert' }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByRole('textbox', { name: 'Summary' }).fill(summary)
    await dialog.getByRole('button', { name: 'Next' }).click()
    await dialog.getByRole('button', { name: /submit|create/i }).click()
    await expect(dialog).toContainText('Successfully created 1 alert')
    await dialog.getByRole('button', { name: 'Done' }).click()
    const row = page.getByRole('link').filter({ hasText: summary })
    await expect(row).toBeVisible()
    const url = await row.getAttribute('href')
    expect(url).toMatch(/\/alerts\/\d+$/)
    return url!.split('/').at(-1)!
  }

  try {
    const member = await open('om', serviceAlerts)
    await expect(
      member.getByRole('button', { name: 'Acknowledge All' }),
    ).toHaveCount(0)
    await expect(member.getByRole('button', { name: 'Close All' })).toHaveCount(
      0,
    )
    const manual = await createAlert(member, 'G-ALERT member manual')
    await member
      .getByRole('link')
      .filter({ hasText: 'G-ALERT member manual' })
      .click()
    await expect(alertStatus(member)).toHaveText('UNACKNOWLEDGED')
    await member
      .getByRole('button', { name: 'Acknowledge', exact: true })
      .click()
    await expect(alertStatus(member)).toHaveText('ACKNOWLEDGED')
    await member.getByRole('button', { name: 'Escalate', exact: true }).click()
    await expect(member.getByText(/escalation requested by/i)).toBeVisible()
    await member.getByRole('button', { name: 'Close', exact: true }).click()
    await expect(alertStatus(member)).toHaveText('CLOSED')
    console.log(
      'PASS member real backend list, create, details, ACK, Escalate, Close and hidden service-wide actions',
    )

    const closed = '/alerts/' + f.evidence.Retained
    await go(member, closed)
    await expect(alertStatus(member)).toHaveText('CLOSED')
    await expect(member.getByText('Reason: False positive')).toBeVisible()
    await member.getByRole('button', { name: 'Edit feedback' }).click()
    await expect(
      member.getByRole('checkbox', { name: 'False positive' }),
    ).toBeChecked()
    await member.getByRole('checkbox', { name: 'False positive' }).uncheck()
    await member.getByRole('checkbox', { name: 'Poor details' }).check()
    await member.getByRole('button', { name: 'Submit noise reasons' }).click()
    await expect(member.getByText('Reason: Poor details')).toBeVisible()
    await member.getByRole('button', { name: 'Reset noise reasons' }).click()
    await expect(
      member.getByText('This alert has been marked as noise'),
    ).toHaveCount(0)
    await member.getByRole('checkbox', { name: 'Not actionable' }).check()
    await member.getByRole('button', { name: 'Submit noise reasons' }).click()
    await expect(member.getByText('Reason: Not actionable')).toBeVisible()
    await member.reload()
    await expect(member.getByText('Reason: Not actionable')).toBeVisible()
    await expect(alertStatus(member)).toHaveText('CLOSED')
    console.log(
      'PASS member real backend closed Feedback direct edit, clear, set and reload',
    )

    await go(member, serviceAlerts)
    const first = await createAlert(member, 'G-ALERT batch first')
    const second = await createAlert(member, 'G-ALERT batch second')
    const mark = member.getByRole('button', { name: 'Mark as Noise' })
    for (const id of [first, second]) {
      await selectAlert(member, id)
    }
    await mark.click()
    const dialog = member.getByRole('dialog', {
      name: 'Mark the Following Alerts as Noise',
    })
    await dialog.getByRole('checkbox', { name: 'Poor details' }).check()
    let failure: 'denied' | 'network' | 'missing' | 'success' = 'denied'
    const intercept = async (route: Route): Promise<void> => {
      const body = route.request().postDataJSON()
      if (!body?.query?.includes('mutation SetAlertNoiseReasonMutation')) {
        return route.fallback()
      }
      if (failure === 'denied') {
        body.variables.input.alertIDs.push(f.evidence.Foreign)
        return route.continue({ postData: JSON.stringify(body) })
      }
      if (failure === 'network') return route.abort('failed')
      if (failure === 'missing') return route.fulfill({ json: { data: null } })
      return route.fallback()
    }
    await member.route(endpoint, intercept)
    const submit = dialog.getByRole('button', { name: 'Submit noise reasons' })
    await submit.click()
    await expect(dialog.getByRole('alert')).toContainText(/graphql/i)
    await expect(dialog).toBeVisible()
    await expect(member.getByText('2 of 2 alerts updated')).toHaveCount(0)
    failure = 'network'
    await submit.click()
    await expect(dialog.getByRole('alert')).toContainText(/network/i)
    await expect(
      dialog.getByRole('checkbox', { name: 'Poor details' }),
    ).toBeChecked()
    failure = 'missing'
    await submit.click()
    await expect(dialog.getByRole('alert')).toHaveText(
      'The server did not confirm the feedback update.',
    )
    await expect(member.getByText('2 of 2 alerts updated')).toHaveCount(0)
    failure = 'success'
    await submit.click()
    await expect(dialog).toHaveCount(0)
    await expect(member.getByText('2 of 2 alerts updated')).toBeVisible()
    await member.unroute(endpoint, intercept)
    for (const id of [first, second]) {
      await go(member, '/alerts/' + id)
      await expect(member.getByText('Reason: Poor details')).toBeVisible()
      await expect(alertStatus(member)).toHaveText('UNACKNOWLEDGED')
    }
    expect(uncaught).toEqual([])
    console.log(
      'PASS member batch Feedback real cross-org denial, synthetic network/null, real successful retry and no uncaught exception',
    )

    await go(
      member,
      serviceAlerts.replace('filter=all', 'filter=unacknowledged'),
    )
    for (const id of [first, second]) {
      await selectAlert(member, id)
    }
    await member
      .getByRole('button', { name: 'Acknowledge', exact: true })
      .click()
    await expect(member.getByText('2 of 2 alerts updated')).toBeVisible()
    for (const id of [first, second]) {
      await go(member, '/alerts/' + id)
      await expect(alertStatus(member)).toHaveText('ACKNOWLEDGED')
    }
    await go(member, '/alerts/' + f.evidence.Foreign)
    await expect(
      member
        .getByText(
          /could not be found|unavailable|permission denied|sorry, an error occurred/i,
        )
        .first(),
    ).toBeVisible()
    await expect(alertStatus(member)).toHaveCount(0)
    await expect(member.getByText('Foreign G-ALERT browser alert')).toHaveCount(
      0,
    )
    console.log(
      'PASS member real explicit-ID bulk ACK and rejected foreign deep link',
    )

    const admin = await open('oa', serviceAlerts)
    await admin.getByRole('button', { name: 'Close All' }).click()
    await admin
      .getByRole('dialog')
      .getByRole('button', { name: /confirm/i })
      .click()
    await expect(admin.getByRole('dialog')).toHaveCount(0)
    for (const id of [first, second]) {
      await go(admin, '/alerts/' + id)
      await expect(alertStatus(admin)).toHaveText('CLOSED')
    }
    console.log('PASS OrgAdmin real service-wide close')

    const policy = '/escalation-policies/' + f.homePolicy
    await go(admin, policy)
    await admin.getByRole('button', { name: 'Edit', exact: true }).click()
    const policyDialog = admin.getByRole('dialog', {
      name: 'Edit Escalation Policy',
    })
    await policyDialog.getByRole('combobox', { name: 'Repeat Count' }).click()
    await expect(admin.getByRole('option')).toHaveText(
      Array.from({ length: 10 }, (_, i) => String(i)),
    )
    await admin.getByRole('option', { name: '9', exact: true }).click()
    await policyDialog.getByRole('button', { name: /submit|save/i }).click()
    await expect(policyDialog).toHaveCount(0)
    await go(admin, policy)
    await expect(
      admin.getByText('Repeat 9 times', { exact: true }),
    ).toBeVisible()
    const invalidRepeat = await admin.evaluate(
      async ({ id }) => {
        const response = await fetch('/api/graphql', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            query:
              'mutation($input:UpdateEscalationPolicyInput!){updateEscalationPolicy(input:$input)}',
            variables: { input: { id, repeat: 10 } },
          }),
        })
        return response.json()
      },
      { id: f.homePolicy },
    )
    expect(invalidRepeat.errors).toBeTruthy()
    await admin.reload()
    await expect(
      admin.getByText('Repeat 9 times', { exact: true }),
    ).toBeVisible()
    console.log(
      'PASS OrgAdmin real Repeat options 0–9, save/reload 9 and backend rejection of 10',
    )

    for (const actor of ['paa', 'pd0']) {
      const platform = await open(
        actor,
        '/alerts?org=all&allServices=1&filter=all',
      )
      await expect(
        platform.getByText(/Foreign G-ALERT browser alert/),
      ).toBeVisible()
      await platform.locator('#content').evaluate((content) => {
        content.scrollTop = content.scrollHeight
      })
      await expect(platform.getByText(/Foreign alert pagination/)).toHaveCount(
        32,
      )
      await go(platform, '/alerts/' + f.evidence.Foreign)
      await expect(
        platform.getByText(/Foreign G-ALERT browser alert/),
      ).toBeVisible()
      if (actor === 'paa') {
        await platform
          .getByRole('button', { name: 'Acknowledge', exact: true })
          .click()
        await expect(alertStatus(platform)).toHaveText('ACKNOWLEDGED')
      } else {
        await platform
          .getByRole('button', { name: 'Close', exact: true })
          .click()
        await expect(alertStatus(platform)).toHaveText('CLOSED')
      }
      await go(platform, '/alerts?org=all&allServices=1&filter=all')
      await platform
        .getByRole('combobox', { name: 'Management organization' })
        .click()
      await platform.getByRole('option', { name: 'Synthetic b' }).click()
      await expect(platform).toHaveURL(new RegExp('org=' + f.foreignOrg))
      await go(
        platform,
        '/alerts?org=' + f.foreignOrg + '&allServices=1&filter=all',
      )
      await expect(
        platform.getByText(/Foreign G-ALERT browser alert/),
      ).toBeVisible()
      await expect(platform.getByText(/G-ALERT member manual/)).toHaveCount(0)
      await platform.locator('#content').evaluate((content) => {
        content.scrollTop = content.scrollHeight
      })
      await expect(platform.getByText(/Foreign alert pagination/)).toHaveCount(
        32,
      )
      await expect(platform.getByText(/G-ALERT member manual/)).toHaveCount(0)
      await go(platform, logsPath)
      await expect(platform.getByText('Unknown', { exact: true })).toBeVisible()
      await expect(platform.getByText('Failed', { exact: true })).toBeVisible()
      let releaseSingle = (): void => {}
      const singleRead = new Promise<void>((resolve) => {
        releaseSingle = resolve
      })
      const delaySingle = async (route: Route): Promise<void> => {
        const body = route.request().postDataJSON()
        if (
          body?.operationName === 'alertNotificationEvidence' &&
          body.variables?.messageID === f.evidence.Single
        ) {
          await singleRead
        }
        await route.fallback()
      }
      await platform.route(endpoint, delaySingle)
      for (const [label, id, summary] of [
        [
          'Alert Bundle Notification',
          f.evidence.Bundle,
          '2 originally notified, 1 removed',
        ],
        [
          'Alert Notification',
          f.evidence.Single,
          '1 originally notified, 0 removed',
        ],
      ]) {
        const row = platform
          .getByRole('button')
          .filter({ has: platform.getByText(label, { exact: true }) })
          .filter({ has: platform.getByText('Delivered', { exact: true }) })
        await row.getByText(label, { exact: true }).click()
        const drawer = platform.getByRole('region', {
          name: 'Message log details',
        })
        try {
          await expect(drawer).toContainText(id)
          if (id === f.evidence.Single) {
            await expect(drawer).toContainText('Loading notification evidence')
            await expect(drawer).not.toContainText('2 originally notified')
            releaseSingle()
          }
        } catch (error) {
          releaseSingle()
          console.log('Message Logs drawer diagnostic', {
            role: actor,
            label,
            path: new URL(platform.url()).pathname,
            headingCount: await platform
              .getByText('Log Details', { exact: true })
              .count(),
            drawerCount: await platform.locator('.MuiDrawer-root').count(),
            pageErrors: uncaught,
          })
          throw error
        }
        await expect(drawer).toContainText(summary)
        await expect(
          drawer.getByRole('link', { name: 'Alert #' + f.evidence.Retained }),
        ).toBeVisible()
        await expect(
          drawer.getByRole('link', { name: 'Alert #' + f.evidence.Removed }),
        ).toHaveCount(0)
        await expect(drawer).toContainText('Delivery attempts')
        await expect(drawer).toContainText('accepted')
        await expect(drawer).toContainText('Response results')
        await expect(drawer).toContainText('close · applied')
        await expect(
          drawer.getByText('Status History', { exact: true }),
        ).toBeVisible()
        await expect(drawer.getByText('sending', { exact: true })).toBeVisible()
        await expect(
          drawer.getByText('delivered', { exact: true }),
        ).toBeVisible()
        await expect(drawer).not.toContainText(
          'unprojected-status-detail-sentinel',
        )
      }
      await platform.unroute(endpoint, delaySingle)
      console.log(
        'PASS ' +
          actor +
          ' real Global Alerts and PA Single/Bundle evidence drawer after retention',
      )
    }
    for (const actor of ['oa', 'om', 'od']) {
      const denied = await open(actor, logsPath)
      await expect(
        denied.getByText(
          actor === 'od'
            ? 'Your Home is Default. Ordinary business access is unavailable.'
            : 'PlatformAdmin authority is required for message diagnostics.',
        ),
      ).toBeVisible()
    }
    await go(admin, '/services/' + f.homeService)
    await admin.getByRole('button', { name: 'Delete', exact: true }).click()
    const deletion = admin.getByRole('dialog', { name: 'Delete Service' })
    await expect(deletion).toContainText(
      /deletion is unavailable|deletion is blocked/i,
    )
    await expect(
      deletion.getByRole('button', { name: 'Confirm', exact: true }),
    ).toBeDisabled()
    console.log(
      'PASS OrgAdmin real D09 deletion protection with retained outgoing notification evidence',
    )
    expect(uncaught).toEqual([])
    await go(member, '/alerts/' + manual)
    await expect(alertStatus(member)).toHaveText('CLOSED')
    console.log('PASS browser scenarios completed')
  } finally {
    await browser.close()
  }
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
