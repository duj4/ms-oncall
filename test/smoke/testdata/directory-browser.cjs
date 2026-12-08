const { chromium, expect } = require('@playwright/test')

async function main() {
  let input = ''
  for await (const chunk of process.stdin) input += chunk
  const fixture = JSON.parse(input)
  const base = new URL(fixture.url)
  const browser = await chromium.launch({
    executablePath: process.env.DIRECTORY_CHROMIUM_EXECUTABLE,
    headless: true,
  })
  async function open(role, viewport) {
    const context = await browser.newContext({
      viewport,
      serviceWorkers: 'block',
      timezoneId: 'America/New_York',
    })
    await context.route('**/*', (route) => {
      return new URL(route.request().url()).origin === base.origin
        ? route.continue()
        : route.abort()
    })
    await context.addCookies([
      {
        name: fixture.cookieName,
        value: fixture[role],
        url: fixture.url,
        httpOnly: true,
      },
    ])
    const page = await context.newPage()
    page.setDefaultTimeout(10000)
    return page
  }
  async function visit(page, path) {
    await page.goto(new URL(path, base).toString())
  }
  async function selectOrganization(page, name) {
    await page.getByRole('combobox', { name: /^Organization\b/ }).click()
    await page.getByRole('option', { name, exact: true }).click()
  }
  async function toggle(page, enabled) {
    await page.bringToFront()
    await page
      .getByRole('checkbox', { name: 'Enable On-Call Directory' })
      .setChecked(enabled)
    const mutation = page.waitForResponse(
      (response) =>
        response.url().endsWith('/api/graphql') &&
        response
          .request()
          .postData()
          ?.includes('mutation SetDirectoryPlatform'),
    )
    await page.getByRole('button', { name: 'Save Directory settings' }).click()
    const body = await (await mutation).json()
    expect(body.errors).toBeUndefined()
    await expect(
      page.getByRole('checkbox', { name: 'Enable On-Call Directory' }),
    ).toBeChecked({ checked: enabled })
  }
  try {
    const desktop = { width: 1280, height: 900 }
    const platform = await open('platform', desktop)
    await visit(platform, '/on-call-directory/platform')
    await platform
      .getByRole('textbox', { name: 'Directory Allowed Work Domains' })
      .fill('example.invalid')
    await toggle(platform, true)

    const owner = await open('owner', desktop)
    await visit(owner, '/on-call-directory/publication')
    await owner
      .getByRole('checkbox', { name: 'Enable Organization Directory' })
      .click()
    await expect(owner.getByText('Publication settings saved.')).toBeVisible()
    await owner
      .getByRole('checkbox', { name: 'Directory primary schedule' })
      .check()
    await owner
      .getByRole('checkbox', { name: 'Directory secondary schedule' })
      .check()
    await owner
      .getByRole('button', { name: 'Save published schedules' })
      .click()
    await expect(
      owner.getByRole('button', { name: 'Save published schedules' }),
    ).toBeDisabled()

    await visit(owner, '/profile')
    const list = owner.locator('[data-cy="contact-methods"]')
    const rowFor = (address) =>
      list.getByText(address, { exact: true }).locator('xpath=ancestor::li[1]')
    for (const address of fixture.addresses) {
      const row = rowFor(address)
      await row.getByRole('button', { name: 'Publish', exact: true }).click()
      await owner
        .getByRole('dialog')
        .getByRole('button', { name: 'Confirm publication' })
        .click()
      await expect(
        row.getByText('Directory · Published', { exact: true }),
      ).toBeVisible()
    }

    const reader = await open('reader', { width: 375, height: 760 })
    await visit(reader, '/on-call-directory')
    await selectOrganization(reader, fixture.organizationName)
    await expect(
      reader.getByRole('heading', { name: 'On Call Now' }),
    ).toBeVisible()
    await expect(reader.getByText('No published contact methods')).toBeVisible()
    for (const address of fixture.addresses) {
      await expect(reader.getByRole('link', { name: address })).toHaveAttribute(
        'href',
        'mailto:' + address,
      )
    }

    await toggle(platform, false)
    await reader.bringToFront()
    await reader.getByRole('button', { name: 'Refresh' }).click()
    await expect(
      reader.getByText(
        'The on-call directory is unavailable. Refresh to try again.',
      ),
    ).toBeVisible()
    await expect(
      reader.getByRole('link', { name: fixture.addresses[0] }),
    ).toHaveCount(0)
    await owner.bringToFront()
    await owner.reload()
    const first = rowFor(fixture.addresses[0])
    await first.getByRole('button', { name: 'Withdraw publication' }).click()
    await expect(first.getByText(/Directory · Not published/)).toBeVisible()

    await toggle(platform, true)
    await reader.bringToFront()
    await reader.getByRole('button', { name: 'Refresh' }).click()
    await expect(
      reader.getByRole('link', { name: fixture.addresses[1] }),
    ).toBeVisible()
    await expect(
      reader.getByRole('link', { name: fixture.addresses[0] }),
    ).toHaveCount(0)

    // A real response from the selected target can be held until after the
    // user changes organizations. It must never replace the newer target.
    let continueFirst
    const releaseFirst = new Promise((resolve) => {
      continueFirst = resolve
    })
    let startedFirst
    const awaitingFirst = new Promise((resolve) => {
      startedFirst = resolve
    })
    let completedFirst
    const firstCompleted = new Promise((resolve) => {
      completedFirst = resolve
    })
    let holdOnce = true
    await reader.route('**/api/graphql', async (route) => {
      const payload = route.request().postDataJSON()
      if (!holdOnce || !payload?.query?.includes('query DirectoryToday')) {
        return route.continue()
      }
      holdOnce = false
      const response = await route.fetch()
      startedFirst()
      await releaseFirst
      try {
        await route.fulfill({ response })
      } catch {
        // The requester aborts as soon as the selection changes.
      } finally {
        completedFirst()
      }
    })
    await reader.getByRole('button', { name: 'Refresh' }).click()
    await Promise.race([
      awaitingFirst,
      reader.waitForTimeout(10000).then(() => {
        throw new Error('The delayed organization request did not start')
      }),
    ])
    await expect(
      reader.getByRole('progressbar', { name: 'Loading directory' }),
    ).toBeVisible()
    await selectOrganization(reader, fixture.secondName)
    await expect(
      reader.getByText('No published shifts for this organization today.'),
    ).toBeVisible()
    continueFirst()
    await firstCompleted
    await expect(
      reader.getByRole('link', { name: fixture.addresses[1] }),
    ).toHaveCount(0)
    await reader.unroute('**/api/graphql')
    await selectOrganization(reader, fixture.organizationName)
    await expect(
      reader.getByRole('link', { name: fixture.addresses[1] }),
    ).toBeVisible()

    await visit(reader, '/profile')
    await reader.goBack()
    await expect(
      reader.getByRole('heading', {
        name: 'On-Call Directory',
        exact: true,
        level: 1,
      }),
    ).toBeVisible()
    await selectOrganization(reader, fixture.organizationName)
    await expect(
      reader.getByRole('link', { name: fixture.addresses[1] }),
    ).toBeVisible()
    const saved = await reader.evaluate(() =>
      JSON.stringify([
        Object.entries(localStorage),
        Object.entries(sessionStorage),
      ]),
    )
    expect(saved).not.toContain(fixture.addresses[1])

    const otherTab = await reader.context().newPage()
    await otherTab.bringToFront()
    await visit(otherTab, '/on-call-directory')
    await selectOrganization(otherTab, fixture.organizationName)
    await expect(
      otherTab.getByRole('link', { name: fixture.addresses[1] }),
    ).toBeVisible()
    await otherTab.getByRole('button', { name: 'Manage Profile' }).click()
    await otherTab.getByRole('button', { name: 'Logout' }).click()
    await expect(
      otherTab.getByRole('heading', {
        name: 'On-Call Directory',
        exact: true,
        level: 1,
      }),
    ).toHaveCount(0)
    await reader.bringToFront()
    await expect(
      reader.getByRole('link', { name: fixture.addresses[1] }),
    ).toHaveCount(0)

    const midnightPage = await open('platform', desktop)
    await midnightPage.bringToFront()
    const timeFixture = await fetch(fixture.clockURL, {
      method: 'POST',
      redirect: 'error',
    })
    expect(timeFixture.ok).toBe(true)
    const { browserClock, currentDate, nextDate } = await timeFixture.json()
    await midnightPage.clock.install({ time: new Date(browserClock) })
    await visit(midnightPage, '/on-call-directory')
    await selectOrganization(midnightPage, fixture.secondName)
    await expect(midnightPage.getByText(new RegExp(currentDate))).toBeVisible()
    // A foreground browser in America/New_York refreshes automatically when
    // the selected organization's actual PostgreSQL date crosses UTC midnight.
    await expect(midnightPage.getByText(new RegExp(nextDate))).toBeVisible({
      timeout: 35000,
    })
    console.log(
      'Chromium verified settings, withdrawal, narrow Directory visibility, stale target response rejection, browser back, midnight refresh, and logout across tabs',
    )
  } finally {
    await browser.close()
  }
}

main().catch((err) => {
  console.error(err.stack)
  process.exitCode = 1
})
