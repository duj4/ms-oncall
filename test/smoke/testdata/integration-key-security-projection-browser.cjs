const { chromium, expect } = require('@playwright/test')

async function main() {
  let input = ''
  for await (const chunk of process.stdin) input += chunk
  const fixture = JSON.parse(input)
  const origin = new URL(fixture.url).origin
  const browser = await chromium.launch({
    executablePath: process.env.INTEGRATION_KEY_CHROMIUM,
    headless: true,
  })
  try {
    const context = await browser.newContext({
      serviceWorkers: 'block',
      permissions: ['clipboard-read', 'clipboard-write'],
    })
    let staleConfirmation = false
    await context.route('**/*', (route) => {
      const request = route.request()
      if (new URL(request.url()).origin !== origin) return route.abort()
      if (
        staleConfirmation &&
        new URL(request.url()).pathname === '/api/graphql' &&
        request.postData()?.includes('mutation') &&
        request.postData()?.includes('deleteAll')
      ) {
        staleConfirmation = false
        return route.fulfill({
          json: {
            data: null,
            errors: [
              {
                message: 'Synthetic stale confirmation',
                extensions: { code: 'DELETION_DEPENDENCY_CHANGED' },
              },
            ],
          },
        })
      }
      return route.continue()
    })
    const signIn = (value) =>
      context.addCookies([
        { name: fixture.cookieName, value, url: origin, httpOnly: true },
      ])
    await signIn(fixture.admin)
    const page = await context.newPage()
    page.setDefaultTimeout(8000)
    let lastNavigationContainsCredential = false
    page.on('framenavigated', (frame) => {
      lastNavigationContainsCredential ||= frame
        .url()
        .includes(fixture.credential)
    })
    const service = origin + '/services/' + fixture.serviceID
    const list = service + '/integration-keys'
    await page.goto(list)
    await expect(page.getByText('Browser Key', { exact: true })).toBeVisible()
    const count = await page.evaluate(
      (credential) =>
        Array.from(document.querySelectorAll('a[href]')).filter((a) =>
          a.href.includes(credential),
        ).length,
      fixture.credential,
    )
    if (count) throw new Error('An Integration URL is a navigable link')
    if (
      !(await page.locator('body').innerText()).includes(fixture.credential)
    ) {
      throw new Error('Missing visible Integration URL in authorized view')
    }
    const keyList = page.locator('[data-cy="int-keys"]')
    await keyList.getByRole('button', { name: /^Copy/ }).first().click()
    const copied = await page.evaluate(() => navigator.clipboard.readText())
    if (!copied.includes(fixture.credential)) {
      throw new Error('Copy did not return the authorized Integration URL')
    }

    await page.getByRole('button', { name: 'Create Integration Key' }).click()
    const create = page.getByRole('dialog')
    await create.getByLabel('Name').fill('Browser Lifecycle Key')
    await create.getByRole('button', { name: 'Submit', exact: true }).click()
    const title = page.getByText('Browser Lifecycle Key', { exact: true })
    await expect(title).toBeVisible()
    const row = page.getByRole('listitem').filter({ has: title })
    await row.getByRole('button', { name: 'Revoke', exact: true }).click()
    await page
      .getByRole('dialog')
      .getByRole('button', { name: 'Revoke', exact: true })
      .click()
    await expect(row.getByText('Revoked', { exact: true })).toBeVisible()
    await row.getByRole('button', { name: 'Delete this key.' }).click()
    const deletion = page.getByRole('dialog')
    await expect(
      deletion.getByRole('button', { name: 'Confirm' }),
    ).toBeDisabled()
    const acknowledge = deletion.getByRole('checkbox', { name: /acknowledge/i })
    const confirm = deletion.getByRole('button', { name: 'Confirm' })
    await acknowledge.check()
    staleConfirmation = true
    await confirm.click()
    await expect(
      deletion.getByText(/Dependencies or confirmation requirements changed/),
    ).toBeVisible()
    await expect(confirm).toBeDisabled()
    await acknowledge.check()
    await confirm.click()
    await expect(title).toHaveCount(0)
    await page.reload()
    await expect(page.getByText('Browser Key', { exact: true })).toBeVisible()

    await context.clearCookies()
    await signIn(fixture.member)
    await page.reload()
    await expect(page.getByText('Sorry, an error occurred.')).toBeVisible()
    await expect(page.getByText('Browser Key', { exact: true })).toHaveCount(0)
    await expect(
      page.getByRole('button', { name: 'Create Integration Key' }),
    ).toHaveCount(0)
    if ((await page.locator('body').innerText()).includes(fixture.credential)) {
      throw new Error('Unauthorized view still contains the Integration URL')
    }
    await page.goto(service)
    const quickLinks = page.locator('[data-cy="route-links"]')
    await expect(quickLinks).toBeVisible()
    await expect(
      quickLinks.getByRole('link', { name: /Integration Keys/ }),
    ).toHaveCount(0)
    await context.clearCookies()
    await signIn(fixture.platform)
    await page.goto(list)
    await expect(page.getByText('Browser Key', { exact: true })).toBeVisible()
    await page
      .getByRole('combobox', { name: 'Management organization' })
      .click()
    await page
      .getByRole('option', { name: fixture.foreignOrg, exact: true })
      .click()
    await page
      .getByRole('link', { name: new RegExp(fixture.foreignServiceName) })
      .click()
    await page.getByRole('link', { name: /Integration Keys/ }).click()
    await expect(
      page.getByText('Foreign Browser Key', { exact: true }),
    ).toBeVisible()
    if ((await page.locator('body').innerText()).includes(fixture.credential)) {
      throw new Error('Previous Organization Integration URL remains visible')
    }
    if (lastNavigationContainsCredential)
      throw new Error('Credential entered browser navigation')
    console.log(
      'Integration URL display and copy, management lifecycle, refresh, stale D09 confirmation, signed session and Organization change passed.',
    )
  } finally {
    await browser.close()
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : 'Browser test failed')
  process.exitCode = 1
})
