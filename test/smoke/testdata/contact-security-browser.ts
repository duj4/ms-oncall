import { chromium, expect, type Page } from '@playwright/test'

type BrowserFixture = {
  url: string
  cookieName: string
  platform: string
  owner: string
  member: string
  ownerID: string
  name: string
}

async function main(): Promise<void> {
  let input = ''
  for await (const chunk of process.stdin) input += chunk
  const fixture = JSON.parse(input) as BrowserFixture
  const base = new URL(fixture.url)
  const browser = await chromium.launch({
    executablePath: process.env.CONTACT_HEALTH_CHROMIUM_EXECUTABLE,
    headless: true,
  })

  async function open(
    role: 'platform' | 'owner' | 'member',
    path: string,
  ): Promise<Page> {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 900 },
      serviceWorkers: 'block',
    })
    await context.route('**/*', (route) =>
      new URL(route.request().url()).origin === base.origin
        ? route.continue()
        : route.abort(),
    )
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
    await page.goto(new URL(path, base).toString())
    return page
  }

  try {
    const platform = await open('platform', '/')
    await platform
      .getByRole('button', { name: 'User notification health', exact: true })
      .click()
    await expect(
      platform.getByRole('heading', { name: 'User notification health' }),
    ).toBeVisible()
    await expect(platform).toHaveURL(/\/users\/notification-health$/)
    await platform
      .getByRole('button', {
        name: 'Notification Health for ' + fixture.name,
        exact: true,
      })
      .click()
    const summary = platform.getByRole('dialog')
    const webhook = summary
      .getByText('Webhook', { exact: true })
      .locator('xpath=ancestor::li[1]')
    await expect(webhook).toContainText('Verification unknown')
    await expect(summary).not.toContainText('browser-fixture')

    const member = await open('member', '/users')
    await expect(member.getByRole('link', { name: /om/ }).first()).toBeVisible()
    await expect(
      member.getByRole('button', { name: /^Notification Health for / }),
    ).toHaveCount(0)

    const owner = await open('owner', '/users/' + fixture.ownerID)
    await owner.getByRole('button', { name: 'Create Method' }).click()
    const form = owner.getByRole('dialog')
    await form.getByRole('combobox', { name: 'Destination Type' }).click()
    await owner.getByRole('option', { name: 'Webhook', exact: true }).click()
    const privateWebhook = form.getByRole('checkbox', {
      name: 'Private (required for Webhooks)',
    })
    await expect(privateWebhook).toBeChecked()
    await expect(privateWebhook).toBeDisabled()
    await form.getByRole('combobox', { name: 'Destination Type' }).click()
    await owner.getByRole('option', { name: 'Email', exact: true }).click()
    const privateEmail = form.getByRole('checkbox', {
      name: 'This is a private contact method',
    })
    await expect(privateEmail).toBeEnabled()
    await privateEmail.setChecked(true)
    await privateEmail.setChecked(false)
  } finally {
    await browser.close()
  }
}

main().catch((err) => {
  console.error(err)
  process.exitCode = 1
})
