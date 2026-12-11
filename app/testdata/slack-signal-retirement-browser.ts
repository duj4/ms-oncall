import { chromium, expect } from '@playwright/test'

async function main(): Promise<void> {
  let input = ''
  for await (const chunk of process.stdin) input += chunk
  const fixture = JSON.parse(input)
  const origin = new URL(fixture.url).origin
  const browser = await chromium.launch({ headless: true })
  try {
    const context = await browser.newContext({ serviceWorkers: 'block' })
    await context.route('**/*', (route) =>
      new URL(route.request().url()).origin === origin
        ? route.continue()
        : route.abort(),
    )
    await context.addCookies([
      {
        name: fixture.cookieName,
        value: fixture.session,
        url: fixture.url,
        httpOnly: true,
      },
    ])
    const page = await context.newPage()
    await page.goto(`${origin}/admin/config`)
    await expect(page.locator('#accordion-General')).toBeVisible()
    await expect(page.locator('#accordion-Webhook')).toBeVisible()
    await expect(page.locator('#accordion-Slack')).toHaveCount(0)

    await page.goto(
      `${origin}/schedules/${fixture.scheduleID}/on-call-notifications`,
    )
    await page.getByRole('button', { name: 'Create Notification Rule' }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog.getByText('Create Notification Rule')).toBeVisible()
    await dialog.getByRole('combobox', { name: 'Destination Type' }).click()
    await expect(page.getByRole('option', { name: 'Webhook' })).toBeVisible()
    await expect(page.getByRole('option', { name: /Slack/ })).toHaveCount(0)
    console.log('Retired Slack controls absent and Webhook controls available.')
  } finally {
    await browser.close()
  }
}

main().catch((error) => {
  console.error(error.message)
  process.exitCode = 1
})
