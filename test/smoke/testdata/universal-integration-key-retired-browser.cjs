const { chromium, expect } = require('@playwright/test')

async function main() {
  let input = ''
  for await (const chunk of process.stdin) input += chunk
  const fixture = JSON.parse(input)
  const origin = new URL(fixture.url).origin
  const browser = await chromium.launch({
    executablePath: process.env.UIK_CHROMIUM_EXECUTABLE,
    headless: true,
  })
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
    const list = `${origin}/services/${fixture.serviceID}/integration-keys`
    await page.goto(list)
    await expect(page.getByText('Generic A', { exact: true })).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Revoke' }).first(),
    ).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Manage', exact: true }),
    ).toHaveCount(0)

    await page.getByRole('button', { name: 'Create Integration Key' }).click()
    await page.getByRole('combobox', { name: 'Type' }).click()
    await expect(page.getByRole('option', { name: /Generic/ })).toBeVisible()
    await expect(page.getByRole('option', { name: /Universal/ })).toHaveCount(0)

    await page.goto(`${list}/${fixture.keyID}`)
    await expect(
      page.getByText(
        'Sorry, the page you were trying to reach could not be found.',
      ),
    ).toBeVisible()
    console.log(
      'Traditional key UI is accessible and the former UIK controls and route are absent.',
    )
  } finally {
    await browser.close()
  }
}

main().catch((err) => {
  console.error(err)
  process.exitCode = 1
})
