import { chromium, expect } from '@playwright/test'

async function main(): Promise<void> {
  let input = ''
  for await (const chunk of process.stdin) input += chunk
  const fixture = JSON.parse(input)
  const origin = new URL(fixture.url).origin
  const browser = await chromium.launch({ headless: true })
  try {
    for (const role of ['admin', 'user']) {
      const context = await browser.newContext({ serviceWorkers: 'block' })
      await context.route('**/*', (route) =>
        new URL(route.request().url()).origin === origin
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
      let errors = 0
      let requests = 0
      let retired = 0
      page.on('pageerror', () => errors++)
      page.on('request', (req) => {
        if (new URL(req.url()).pathname !== '/api/graphql') return
        requests++
        if (/swoStatus|swoAction|SWOState/i.test(req.postData() || req.url()))
          retired++
      })
      page.on('response', (res) => {
        if (res.status() >= 400 && res.url().startsWith(origin)) errors++
      })
      for (const path of ['/admin/switchover', '/admin/switchover/guide']) {
        await page.goto(origin + path)
        await expect(
          page.getByText(/page you were trying to reach could not be found/),
        ).toBeVisible()
        await expect(page.locator('[role=navigation]')).toBeVisible()
        await expect(page.locator('a[href*="/admin/switchover"]')).toHaveCount(
          0,
        )
        await expect(
          page.getByRole('button', { name: /^(Reset|Execute)$/ }),
        ).toHaveCount(0)
        await page.waitForTimeout(1200)
      }
      if (role === 'admin') {
        await page.goto(origin + '/admin/config')
        await expect(page.locator('#accordion-General')).toBeVisible()
        await expect(page.locator('#accordion-Webhook')).toBeVisible()
      } else {
        await expect(page.locator('a[href="/admin/config"]')).toHaveCount(0)
      }
      expect(requests).toBeGreaterThan(0)
      expect(retired).toBe(0)
      expect(errors).toBe(0)
      console.log(
        role,
        requests,
        'GraphQL requests, no retired calls or page errors',
      )
      await context.close()
    }
    console.log('Both roles checked')
  } finally {
    await browser.close()
  }
}

main().catch((error) => {
  console.error(error.message)
  process.exitCode = 1
})
