import { directoryContactLink } from './contactLink'

describe('Directory device links', () => {
  test('only formats valid international numbers for known Voice purposes', () => {
    const address = '+12025550123'
    expect(directoryContactLink({ purpose: 'office_phone', address })).toBe(
      'tel:' + address,
    )
    expect(
      directoryContactLink({ purpose: 'unknown', address }),
    ).toBeUndefined()
    expect(
      directoryContactLink({
        purpose: 'office_phone',
        address: address + ';ext=42',
      }),
    ).toBeUndefined()
    expect(
      directoryContactLink({
        purpose: 'office_phone',
        address: 'https://example.invalid',
      }),
    ).toBeUndefined()
  })

  test('escapes mailbox characters that would be interpreted as URI delimiters', () => {
    expect(
      directoryContactLink({
        purpose: 'work_email',
        address: 'ops?team@example.invalid',
      }),
    ).toBe('mailto:ops%3Fteam@example.invalid')
    expect(
      directoryContactLink({
        purpose: 'work_email',
        address: 'ops@example.invalid?subject=extra',
      }),
    ).toBeUndefined()
    expect(
      directoryContactLink({
        purpose: 'work_email',
        address: 'ops\n@example.invalid',
      }),
    ).toBeUndefined()
  })
})
