import getServiceFilters, {
  stripLegacyIntegrationKeySearch,
} from './getServiceFilters'

test.each([
  ['wcbn.fm/rfaa=88.3 ann arbor', 'wcbn.fm/rfaa', '88.3 ann arbor'],
  ['foo!=bar', 'foo', 'bar'],
  ['foo=bar=baz', 'foo', 'bar=baz'],
  ['foo=bar!=baz', 'foo', 'bar!=baz'],
  ['foo=bar===!==', 'foo', 'bar===!=='],
])('splits the first label operator in %s', (input, labelKey, labelValue) => {
  expect(getServiceFilters(input)).toEqual({ labelKey, labelValue })
})

test('removes only the old credential selector from service navigation', () => {
  const old = 'token=00000000-0000-0000-0000-000000000001'
  expect(stripLegacyIntegrationKeySearch(old)).toBe('')
  expect(stripLegacyIntegrationKeySearch(old + ' team=infra')).toBe(
    'team=infra',
  )
  expect(stripLegacyIntegrationKeySearch('token=label-value')).toBe(
    'token=label-value',
  )
})
