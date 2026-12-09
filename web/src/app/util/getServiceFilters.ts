// Old Service links could carry a credential selector before a label filter.
const legacyKeySearch =
  /^token=[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\s+|$)/i

export function stripLegacyIntegrationKeySearch(input: string): string {
  return input.replace(legacyKeySearch, '')
}

export default function getServiceFilters(input: string): {
  labelKey: string
  labelValue: string
} {
  const equals = input.indexOf('=')
  if (equals === -1) return { labelKey: '', labelValue: '' }
  return {
    labelKey: input.slice(0, equals).replace(/!$/, ''),
    labelValue: input.slice(equals + 1),
  }
}
