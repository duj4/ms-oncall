export function directoryContactLink(contact: {
  purpose: string
  address: string
}): string | undefined {
  if (
    ['office_phone', 'work_mobile', 'on_call_phone'].includes(contact.purpose)
  ) {
    return /^\+[1-9]\d{1,14}$/.test(contact.address)
      ? 'tel:' + contact.address
      : undefined
  }
  if (contact.purpose !== 'work_email') return undefined
  const match = /^([^@\s]+)@([a-z\d.-]+)$/i.exec(contact.address)
  if (!match) return undefined
  return 'mailto:' + encodeURIComponent(match[1]) + '@' + match[2]
}
