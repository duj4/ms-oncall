import React from 'react'
import { gql, useMutation } from 'urql'
import FormDialog from '../dialogs/FormDialog'
import { nonFieldErrors } from '../util/errutil'

const mutation = gql`
  mutation RevokeIntegrationKey($id: ID!) {
    revokeIntegrationKey(id: $id)
  }
`

export default function IntegrationKeyRevokeDialog(props: {
  keyID: string
  name: string
  onClose: () => void
  onSuccess: () => void
}): React.JSX.Element {
  const [result, revoke] = useMutation(mutation)
  return (
    <FormDialog
      title='Revoke Integration Key'
      caption={`${props.name} will immediately stop accepting new requests. Revocation is permanent.`}
      confirm
      primaryActionLabel='Revoke'
      loading={result.fetching}
      errors={nonFieldErrors(result.error)}
      onClose={props.onClose}
      onSubmit={() => {
        revoke(
          { id: props.keyID },
          {
            additionalTypenames: ['IntegrationKey', 'Service'],
          },
        ).then((response) => {
          if (!response.error && response.data?.revokeIntegrationKey) {
            props.onSuccess()
          }
        })
      }}
    />
  )
}
