import React, { useState } from 'react'
import { useMutation, gql } from 'urql'
import Button from '@mui/material/Button'
import Checkbox from '@mui/material/Checkbox'
import FormGroup from '@mui/material/FormGroup'
import FormControlLabel from '@mui/material/FormControlLabel'
import TextField from '@mui/material/TextField'
import { Card, CardContent, CardHeader, Typography } from '@mui/material'
import CardActions from '../../details/CardActions'

const mutation = gql`
  mutation SetAlertNoiseReasonMutation($input: UpdateAlertsInput!) {
    updateAlerts(input: $input) {
      id
      noiseReason
    }
  }
`

interface AlertFeedbackProps {
  alertID: number
  noiseReason: string
  onSaved: () => void
  onCancel?: () => void
}

export const options = ['False positive', 'Not actionable', 'Poor details']

export function useSaveAlertFeedback(): {
  save: (
    alertIDs: Array<string | number>,
    noiseReason: string,
  ) => Promise<number | null>
  fetching: boolean
  error: string
} {
  const [{ fetching }, commit] = useMutation<{
    updateAlerts?: Array<{ id: string; noiseReason: string }> | null
  }>(mutation)
  const [error, setError] = useState('')

  async function save(
    alertIDs: Array<string | number>,
    noiseReason: string,
  ): Promise<number | null> {
    setError('')
    try {
      const result = await commit({ input: { alertIDs, noiseReason } })
      if (result.error) {
        setError(result.error.message)
        return null
      }
      const updated = result.data?.updateAlerts
      if (Array.isArray(updated) && updated.length === alertIDs.length) {
        return updated.length
      }
    } catch (error) {
      if (error instanceof Error) {
        setError(error.message)
        return null
      }
    }
    setError('The server did not confirm the feedback update.')
    return null
  }

  return { save, fetching, error }
}

export default function AlertFeedback(
  props: AlertFeedbackProps,
): React.JSX.Element {
  const { alertID, noiseReason, onSaved, onCancel } = props
  const initialReasons = noiseReason ? noiseReason.split('|') : []
  const initialOther = initialReasons
    .filter((reason) => !options.includes(reason))
    .join('|')
  const [noiseReasons, setNoiseReasons] = useState(
    initialReasons.filter((reason) => options.includes(reason)),
  )
  const [other, setOther] = useState(initialOther)
  const [otherChecked, setOtherChecked] = useState(Boolean(initialOther))
  const { save, fetching, error } = useSaveAlertFeedback()

  function handleSubmit(): void {
    let n = noiseReasons.slice()
    if (other !== '' && otherChecked) n = [...n, other]
    save([alertID], n.join('|')).then((count) => {
      if (count) onSaved()
    })
  }

  function handleCheck(
    e: React.ChangeEvent<HTMLInputElement>,
    noiseReason: string,
  ): void {
    if (e.target.checked) {
      setNoiseReasons([...noiseReasons, noiseReason])
    } else {
      setNoiseReasons(noiseReasons.filter((n) => n !== noiseReason))
    }
  }

  return (
    <Card>
      <CardHeader
        title={noiseReason ? 'Edit feedback' : 'Is this alert noise?'}
      />
      <CardContent sx={{ pt: 0 }}>
        <FormGroup>
          {options.map((option) => (
            <FormControlLabel
              key={option}
              label={option}
              control={
                <Checkbox
                  data-cy={option}
                  checked={noiseReasons.includes(option)}
                  onChange={(e) => handleCheck(e, option)}
                />
              }
            />
          ))}

          <FormControlLabel
            value='Other'
            label={
              <TextField
                fullWidth
                size='small'
                value={other}
                placeholder='Other (please specify)'
                onFocus={() => setOtherChecked(true)}
                onChange={(e) => {
                  setOther(e.target.value)
                }}
              />
            }
            control={
              <Checkbox
                checked={otherChecked}
                onChange={(e) => {
                  setOtherChecked(e.target.checked)
                  if (!e.target.checked) {
                    setOther('')
                  }
                }}
              />
            }
            disableTypography
          />
        </FormGroup>
        {error && (
          <Typography role='alert' color='error' sx={{ pt: 2 }}>
            {error}
          </Typography>
        )}
      </CardContent>
      <CardActions
        primaryActions={[
          <Button
            aria-label='Submit noise reasons'
            key='submit'
            variant='contained'
            onClick={handleSubmit}
            disabled={
              fetching ||
              (!noiseReasons.length && !(otherChecked && other) && !noiseReason)
            }
          >
            Submit
          </Button>,
        ]}
        secondaryActions={
          onCancel
            ? [
                <Button key='cancel' onClick={onCancel} disabled={fetching}>
                  Cancel
                </Button>,
              ]
            : undefined
        }
      />
    </Card>
  )
}
