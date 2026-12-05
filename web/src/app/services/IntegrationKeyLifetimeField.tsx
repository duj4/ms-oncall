import React, { useState } from 'react'
import MenuItem from '@mui/material/MenuItem'
import Stack from '@mui/material/Stack'
import TextField from '@mui/material/TextField'

const presets = [30, 60, 90, 180]

export default function IntegrationKeyLifetimeField(props: {
  days?: number
  disabled?: boolean
  error?: string
  onChange: (days: number) => void
}): React.JSX.Element {
  const days = props.days ?? 90
  const [custom, setCustom] = useState(!presets.includes(days))

  return (
    <Stack spacing={2}>
      <TextField
        select
        fullWidth
        label='Key lifetime'
        value={custom ? 'custom' : days}
        disabled={props.disabled}
        error={!custom && !!props.error}
        helperText={!custom ? props.error : undefined}
        onChange={(event) => {
          const choice = String(event.target.value)
          setCustom(choice === 'custom')
          props.onChange(choice === 'custom' ? 0 : Number(choice))
        }}
      >
        {presets.map((value) => (
          <MenuItem key={value} value={value}>
            {value} days
          </MenuItem>
        ))}
        <MenuItem value='custom'>Custom</MenuItem>
      </TextField>
      {custom && (
        <TextField
          fullWidth
          label='Custom lifetime in days'
          type='number'
          required
          value={days || ''}
          inputProps={{ min: 1, max: 180, step: 1 }}
          disabled={props.disabled}
          error={!!props.error}
          helperText={props.error ?? 'Enter a whole number from 1 to 180.'}
          onChange={(event) => props.onChange(Number(event.target.value))}
        />
      )}
    </Stack>
  )
}
