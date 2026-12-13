import * as React from 'react'

export interface TextFieldProps extends React.InputHTMLAttributes<HTMLInputElement> {
  label: string
  error?: string
  className?: string
}

export function TextField({ label, error, className, id, ...props }: TextFieldProps) {
  const generatedId = React.useId()
  const inputId = id ?? generatedId
  const errorId = error ? `${inputId}-error` : undefined

  return (
    <div className={`text-field ${error ? 'error' : ''} ${className ?? ''}`}>
      <label htmlFor={inputId}>{label}</label>
      <input
        {...props}
        id={inputId}
        className={error ? 'error' : undefined}
        aria-invalid={error ? true : undefined}
        aria-describedby={errorId}
      />
      {error && <span id={errorId} className="error" role="alert">{error}</span>}
    </div>
  )
}
