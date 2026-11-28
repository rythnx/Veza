import * as React from 'react'

export interface TextFieldProps extends React.InputHTMLAttributes<HTMLInputElement> {
  label: string
  error?: string
  className?: string
}

export function TextField({ label, error, className, ...props }: TextFieldProps) {
  return (
    <div className={`text-field ${error ? 'error' : ''} ${className ?? ''}`}>
      <label>{label}</label>
      <input {...props} className={error ? 'error' : undefined} />
      {error && <span className="error" role="alert">{error}</span>}
    </div>
  )
}
