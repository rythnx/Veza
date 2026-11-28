import * as React from 'react'

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost' | 'icon'
  size?: 'sm' | 'md' | 'lg'
  className?: string
}

export function Button({ variant = 'secondary', size = 'md', className, children, ...props }: ButtonProps) {
  const sizeClass = size ? `btn-${size}` : ''
  return (
    <button className={`button ${variant} ${sizeClass} ${className ?? ''}`} {...props}>
      {children}
    </button>
  )
}
