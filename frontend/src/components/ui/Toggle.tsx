export interface ToggleProps {
  checked: boolean
  onChange: (value: boolean) => void
  label?: string
  ariaLabel?: string
  className?: string
}

export function Toggle({ checked, onChange, label, ariaLabel, className }: ToggleProps) {
  const effectiveLabel = label || ariaLabel || 'Toggle'
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={effectiveLabel}
      className={`custom-toggle-switch ${checked ? 'is-active' : ''} ${className ?? ''}`}
      onClick={() => onChange(!checked)}
    >
      <span className="toggle-track">
        <span className="toggle-thumb" />
      </span>
    </button>
  )
}
