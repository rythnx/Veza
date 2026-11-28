export interface ToastProps {
  message: string
}

export function Toast({ message }: ToastProps) {
  return (
    <div className="toast-container" role="status" aria-live="polite">
      <div className="toast-banner">
        <span className="toast-dot" />
        <span>{message}</span>
      </div>
    </div>
  )
}
