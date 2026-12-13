// Initialize theme synchronously before render to prevent flash
try {
  const saved = localStorage.getItem('veza-theme')
  const systemDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
  const theme = saved === 'light' ? 'light' : saved === 'system' ? (systemDark ? 'dark' : 'light') : 'dark'
  document.documentElement.dataset.theme = theme
} catch {
  // ignore
}

import { Component, StrictMode, type ErrorInfo, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './app/App'

interface ErrorBoundaryState {
  hasError: boolean
}

class ErrorBoundary extends Component<{ children: ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false }

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('Unhandled render error:', error, info)
  }

  render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          style={{
            minHeight: '100vh',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            justifyContent: 'center',
            gap: '12px',
            padding: '24px',
            background: '#0b0b0a',
            color: '#f2efe8',
            textAlign: 'center',
          }}
        >
          <h1 style={{ fontSize: '18px', fontWeight: 600 }}>Something went wrong</h1>
          <p style={{ fontSize: '13px', color: '#9c978e', maxWidth: '380px' }}>
            VEZA encountered an unexpected error while rendering this view. Reload to recover.
          </p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            style={{
              padding: '8px 16px',
              borderRadius: '10px',
              background: '#dec9b2',
              color: '#14110e',
              fontSize: '13px',
              fontWeight: 600,
              border: 'none',
              cursor: 'pointer',
            }}
          >
            Reload VEZA
          </button>
        </div>
      )
    }
    return this.props.children
  }
}

const rootElement = document.getElementById('root')

if (!rootElement) {
  throw new Error('Root element not found in DOM')
}

createRoot(rootElement).render(
  <StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </StrictMode>
)

