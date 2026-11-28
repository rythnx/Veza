// Initialize theme synchronously before render to prevent flash
try {
  const saved = localStorage.getItem('veza-theme')
  const systemDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
  const theme = saved === 'light' ? 'light' : saved === 'system' ? (systemDark ? 'dark' : 'light') : 'dark'
  document.documentElement.dataset.theme = theme
} catch {
  // ignore
}

import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './app/App'

const rootElement = document.getElementById('root')

if (!rootElement) {
  throw new Error('Root element not found in DOM')
}

createRoot(rootElement).render(
  <StrictMode>
    <App />
  </StrictMode>
)

