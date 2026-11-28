import React, { useEffect, useState, useCallback } from 'react'
import { cryptoService } from '../../services/crypto/cryptoService'

export interface FirstVisitLoaderProps {
  onComplete: () => void
}

const CRITICAL_ASSETS = [
  '/brand/veza-mark.png',
  '/brand/veza-wordmark.png',
  '/assets/ribbon-wave.svg',
]

function preloadImage(src: string): Promise<void> {
  return new Promise((resolve) => {
    const img = new Image()
    img.src = src
    img.onload = () => resolve()
    img.onerror = () => resolve() // Continue even if single asset fails
  })
}

export const FirstVisitLoader: React.FC<FirstVisitLoaderProps> = ({ onComplete }) => {
  const [progress, setProgress] = useState(10)
  const [status, setStatus] = useState('Initializing application...')
  const [error, setError] = useState<string | null>(null)
  const [isFadingOut, setIsFadingOut] = useState(false)

  const runInitialization = useCallback(async () => {
    try {
      setError(null)
      const prefersReducedMotion =
        typeof window !== 'undefined' &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches

      // Step 1: Typography and font readiness
      setStatus('Verifying typography & system fonts...')
      setProgress(25)
      if (document.fonts) {
        await Promise.race([
          document.fonts.ready,
          new Promise((r) => setTimeout(r, 1200)),
        ])
      }

      // Step 2: Critical visual assets
      setStatus('Preloading essential visual assets...')
      setProgress(50)
      await Promise.all(CRITICAL_ASSETS.map((src) => preloadImage(src)))

      // Step 3: Cryptographic runtime readiness
      setStatus('Initializing end-to-end cryptographic runtime...')
      setProgress(75)
      await cryptoService.ensureIdentityKeys().catch((err) => {
        console.warn('Identity keys initialization notice:', err)
      })

      // Step 4: Finalize route and state readiness
      setStatus('Preparing workspace...')
      setProgress(100)

      // Mark first visit as completed so subsequent visits load instantly
      if (typeof window !== 'undefined') {
        localStorage.setItem('veza_first_visit_completed', 'true')
      }

      if (prefersReducedMotion) {
        onComplete()
      } else {
        await new Promise((r) => setTimeout(r, 300))
        setIsFadingOut(true)
        setTimeout(() => {
          onComplete()
        }, 500)
      }
    } catch (err) {
      console.error('VEZA initialization error:', err)
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to complete initialization. Please verify your connection.'
      )
    }
  }, [onComplete])

  useEffect(() => {
    let cancelled = false
    const timer = setTimeout(() => {
      if (!cancelled) {
        runInitialization()
      }
    }, 0)
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [runInitialization])

  return (
    <div
      className={`fixed inset-0 z-50 flex flex-col items-center justify-center p-6 bg-[#100E0C]/90 backdrop-blur-xl text-center select-none overflow-hidden transition-opacity duration-500 ${
        isFadingOut ? 'opacity-0 pointer-events-none' : 'opacity-100'
      }`}
      role="alert"
      aria-busy="true"
      aria-label="VEZA Is Loading"
    >
      {/* Background ambient radial lighting */}
      <div
        className="absolute inset-0 pointer-events-none"
        style={{
          background:
            'radial-gradient(circle at 50% 40%, rgba(200, 184, 154, 0.05) 0%, transparent 60%)',
        }}
      />

      {/* Decorative vector waveform */}
      <div className="absolute inset-0 opacity-15 pointer-events-none flex items-center justify-center">
        <svg
          viewBox="0 0 1440 320"
          className="w-full h-auto max-h-[400px] text-[#C8B89A]"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.2"
        >
          <path d="M 0 160 C 320 80 540 240 820 160 C 1100 80 1280 200 1440 160" />
          <path d="M 0 180 C 280 120 500 220 800 140 C 1120 60 1320 180 1440 150" opacity="0.6" />
        </svg>
      </div>

      <div className="relative z-10 flex flex-col items-center max-w-sm w-full">
        {/* Brandmark entrance */}
        <div className="w-16 h-16 mb-2 flex items-center justify-center">
          <img
            src="/brand/veza-mark.png"
            alt="VEZA"
            className="w-12 h-12 object-contain drop-shadow-[0_4px_24px_rgba(200,184,154,0.4)] animate-[fadeIn_0.6s_ease-out]"
          />
        </div>

        {/* Required Mandatory Text */}
        <h1 className="text-2xl sm:text-3xl font-sans font-bold tracking-tight text-[#F2EFE8] mt-2 mb-1">
          VEZA Is Loading.
        </h1>
        <p className="text-sm text-[#827E76] font-normal tracking-wide">
          Please wait, don't close this window.
        </p>

        {/* Refined progress bar */}
        {!error && (
          <div className="w-64 mt-6">
            <div className="h-1 w-full bg-[#1A1917] rounded-full overflow-hidden border border-[rgba(200,184,154,0.14)]">
              <div
                className="h-full bg-[#C8B89A] transition-all duration-300 ease-out rounded-full shadow-[0_0_12px_rgba(200,184,154,0.35)]"
                style={{ width: `${progress}%` }}
              />
            </div>
            <p className="text-[11px] font-mono text-[#77736B] tracking-wider uppercase mt-3">
              {status}
            </p>
          </div>
        )}

        {/* Error / Retry Fallback */}
        {error && (
          <div className="mt-6 p-4 rounded-xl bg-[#1C1615] border border-[#C77D75]/40 text-center w-full">
            <p className="text-xs text-[#C77D75] mb-3">{error}</p>
            <button
              type="button"
              onClick={runInitialization}
              className="px-4 py-2 rounded-lg bg-[#C8B89A] text-[#111110] font-medium text-xs hover:bg-[#D5C7AD] transition-colors"
            >
              Retry Connection
            </button>
          </div>
        )}
      </div>
    </div>
  )
}
