import React, { useState, useEffect } from 'react'
import { Mail, Lock, User, Eye, EyeOff, ShieldCheck, ArrowRight, ArrowLeft, KeyRound, AtSign } from 'lucide-react'
import { authService } from '../../services/serviceRegistry'
import { cryptoService } from '../../services/crypto/cryptoService'
import { VezaApiError } from '../../types/api'

export type AuthMode = 'login' | 'signup' | 'forgot' | 'verify'

export interface AuthViewProps {
  initialMode?: AuthMode
  onSuccess: () => void
  onNotice: (msg: string) => void
}

export function AuthView({ initialMode = 'login', onSuccess, onNotice }: AuthViewProps) {
  const [mode, setMode] = useState<AuthMode>(() => {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search)
      const m = params.get('mode')
      if (m === 'login' || m === 'signup' || m === 'forgot') return m
    }
    return initialMode
  })

  // Form states
  const [email, setEmail] = useState('')
  const [username, setUsername] = useState('')
  const [fullName, setFullName] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [otpCode, setOtpCode] = useState('')
  const [newPassword, setNewPassword] = useState('')

  // UI states
  const [showPassword, setShowPassword] = useState(false)
  const [showConfirmPassword, setShowConfirmPassword] = useState(false)
  const [agreeTerms, setAgreeTerms] = useState(true)
  const [errorMessage, setErrorMessage] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)

  // Multi-step states
  const [pendingUserId, setPendingUserId] = useState('')
  const [resetStep, setResetStep] = useState<'request' | 'confirm'>('request')
  const [resendCooldown, setResendCooldown] = useState(0)
  const [resendInfoMessage, setResendInfoMessage] = useState('')

  useEffect(() => {
    if (resendCooldown <= 0) return
    const timer = setInterval(() => {
      setResendCooldown((prev) => (prev > 0 ? prev - 1 : 0))
    }, 1000)
    return () => clearInterval(timer)
  }, [resendCooldown])

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrorMessage('')
    if (!email.trim() || !password) {
      setErrorMessage('Please enter your email and password.')
      return
    }

    try {
      setIsSubmitting(true)
      const user = await authService.signIn({ identifier: email.trim(), password })
      if (user?.id) {
        cryptoService.setCurrentUserId(user.id)
      }
      onNotice('Welcome back to VEZA.')
      onSuccess()
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Invalid credentials. Please try again.'
      setErrorMessage(msg)
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleSignUpSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrorMessage('')

    const cleanUsername = username.trim().toLowerCase().replace(/^@/, '')
    if (!cleanUsername || !email.trim() || !password) {
      setErrorMessage('Please fill in all required fields.')
      return
    }
    if (cleanUsername.length < 3 || cleanUsername.length > 30) {
      setErrorMessage('Username must be between 3 and 30 characters.')
      return
    }
    const hasUpper = /[A-Z]/.test(password)
    const hasLower = /[a-z]/.test(password)
    const hasDigit = /[0-9]/.test(password)
    if (password.length < 8 || !hasUpper || !hasLower || !hasDigit) {
      setErrorMessage('Password must be at least 8 characters with uppercase, lowercase, and a number.')
      return
    }
    if (password !== confirmPassword) {
      setErrorMessage('Passwords do not match.')
      return
    }
    if (!agreeTerms) {
      setErrorMessage('Please accept the Privacy Policy to proceed.')
      return
    }

    try {
      setIsSubmitting(true)
      const res = await authService.signUp({
        username: cleanUsername,
        displayName: fullName.trim() || cleanUsername,
        email: email.trim(),
        password,
      })
      setPendingUserId(res.userId)
      setMode('verify')
      onNotice(res.message || 'Verification code sent to your email.')
    } catch (err: unknown) {
      if (err instanceof VezaApiError) {
        if (err.status === 409 || err.code === 'EMAIL_ALREADY_REGISTERED' || err.message.toLowerCase().includes('already registered')) {
          setErrorMessage(err.message || 'This email is already registered. Please log in.')
        } else {
          setErrorMessage(err.message)
        }
      } else {
        const msg = err instanceof Error ? err.message : 'Registration failed. Please check your details.'
        setErrorMessage(msg)
      }
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleVerifySubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrorMessage('')

    const cleanOtp = otpCode.trim()
    if (cleanOtp.length !== 6) {
      setErrorMessage('Please enter the 6-digit verification code.')
      return
    }

    try {
      setIsSubmitting(true)
      const user = await authService.verifyEmail(pendingUserId, cleanOtp)
      if (user?.id) {
        cryptoService.setCurrentUserId(user.id)
      }
      onNotice('Account verified! Welcome to VEZA.')
      onSuccess()
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Invalid or expired code. Please try again.'
      setErrorMessage(msg)
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleResendVerification = async () => {
    if (resendCooldown > 0 || isSubmitting) return
    try {
      setIsSubmitting(true)
      setErrorMessage('')
      setResendInfoMessage('')
      const res = await authService.resendVerification(email)
      setResendInfoMessage(res.message || 'Verification code resent. Please check your inbox.')
      setResendCooldown(60)
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to resend code'
      setErrorMessage(msg)
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleForgotRequestSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrorMessage('')
    if (!email.trim()) {
      setErrorMessage('Please enter your email address.')
      return
    }

    try {
      setIsSubmitting(true)
      const res = await authService.requestPasswordReset(email.trim())
      setResetStep('confirm')
      onNotice(res.message)
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unable to request password reset.'
      setErrorMessage(msg)
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleResetConfirmSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrorMessage('')

    const cleanOtp = otpCode.trim()
    if (cleanOtp.length !== 6) {
      setErrorMessage('Please enter the 6-digit reset code.')
      return
    }
    const hasUpper = /[A-Z]/.test(newPassword)
    const hasLower = /[a-z]/.test(newPassword)
    const hasDigit = /[0-9]/.test(newPassword)
    if (newPassword.length < 8 || !hasUpper || !hasLower || !hasDigit) {
      setErrorMessage('New password must be at least 8 characters with uppercase, lowercase, and a number.')
      return
    }
    if (newPassword !== confirmPassword) {
      setErrorMessage('Passwords do not match.')
      return
    }

    try {
      setIsSubmitting(true)
      const res = await authService.resetPassword(email.trim(), cleanOtp, newPassword)
      onNotice(res.message || 'Password reset successfully. Please sign in.')
      setMode('login')
      setResetStep('request')
      setPassword('')
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Password reset failed. Please try again.'
      setErrorMessage(msg)
    } finally {
      setIsSubmitting(false)
    }
  }

  // ─── VERIFY EMAIL STEP ────────────────────────────────────────────────────────
  if (mode === 'verify') {
    return (
      <main className="auth-recovery-container">
        <div className="auth-recovery-card">
          <div className="auth-brand-center">
            <img src="/brand/veza-full.png" alt="VEZA" className="auth-center-logo" />
          </div>

          <h1 className="auth-heading-title">Verify your email</h1>
          <p className="auth-heading-subtitle">
            We sent a 6-digit verification code to <strong>{email}</strong>.
          </p>

          <form onSubmit={handleVerifySubmit} className="auth-card-form">
            <div className="auth-input-group">
              <KeyRound size={18} className="auth-field-icon" />
              <input
                type="text"
                className="auth-input-field"
                placeholder="6-digit code (e.g. 123456)"
                value={otpCode}
                onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                maxLength={6}
                autoFocus
                required
              />
            </div>

            {errorMessage && <p className="auth-error-msg">{errorMessage}</p>}

            <button type="submit" className="auth-cta-btn" disabled={isSubmitting || otpCode.length !== 6}>
              <span>{isSubmitting ? 'Verifying...' : 'Verify and enter'}</span>
              <ArrowRight size={16} />
            </button>

            {resendInfoMessage && (
              <p className="auth-info-msg" style={{ color: '#8DA88C', fontSize: '13px', margin: '8px 0', textAlign: 'center' }}>
                {resendInfoMessage}
              </p>
            )}

            <div style={{ display: 'flex', justifyContent: 'center', margin: '4px 0 12px 0' }}>
              <button
                type="button"
                className="auth-link-btn"
                style={{
                  background: 'none',
                  border: 'none',
                  color: resendCooldown > 0 ? '#6A6055' : '#C8B89A',
                  cursor: resendCooldown > 0 ? 'not-allowed' : 'pointer',
                  fontSize: '13px',
                  padding: '6px 12px',
                  textDecoration: 'underline',
                  textUnderlineOffset: '3px',
                }}
                onClick={handleResendVerification}
                disabled={resendCooldown > 0 || isSubmitting}
              >
                {resendCooldown > 0 ? `Resend code in ${resendCooldown}s` : 'Didn’t receive a code? Resend'}
              </button>
            </div>

            <button
              type="button"
              className="auth-back-link"
              onClick={() => {
                setMode('signup')
                setErrorMessage('')
              }}
            >
              <ArrowLeft size={14} />
              <span>Back to sign up</span>
            </button>
          </form>

          <div className="auth-card-footer">
            <ShieldCheck size={14} className="footer-shield" />
            <span>End-to-end encrypted · Privacy first</span>
          </div>
        </div>
      </main>
    )
  }

  // ─── FORGOT PASSWORD STEP ───────────────────────────────────────────────────
  if (mode === 'forgot') {
    return (
      <main className="auth-recovery-container">
        <div className="auth-recovery-card">
          <div className="auth-brand-center">
            <img src="/brand/veza-full.png" alt="VEZA" className="auth-center-logo" />
          </div>

          <h1 className="auth-heading-title">
            {resetStep === 'request' ? 'Reset your password' : 'Enter reset code'}
          </h1>
          <p className="auth-heading-subtitle">
            {resetStep === 'request'
              ? "Enter your account email and we'll send a 6-digit verification code."
              : `Enter the 6-digit code sent to ${email} along with your new password.`}
          </p>

          {resetStep === 'request' ? (
            <form onSubmit={handleForgotRequestSubmit} className="auth-card-form">
              <div className="auth-input-group">
                <Mail size={18} className="auth-field-icon" />
                <input
                  type="email"
                  className="auth-input-field"
                  placeholder="Email address"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  autoFocus
                  required
                />
              </div>

              {errorMessage && <p className="auth-error-msg">{errorMessage}</p>}

              <button type="submit" className="auth-cta-btn" disabled={isSubmitting || !email.trim()}>
                <span>{isSubmitting ? 'Sending code...' : 'Send reset code'}</span>
                <ArrowRight size={16} />
              </button>

              <button
                type="button"
                className="auth-back-link"
                onClick={() => {
                  setMode('login')
                  setErrorMessage('')
                }}
              >
                <ArrowLeft size={14} />
                <span>Back to sign in</span>
              </button>
            </form>
          ) : (
            <form onSubmit={handleResetConfirmSubmit} className="auth-card-form">
              <div className="auth-input-group">
                <KeyRound size={18} className="auth-field-icon" />
                <input
                  type="text"
                  className="auth-input-field"
                  placeholder="6-digit reset code"
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  maxLength={6}
                  autoFocus
                  required
                />
              </div>

              <div className="auth-input-group">
                <Lock size={18} className="auth-field-icon" />
                <input
                  type={showPassword ? 'text' : 'password'}
                  className="auth-input-field"
                  placeholder="New password (min 8 chars)"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                />
              </div>

              <div className="auth-input-group">
                <Lock size={18} className="auth-field-icon" />
                <input
                  type={showConfirmPassword ? 'text' : 'password'}
                  className="auth-input-field"
                  placeholder="Confirm new password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                />
              </div>

              {errorMessage && <p className="auth-error-msg">{errorMessage}</p>}

              <button type="submit" className="auth-cta-btn" disabled={isSubmitting || otpCode.length !== 6}>
                <span>{isSubmitting ? 'Updating password...' : 'Update password'}</span>
                <ArrowRight size={16} />
              </button>

              <button
                type="button"
                className="auth-back-link"
                onClick={() => setResetStep('request')}
              >
                <ArrowLeft size={14} />
                <span>Request another code</span>
              </button>
            </form>
          )}

          <div className="auth-card-footer">
            <ShieldCheck size={14} className="footer-shield" />
            <span>Your privacy is our priority.</span>
          </div>
        </div>
      </main>
    )
  }

  // ─── SPLIT-SCREEN LAYOUT FOR LOGIN AND SIGN-UP ──────────────────────────────
  return (
    <main className="auth-split-layout" data-testid="auth-view">
      {/* Left Atmospheric Brand Panel */}
      <section className="auth-left-atmosphere" aria-label="VEZA — A quieter place to talk">
        <div className="atmosphere-content">
          <div className="auth-brand-lockup">
            <img src="/brand/veza-full.png" alt="VEZA" className="auth-brand-logo" />
          </div>

          <div className="atmosphere-hero-text">
            <h1 className="atmosphere-headline">A quieter place to talk.</h1>
            <div className="atmosphere-rule" aria-hidden="true" />
            <p className="atmosphere-subtext">
              Private, end-to-end encrypted messaging designed with timeless simplicity.
            </p>
          </div>

          <div className="atmosphere-footer">
            <span>&copy; {new Date().getFullYear()} VEZA. All rights reserved.</span>
          </div>
        </div>
      </section>

      {/* Right Authentication Form Panel */}
      <section className="auth-right-form-panel">
        <div className="auth-form-card">
          {/* Mobile Brand Emblem (visible only on mobile viewports) */}
          <div className="auth-mobile-brand" aria-hidden="true">
            <img src="/brand/veza-full.png" alt="VEZA" className="auth-mobile-logo" />
          </div>

          {/* Segmented Control */}
          <div className="auth-mode-pill" role="tablist" aria-label="Sign in or Sign up">
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'login'}
              className={`mode-pill-tab ${mode === 'login' ? 'is-active' : ''}`}
              onClick={() => {
                setMode('login')
                setErrorMessage('')
              }}
            >
              Sign in
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'signup'}
              className={`mode-pill-tab ${mode === 'signup' ? 'is-active' : ''}`}
              onClick={() => {
                setMode('signup')
                setErrorMessage('')
              }}
            >
              Sign up
            </button>
          </div>

          {/* Form Header */}
          <div className="auth-form-intro">
            <h2 className="auth-intro-title">
              {mode === 'login' ? 'Welcome back' : 'Create your account'}
            </h2>
            <p className="auth-intro-sub">
              {mode === 'login'
                ? 'Sign in to your VEZA account.'
                : 'Join VEZA and start messaging privately.'}
            </p>
          </div>

          {/* Form Body */}
          <form
            onSubmit={mode === 'login' ? handleLoginSubmit : handleSignUpSubmit}
            className="auth-interactive-form"
          >
            {mode === 'signup' && (
              <>
                <div className="auth-input-group">
                  <User size={18} className="auth-field-icon" />
                  <input
                    type="text"
                    className="auth-input-field"
                    placeholder="Display name"
                    autoComplete="name"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    required
                  />
                </div>

                <div className="auth-input-group">
                  <AtSign size={18} className="auth-field-icon" />
                  <input
                    type="text"
                    className="auth-input-field"
                    placeholder="Username (e.g. alex)"
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value.toLowerCase().replace(/[^a-z0-9_-]/g, ''))}
                    required
                  />
                </div>
              </>
            )}

            <div className="auth-input-group">
              <Mail size={18} className="auth-field-icon" />
              <input
                type="email"
                className="auth-input-field"
                placeholder="Email address"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>

            <div className="auth-input-group">
              <Lock size={18} className="auth-field-icon" />
              <input
                type={showPassword ? 'text' : 'password'}
                className="auth-input-field"
                placeholder={mode === 'signup' ? 'Password (min 8 chars, A-Z, a-z, 0-9)' : 'Password'}
                autoComplete={mode === 'signup' ? 'new-password' : 'current-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
              <button
                type="button"
                className="auth-eye-btn"
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                onClick={() => setShowPassword(!showPassword)}
              >
                {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>

            {mode === 'signup' && (
              <div className="auth-input-group">
                <Lock size={18} className="auth-field-icon" />
                <input
                  type={showConfirmPassword ? 'text' : 'password'}
                  className="auth-input-field"
                  placeholder="Confirm password"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                />
                <button
                  type="button"
                  className="auth-eye-btn"
                  aria-label={showConfirmPassword ? 'Hide password' : 'Show password'}
                  onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                >
                  {showConfirmPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            )}

            {mode === 'login' ? (
              <div className="auth-links-row">
                <span />
                <button
                  type="button"
                  className="auth-text-link"
                  onClick={() => {
                    setMode('forgot')
                    setResetStep('request')
                    setErrorMessage('')
                  }}
                >
                  Forgot password?
                </button>
              </div>
            ) : (
              <label className="auth-terms-label">
                <input
                  type="checkbox"
                  className="auth-checkbox"
                  checked={agreeTerms}
                  onChange={(e) => setAgreeTerms(e.target.checked)}
                  required
                />
                <span>
                  I agree to VEZA's <strong className="terms-bold">Privacy Policy</strong> and{' '}
                  <strong className="terms-bold">Terms of Service</strong>.
                </span>
              </label>
            )}

            {errorMessage && (
              <div className="auth-error-msg flex items-center justify-between gap-2" role="alert">
                <span>{errorMessage}</span>
                {mode === 'signup' && (errorMessage.toLowerCase().includes('already') || errorMessage.toLowerCase().includes('log in')) && (
                  <button
                    type="button"
                    onClick={() => {
                      setErrorMessage('')
                      setMode('login')
                    }}
                    className="underline font-semibold ml-2 hover:opacity-80 cursor-pointer text-sm"
                  >
                    Log In
                  </button>
                )}
              </div>
            )}

            <button type="submit" className="auth-cta-btn" disabled={isSubmitting}>
              {isSubmitting
                ? 'Please wait...'
                : mode === 'login'
                ? 'Sign in'
                : 'Create account'}
            </button>
          </form>
        </div>
      </section>
    </main>
  )
}
