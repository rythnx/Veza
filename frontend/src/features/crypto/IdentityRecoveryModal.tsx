import React, { useState } from 'react'
import { AlertTriangle, ArrowLeft, Check, Copy, Download, ShieldCheck, KeyRound } from 'lucide-react'
import { Dialog } from '../../components/ui/Dialog'
import { Button } from '../../components/ui/Button'
import { TextField } from '../../components/ui/TextField'
import { cryptoService } from '../../services/crypto/cryptoService'

export interface IdentityRecoveryModalProps {
  isOpen: boolean
  userEmail?: string
  onSuccess: () => void
  onSignOut: () => void
}

export const IdentityRecoveryModal: React.FC<IdentityRecoveryModalProps> = ({
  isOpen,
  userEmail = '',
  onSuccess,
  onSignOut,
}) => {
  const [mode, setMode] = useState<'recovery_key' | 'unlock' | 'reset' | 'generated_key'>('recovery_key')
  const [inputEmail, setInputEmail] = useState(userEmail)
  const [recoveryKey, setRecoveryKey] = useState('')
  const [generatedRecoveryKey, setGeneratedRecoveryKey] = useState<string | null>(null)
  const [copiedGeneratedKey, setCopiedGeneratedKey] = useState(false)
  const [savedConfirmed, setSavedConfirmed] = useState(false)
  const [accountPassword, setAccountPassword] = useState('')
  const [confirmReset, setConfirmReset] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const emailToUse = (userEmail || inputEmail).trim()

  const handleUnlockVault = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    if (!emailToUse) {
      setError('Please provide your account email.')
      return
    }
    if (!accountPassword) {
      setError('Please enter your account password.')
      return
    }

    setLoading(true)
    try {
      const recovered = await cryptoService.syncAccountKeyVault(emailToUse, accountPassword)
      if (recovered) {
        const freshKey = cryptoService.consumeLastGeneratedRecoveryKey()
        if (freshKey) {
          setGeneratedRecoveryKey(freshKey)
          setSavedConfirmed(false)
          setMode('generated_key')
        } else {
          onSuccess()
        }
      } else {
        setError('Could not unlock key vault. If you changed your password, use your Account Recovery Key.')
      }
    } catch (err: unknown) {
      console.error('Unlock key vault error:', err)
      setError(err instanceof Error ? err.message : 'Failed to unlock key vault.')
    } finally {
      setLoading(false)
    }
  }

  const handleRecoveryKey = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    if (!recoveryKey.trim()) {
      setError('Please enter your 256-bit Recovery Key or Vault Passphrase.')
      return
    }

    setLoading(true)
    try {
      const recovered = await cryptoService.recoverVaultWithRecoveryKey(recoveryKey.trim())
      if (recovered.success) {
        onSuccess()
      } else {
        setError(recovered.error || 'Recovery failed. Invalid recovery key or corrupted vault.')
      }
    } catch (err: unknown) {
      console.error('Recovery key error:', err)
      setError(err instanceof Error ? err.message : 'Failed to recover vault with recovery key.')
    } finally {
      setLoading(false)
    }
  }

  const handleResetIdentity = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    if (!accountPassword) {
      setError('Account password is required for security verification.')
      return
    }
    if (!confirmReset) {
      setError('You must acknowledge that old messages cannot be decrypted on this device.')
      return
    }

    setLoading(true)
    try {
      await cryptoService.replaceIdentityWithPassword(accountPassword)
      onSuccess()
    } catch (err: unknown) {
      console.error('Reset identity error:', err)
      const msg = err instanceof Error ? err.message : 'Failed to replace identity keys. Check your password.'
      setError(msg)
    } finally {
      setLoading(false)
    }
  }

  if (!isOpen) return null

  return (
    <Dialog
      isOpen={isOpen}
      title={
        mode === 'unlock'
          ? 'Unlock End-to-End Encryption'
          : mode === 'recovery_key'
          ? 'Zero-Knowledge Vault Recovery'
          : mode === 'generated_key'
          ? 'Save Your Account Recovery Key'
          : 'Reset Encryption Identity'
      }
      onClose={onSignOut}
      maxWidth={520}
    >
      <div className="flex flex-col gap-4 py-1">
        {mode === 'generated_key' && generatedRecoveryKey && (
          <div className="flex flex-col gap-4">
            <div className="p-3.5 rounded-xl bg-amber-950/30 border border-amber-800/40 text-xs text-amber-200 flex items-start gap-2.5">
              <AlertTriangle size={18} className="text-amber-400 shrink-0 mt-0.5" />
              <p className="text-[11px] leading-relaxed text-amber-200/90">
                A new zero-knowledge encryption vault was initialized for your account. Save this 256-bit Recovery Key now; VEZA cannot recover it later.
              </p>
            </div>

            <div className="p-3 rounded-xl bg-[rgba(18,16,14,0.85)] border border-[rgba(200,184,154,0.2)] font-mono text-xs text-[#F2EFE8] break-all select-all">
              {generatedRecoveryKey}
            </div>

            <div className="flex gap-2">
              <Button
                type="button"
                variant="secondary"
                className="flex-1 justify-center gap-1.5"
                onClick={() => {
                  navigator.clipboard?.writeText(generatedRecoveryKey).then(() => {
                    setCopiedGeneratedKey(true)
                    setTimeout(() => setCopiedGeneratedKey(false), 2000)
                  }).catch(() => {})
                }}
              >
                {copiedGeneratedKey ? <Check size={14} /> : <Copy size={14} />}
                <span>{copiedGeneratedKey ? 'Copied' : 'Copy Key'}</span>
              </Button>
              <Button
                type="button"
                variant="secondary"
                className="flex-1 justify-center gap-1.5"
                onClick={() => {
                  const blob = new Blob([`VEZA ACCOUNT RECOVERY KEY\n\n${generatedRecoveryKey}\n`], { type: 'text/plain;charset=utf-8' })
                  const url = URL.createObjectURL(blob)
                  const a = document.createElement('a')
                  a.href = url
                  a.download = `veza-recovery-key-${new Date().toISOString().slice(0, 10)}.txt`
                  a.click()
                  URL.revokeObjectURL(url)
                }}
              >
                <Download size={14} />
                <span>Download</span>
              </Button>
            </div>

            <label className="flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={savedConfirmed}
                onChange={(e) => setSavedConfirmed(e.target.checked)}
                className="mt-0.5 rounded border-[rgba(200,184,154,0.2)] bg-[rgba(24,22,19,0.7)] text-[#C8B89A]"
              />
              <span className="text-xs text-[#DEC9B2]">
                I have stored my Recovery Key in a safe place.
              </span>
            </label>

            <Button
              type="button"
              variant="primary"
              disabled={!savedConfirmed}
              onClick={() => {
                setGeneratedRecoveryKey(null)
                onSuccess()
              }}
              className="w-full justify-center py-2.5"
            >
              Continue to VEZA
            </Button>
          </div>
        )}
        {mode === 'recovery_key' && (
          <form onSubmit={handleRecoveryKey} className="flex flex-col gap-4">
            <div className="flex flex-col items-center text-center gap-2">
              <div className="w-12 h-12 rounded-2xl bg-[#C8B89A]/15 border border-[#C8B89A]/30 flex items-center justify-center text-[#DEC9B2]">
                <KeyRound size={24} />
              </div>
              <div className="flex flex-col gap-1">
                <h3 className="text-base font-sans font-bold text-[#F2EFE8]">
                  Zero-Knowledge Vault Recovery
                </h3>
                <p className="text-xs text-[#827E76] leading-relaxed max-w-md">
                  Enter your 256-bit Recovery Key or client-only Vault Passphrase.
                  This unwraps your identity keys directly in your browser. Your recovery secret is never sent to the server.
                </p>
              </div>
            </div>

            <div className="flex flex-col gap-1">
              <label className="text-xs font-medium text-[#DEC9B2]">Recovery Key / Vault Passphrase</label>
              <textarea
                value={recoveryKey}
                onChange={(e) => setRecoveryKey(e.target.value)}
                placeholder="VEZA-RCVR-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
                rows={3}
                className="w-full p-2.5 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.16)] text-xs font-mono text-[#F2EFE8] focus:border-[#C8B89A] focus:outline-none resize-none uppercase"
                required
                autoFocus
              />
              <span className="text-[11px] text-[#827E76]">
                Enter your 64-character hex key (formatted or raw) or client vault passphrase.
              </span>
            </div>

            {error && (
              <div className="p-3 rounded-xl bg-red-950/40 border border-red-800/40 text-xs text-red-300">
                {error}
              </div>
            )}

            <div className="flex flex-col gap-2.5 mt-1">
              <Button type="submit" variant="primary" disabled={loading} className="w-full justify-center py-2.5">
                {loading ? 'Decrypting Vault Locally...' : 'Restore E2EE Vault'}
              </Button>

              <div className="flex flex-col gap-2 pt-2 border-t border-[rgba(200,184,154,0.12)] text-xs">
                <div className="flex items-center justify-between">
                  <button
                    type="button"
                    onClick={() => {
                      setError(null)
                      setMode('unlock')
                    }}
                    className="text-[#C8B89A] hover:underline font-medium"
                  >
                    Unlock with Account Password
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setError(null)
                      setMode('reset')
                    }}
                    className="text-[#827E76] hover:text-amber-300"
                  >
                    Reset identity
                  </button>
                </div>
              </div>

              <button
                type="button"
                onClick={onSignOut}
                className="text-xs text-[#827E76] hover:text-[#DEC9B2] transition-colors py-1 text-center"
              >
                Sign out of this session
              </button>
            </div>
          </form>
        )}

        {mode === 'unlock' && (
          <form onSubmit={handleUnlockVault} className="flex flex-col gap-4">
            <div className="flex items-center gap-2 text-xs text-[#827E76]">
              <button
                type="button"
                onClick={() => {
                  setError(null)
                  setMode('recovery_key')
                }}
                className="flex items-center gap-1 hover:text-[#DEC9B2] transition-colors"
              >
                <ArrowLeft size={14} /> Back to Recovery Key
              </button>
            </div>

            <div className="flex flex-col items-center text-center gap-3">
              <div className="w-14 h-14 rounded-2xl bg-[#C8B89A]/15 border border-[#C8B89A]/30 flex items-center justify-center text-[#DEC9B2]">
                <ShieldCheck size={28} />
              </div>

              <div className="flex flex-col gap-1">
                <h3 className="text-base font-sans font-bold text-[#F2EFE8]">
                  Legacy Vault Migration Unlock
                </h3>
                <p className="text-xs text-[#827E76] leading-relaxed max-w-md">
                  For legacy accounts created before v3 zero-knowledge architecture. Enter your password to decrypt and migrate your vault to zero-knowledge storage.
                </p>
              </div>
            </div>

            {!userEmail && (
              <div className="flex flex-col gap-1">
                <TextField
                  label="Account Email"
                  type="email"
                  value={inputEmail}
                  onChange={(e) => setInputEmail(e.target.value)}
                  placeholder="your.email@example.com"
                  required
                />
              </div>
            )}

            {userEmail && (
              <div className="px-3.5 py-2 rounded-xl bg-[rgba(30,28,26,0.7)] border border-[rgba(200,184,154,0.14)] flex items-center justify-between text-xs text-[#DEC9B2]">
                <span className="text-[#827E76]">Account</span>
                <span className="font-mono text-[#F2EFE8]">{userEmail}</span>
              </div>
            )}

            <div className="flex flex-col gap-1">
              <TextField
                label="Legacy Account Password"
                type="password"
                value={accountPassword}
                onChange={(e) => setAccountPassword(e.target.value)}
                placeholder="Enter your legacy account password"
                required
                autoFocus
              />
            </div>

            {error && (
              <div className="p-3 rounded-xl bg-red-950/40 border border-red-800/40 text-xs text-red-300">
                {error}
              </div>
            )}

            <div className="flex flex-col gap-2.5 mt-1">
              <Button
                type="submit"
                variant="primary"
                disabled={loading}
                className="w-full justify-center py-2.5"
              >
                {loading ? 'Migrating Vault...' : 'Unlock & Migrate to Zero-Knowledge'}
              </Button>

              <button
                type="button"
                onClick={onSignOut}
                className="text-xs text-[#827E76] hover:text-[#DEC9B2] transition-colors py-1 text-center"
              >
                Sign out of this session
              </button>
            </div>
          </form>
        )}

        {mode === 'reset' && (
          <form onSubmit={handleResetIdentity} className="flex flex-col gap-4">
            <div className="flex items-center gap-2 text-xs text-[#827E76]">
              <button
                type="button"
                onClick={() => {
                  setError(null)
                  setMode('unlock')
                }}
                className="flex items-center gap-1 hover:text-[#DEC9B2] transition-colors"
              >
                <ArrowLeft size={14} /> Back to Password Unlock
              </button>
            </div>

            <div className="p-3.5 rounded-xl bg-amber-950/30 border border-amber-800/40 text-xs text-amber-200 flex items-start gap-2.5">
              <AlertTriangle size={18} className="text-amber-400 shrink-0 mt-0.5" />
              <div className="flex flex-col gap-1">
                <span className="font-semibold text-amber-300">Irreversible Key Replacement</span>
                <p className="text-[11px] leading-relaxed text-amber-200/90">
                  Replacing your encryption identity generates new X25519 and Ed25519 keypairs.
                  Your contacts will receive a security alert that your identity keys have changed.
                  Messages sent to your previous key cannot be decrypted on this device.
                </p>
              </div>
            </div>

            <div className="flex flex-col gap-1">
              <TextField
                label="Account Password Re-Authentication"
                type="password"
                value={accountPassword}
                onChange={(e) => setAccountPassword(e.target.value)}
                placeholder="Enter your account password to verify identity"
                required
              />
              <span className="text-[11px] text-[#827E76]">
                Identity replacement strictly requires password proof; session tokens alone are insufficient.
              </span>
            </div>

            <label className="flex items-start gap-2.5 cursor-pointer mt-1">
              <input
                type="checkbox"
                checked={confirmReset}
                onChange={(e) => setConfirmReset(e.target.checked)}
                className="mt-0.5 rounded border-[rgba(200,184,154,0.2)] bg-[rgba(24,22,19,0.7)] text-[#C8B89A] focus:ring-0"
              />
              <span className="text-xs text-[#DEC9B2] leading-relaxed">
                I understand that I am replacing my cryptographic identity and that previous encrypted history cannot be decrypted without the old keys.
              </span>
            </label>

            {error && (
              <div className="p-3 rounded-xl bg-red-950/40 border border-red-800/40 text-xs text-red-300">
                {error}
              </div>
            )}

            <div className="flex justify-end gap-2.5 mt-2">
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setError(null)
                  setMode('unlock')
                }}
              >
                Cancel
              </Button>
              <Button type="submit" variant="danger" disabled={loading || !confirmReset}>
                {loading ? 'Replacing Identity...' : 'Confirm & Replace Identity'}
              </Button>
            </div>
          </form>
        )}
      </div>
    </Dialog>
  )
}
