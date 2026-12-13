import React, { useState } from 'react'
import { KeyRound, Download, Copy, Check, ShieldCheck } from 'lucide-react'
import { Dialog } from '../../components/ui/Dialog'
import { Button } from '../../components/ui/Button'
import { TextField } from '../../components/ui/TextField'
import { cryptoService, generateRecoveryKey } from '../../services/crypto/cryptoService'

export interface ExportKeyBackupModalProps {
  isOpen: boolean
  onClose: () => void
  onNotice?: (msg: string) => void
}

export const ExportKeyBackupModal: React.FC<ExportKeyBackupModalProps> = ({
  isOpen,
  onClose,
  onNotice,
}) => {
  const [accountPassword, setAccountPassword] = useState('')
  const [recoveryKeyFormatted, setRecoveryKeyFormatted] = useState<string | null>(null)
  const [recoveryKeySaved, setRecoveryKeySaved] = useState(false)
  const [copiedKey, setCopiedKey] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const handleGenerateRecoveryKey = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      const rawKey = generateRecoveryKey()
      const res = await cryptoService.createOrUpdateRecoveryKey(rawKey, accountPassword)
      if (res.success && res.formattedKey) {
        setRecoveryKeyFormatted(res.formattedKey)
        onNotice?.('Account Recovery Key generated and attached to your vault!')
      } else {
        setError(res.error || 'Failed to configure recovery key.')
      }
    } catch (err: unknown) {
      console.error('Generate recovery key error:', err)
      setError(err instanceof Error ? err.message : 'Failed to generate recovery key.')
    } finally {
      setLoading(false)
    }
  }

  const handleCopyRecoveryKey = () => {
    if (!recoveryKeyFormatted) return
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      onNotice?.('Clipboard access unavailable; use Download instead')
      return
    }
    navigator.clipboard
      .writeText(recoveryKeyFormatted)
      .then(() => {
        setCopiedKey(true)
        onNotice?.('Recovery Key copied to clipboard')
        setTimeout(() => setCopiedKey(false), 2000)
      })
      .catch(() => {
        onNotice?.('Clipboard copy failed; use Download instead')
      })
  }

  const handleDownloadRecoveryKey = () => {
    if (recoveryKeyFormatted) {
      const content = `VEZA ZERO-KNOWLEDGE ACCOUNT RECOVERY KEY
Generated: ${new Date().toISOString()}

RECOVERY KEY:
${recoveryKeyFormatted}

KEEP THIS KEY CONFIDENTIAL.
If you ever reset or forget your account password, you can use this 256-bit recovery key to unlock your encrypted messages and key vault without losing any chat history.
VEZA servers do not have access to this key.
`
      const blob = new Blob([content], { type: 'text/plain;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `veza-recovery-key-${new Date().toISOString().slice(0, 10)}.txt`
      link.click()
      URL.revokeObjectURL(url)
      onNotice?.('Recovery key downloaded')
    }
  }

  const handleClose = () => {
    if (recoveryKeyFormatted && !recoveryKeySaved) {
      setError('Please confirm that you have saved your recovery key before closing.')
      return
    }
    setAccountPassword('')
    setRecoveryKeyFormatted(null)
    setRecoveryKeySaved(false)
    setError(null)
    onClose()
  }

  if (!isOpen) return null

  return (
    <Dialog
      isOpen={isOpen}
      title="Account Recovery Key"
      onClose={handleClose}
      maxWidth={520}
    >
      <div className="flex flex-col gap-4 py-1">
        {!recoveryKeyFormatted ? (
          <form onSubmit={handleGenerateRecoveryKey} className="flex flex-col gap-4">
            <div className="flex flex-col items-center text-center gap-2">
              <div className="w-12 h-12 rounded-2xl bg-[#C8B89A]/15 border border-[#C8B89A]/30 flex items-center justify-center text-[#DEC9B2]">
                <KeyRound size={24} />
              </div>
              <div className="flex flex-col gap-1">
                <h3 className="text-sm font-semibold text-[#F2EFE8]">
                  Zero-Knowledge Account Recovery Key
                </h3>
                <p className="text-xs text-[#827E76] leading-relaxed max-w-sm">
                  Generate your 256-bit emergency recovery key. If you ever reset your password, this key guarantees you can unlock your end-to-end encrypted chats without data loss.
                </p>
              </div>
            </div>

            <div className="p-3 rounded-xl bg-[rgba(30,28,26,0.7)] border border-[rgba(200,184,154,0.14)] text-[11px] text-[#DEC9B2] flex items-start gap-2.5">
              <ShieldCheck size={16} className="text-[#8DA88C] shrink-0 mt-0.5" />
              <span>
                Your recovery key wraps your Vault Encryption Key (VEK) on your device. VEZA servers never see your plaintext recovery key or private keys.
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <TextField
                label="Account Password (Optional)"
                type="password"
                value={accountPassword}
                onChange={(e) => setAccountPassword(e.target.value)}
                placeholder="Optional password verification"
                autoFocus
              />
              <span className="text-[11px] text-[#827E76]">
                Your 256-bit Recovery Key is generated purely client-side with Zero-Knowledge protection.
              </span>
            </div>

            {error && (
              <div className="p-3 rounded-xl bg-red-950/40 border border-red-800/40 text-xs text-red-300">
                {error}
              </div>
            )}

            <div className="flex justify-end gap-2.5 mt-2">
              <Button type="button" variant="secondary" onClick={handleClose}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={loading}>
                {loading ? 'Generating...' : 'Generate Recovery Key'}
              </Button>
            </div>
          </form>
        ) : (
          <div className="flex flex-col gap-4">
            <div className="p-3.5 rounded-xl bg-[#8DA88C]/15 border border-[#8DA88C]/30 text-xs text-[#8DA88C] flex items-center gap-2.5">
              <ShieldCheck size={18} />
              <span className="font-medium">Recovery Key successfully generated!</span>
            </div>

            <div className="flex flex-col gap-1.5">
              <label className="text-xs font-medium text-[#DEC9B2]">Your 256-bit Recovery Key</label>
              <textarea
                readOnly
                value={recoveryKeyFormatted}
                rows={3}
                className="w-full p-2.5 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.2)] text-xs font-mono font-semibold tracking-wide text-[#DEC9B2] select-all resize-none focus:outline-none"
              />
              <span className="text-[11px] text-[#827E76]">
                Store this in a secure password manager or offline location. Do not share it.
              </span>
            </div>

            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                onClick={handleCopyRecoveryKey}
                className="flex-1 justify-center py-2 text-xs"
              >
                {copiedKey ? <Check size={14} className="mr-1.5 text-[#8DA88C]" /> : <Copy size={14} className="mr-1.5" />}
                {copiedKey ? 'Copied' : 'Copy Key'}
              </Button>
              <Button
                variant="primary"
                onClick={handleDownloadRecoveryKey}
                className="flex-1 justify-center py-2 text-xs"
              >
                <Download size={14} className="mr-1.5" />
                Download (.txt)
              </Button>
            </div>

            <label className="flex items-start gap-2.5 cursor-pointer mt-1 p-2 rounded-xl bg-[rgba(30,28,26,0.5)] border border-[rgba(200,184,154,0.1)]">
              <input
                type="checkbox"
                checked={recoveryKeySaved}
                onChange={(e) => {
                  setRecoveryKeySaved(e.target.checked)
                  if (e.target.checked) setError(null)
                }}
                className="mt-0.5 rounded border-[rgba(200,184,154,0.2)] bg-[rgba(24,22,19,0.7)] text-[#C8B89A] focus:ring-0"
              />
              <span className="text-xs text-[#DEC9B2] leading-relaxed">
                I have saved this recovery key in a safe place. I understand that VEZA cannot restore historical encrypted messages without this 256-bit recovery key.
              </span>
            </label>

            {error && (
              <div className="p-3 rounded-xl bg-red-950/40 border border-red-800/40 text-xs text-red-300">
                {error}
              </div>
            )}

            <div className="flex justify-end mt-2">
              <Button variant="secondary" onClick={handleClose} disabled={!recoveryKeySaved}>
                Done
              </Button>
            </div>
          </div>
        )}
      </div>
    </Dialog>
  )
}
