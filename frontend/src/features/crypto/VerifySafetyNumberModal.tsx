import React, { useState, useEffect } from 'react'
import { Shield, ShieldCheck, Check, Copy, AlertTriangle } from 'lucide-react'
import { Dialog } from '../../components/ui/Dialog'
import { Button } from '../../components/ui/Button'
import { cryptoService } from '../../services/crypto/cryptoService'
import { tofuPinStore, type PinnedContactIdentity } from '../../services/crypto/tofuPinStore'
import { isMockMode } from '../../services/serviceRegistry'

export interface VerifySafetyNumberModalProps {
  isOpen: boolean
  onClose: () => void
  currentUserId: string
  contactId: string
  contactName: string
  onNotice?: (msg: string) => void
}

export const VerifySafetyNumberModal: React.FC<VerifySafetyNumberModalProps> = ({
  isOpen,
  onClose,
  currentUserId,
  contactId,
  contactName,
  onNotice,
}) => {
  const [safetyNumber, setSafetyNumber] = useState<string>('Loading...')
  const [pin, setPin] = useState<PinnedContactIdentity | null>(null)
  const [copied, setCopied] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!isOpen || !contactId) return

    let active = true
    const compute = async () => {
      setLoading(true)
      setError(null)
      try {
        const localId = await cryptoService.getLocalIdentity()
        if (!localId) {
          throw new Error('Local encryption keys not initialized.')
        }

        // Get or fetch contact pin
        let contactPin = await tofuPinStore.getPin(contactId)
        if (!contactPin) {
          // Read-only fetch of authenticated prekey bundle to establish initial pin without consuming OTPKs
          const bundle = await cryptoService.getAuthenticatedPrekeyBundle(contactId, { peek: true }).catch(() => null)
          contactPin = await tofuPinStore.getPin(contactId)
          if (!contactPin && bundle) {
            contactPin = {
              userId: contactId,
              identityPublicKey: bundle.identity_public_key,
              identitySigningKey: bundle.identity_signing_key || '',
              pinnedAt: Date.now(),
              lastVerifiedAt: Date.now(),
              status: 'trusted',
              history: [],
            }
          } else if (!contactPin && isMockMode) {
            // Mock-mode preview fixture only (never used in production)
            contactPin = {
              userId: contactId,
              identityPublicKey: 'qB8vL7dK4nP1wX0rT3mY6sV9uI2oP5aE8hJ1kG4fD7c=',
              identitySigningKey: 'mZ9xW8vU7tS6rQ5pO4nN3mM2lL1kK0jJ9iI8hH7gG6f=',
              pinnedAt: Date.now() - 86400000,
              lastVerifiedAt: Date.now(),
              status: 'trusted',
              history: [],
            }
          } else if (!contactPin) {
            throw new Error('Recipient encryption keys are unavailable. Ask the contact to initialize E2EE before verifying.')
          }
        }

        if (!active) return
        setPin(contactPin)

        if (contactPin) {
          const number = await tofuPinStore.calculateSafetyNumber(
            {
              userId: currentUserId,
              identityPublicKey: localId.x25519PublicKey,
              identitySigningKey: localId.ed25519PublicKey,
            },
            {
              userId: contactId,
              identityPublicKey: contactPin.identityPublicKey,
              identitySigningKey: contactPin.identitySigningKey,
            }
          )
          if (active) setSafetyNumber(number)
        } else {
          if (active) setSafetyNumber('Unavailable')
        }
      } catch (err: unknown) {
        if (!active) return
        console.error('Safety number computation error:', err)
        setError(err instanceof Error ? err.message : 'Could not compute safety number.')
      } finally {
        if (active) setLoading(false)
      }
    }

    compute()
    return () => {
      active = false
    }
  }, [isOpen, contactId, currentUserId])

  const handleCopy = () => {
    if (!safetyNumber || safetyNumber === 'Loading...' || safetyNumber === 'Unavailable') return
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      onNotice?.('Clipboard access unavailable')
      return
    }
    navigator.clipboard
      .writeText(safetyNumber.replace(/\s+/g, ''))
      .then(() => {
        setCopied(true)
        onNotice?.('Safety number copied')
        setTimeout(() => setCopied(false), 2000)
      })
      .catch(() => {
        onNotice?.('Failed to copy safety number')
      })
  }

  const handleToggleVerified = async () => {
    if (!contactId) return
    try {
      if (pin?.status === 'verified_safety_number') {
        const updated = await tofuPinStore.acceptNewIdentity(
          contactId,
          pin.identityPublicKey,
          pin.identitySigningKey
        )
        setPin(updated)
        onNotice?.('Safety number unverified')
      } else {
        await tofuPinStore.markSafetyNumberVerified(contactId)
        const updated = await tofuPinStore.getPin(contactId)
        setPin(updated)
        onNotice?.(`Safety number for ${contactName} verified!`)
      }
    } catch (err: unknown) {
      console.error('Toggle verified error:', err)
    }
  }

  if (!isOpen) return null

  const isVerified = pin?.status === 'verified_safety_number'

  return (
    <Dialog
      isOpen={isOpen}
      title="Verify Safety Number"
      onClose={onClose}
      maxWidth={480}
    >
      <div className="flex flex-col items-center text-center gap-4 py-2">
        <div
          className={`w-14 h-14 rounded-2xl flex items-center justify-center border transition-colors ${
            isVerified
              ? 'bg-[#8DA88C]/15 border-[#8DA88C]/40 text-[#8DA88C]'
              : 'bg-[#C8B89A]/15 border-[#C8B89A]/30 text-[#DEC9B2]'
          }`}
        >
          {isVerified ? <ShieldCheck size={28} /> : <Shield size={28} />}
        </div>

        <div className="flex flex-col gap-1">
          <h3 className="text-base font-sans font-bold text-[#F2EFE8]">
            End-to-End Encryption Verification
          </h3>
          <p className="text-xs text-[#827E76] leading-relaxed max-w-sm">
            Compare this 12-digit number with the number on <strong>{contactName}</strong>'s screen to verify that no third party is intercepting your messages.
          </p>
        </div>

        {error ? (
          <div className="p-3.5 rounded-xl bg-red-950/40 border border-red-800/40 text-xs text-red-300 w-full flex items-center gap-2">
            <AlertTriangle size={16} />
            <span>{error}</span>
          </div>
        ) : (
          <div className="p-4 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.16)] w-full flex flex-col items-center gap-2">
            <span className="text-[10px] text-[#77736B] uppercase font-mono tracking-wider">
              12-Digit Safety Number
            </span>
            <div className="text-2xl font-mono font-semibold tracking-widest text-[#DEC9B2] py-1 select-all">
              {safetyNumber}
            </div>
            <button
              type="button"
              onClick={handleCopy}
              className="flex items-center gap-1.5 text-xs text-[#827E76] hover:text-[#DEC9B2] transition-colors mt-1"
            >
              {copied ? <Check size={13} className="text-[#8DA88C]" /> : <Copy size={13} />}
              <span>{copied ? 'Copied' : 'Copy Number'}</span>
            </button>
          </div>
        )}

        <div className="w-full flex flex-col gap-2 pt-2">
          <Button
            variant={isVerified ? 'secondary' : 'primary'}
            onClick={handleToggleVerified}
            disabled={loading || Boolean(error)}
            className="w-full justify-center"
          >
            {isVerified ? 'Mark as Unverified' : 'Mark as Verified'}
          </Button>
          <Button
            variant="secondary"
            onClick={onClose}
            className="w-full justify-center"
          >
            Done
          </Button>
        </div>
      </div>
    </Dialog>
  )
}
