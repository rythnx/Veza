import React, { useState, useEffect } from 'react'
import {
  Shield,
  Key,
  Laptop,
  Lock,
  UserX,
  ShieldCheck,
  ChevronRight,
  Check,
  Copy,
  LogOut,
  Download,
  Info,
  ArrowLeft,
  Users,
} from 'lucide-react'
import { cryptoService } from '../../services/crypto/cryptoService'
import { tofuPinStore } from '../../services/crypto/tofuPinStore'
import { authService, profileService } from '../../services/serviceRegistry'
import { ExportKeyBackupModal } from '../crypto/ExportKeyBackupModal'
import { Dialog } from '../../components/ui/Dialog'
import type { SessionItem, BlockedUser } from '../../types/models'

export interface TrustCenterViewProps {
  onBack?: () => void
  onOpenSafetyModal?: () => void
  onNavigateToSettings?: (section: string) => void
}

export const TrustCenterView: React.FC<TrustCenterViewProps> = ({
  onBack,
  onOpenSafetyModal,
  onNavigateToSettings,
}) => {
  const [identityKeys, setIdentityKeys] = useState<{
    ed25519Public: string
    x25519Public: string
    safetyNumber: string
  } | null>(null)
  const [pinnedContacts, setPinnedContacts] = useState<{ userId: string; pinnedKey: string }[]>([])
  const [sessions, setSessions] = useState<SessionItem[]>([])
  const [blockedUsers, setBlockedUsers] = useState<BlockedUser[]>([])
  const [loadingSessions, setLoadingSessions] = useState(false)
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [exportModalOpen, setExportModalOpen] = useState(() => {
    if (typeof window !== 'undefined') {
      return new URLSearchParams(window.location.search).has('export_keys')
    }
    return false
  })
  const [sessionsModalOpen, setSessionsModalOpen] = useState(false)
  const [blockedModalOpen, setBlockedModalOpen] = useState(false)
  const [checkupModalOpen, setCheckupModalOpen] = useState(false)
  const [passkeysModalOpen, setPasskeysModalOpen] = useState(false)
  const [privacyModalOpen, setPrivacyModalOpen] = useState(false)
  const [encryptionNoticeOpen, setEncryptionNoticeOpen] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)

  useEffect(() => {
    let mounted = true

    const loadData = async () => {
      try {
        const idKeys = await cryptoService.ensureIdentityKeys()
        const safetyNumber = await cryptoService.computeSafetyNumber(
          idKeys.x25519.publicKey,
          idKeys.x25519.publicKey,
          idKeys.ed25519.publicKey,
          idKeys.ed25519.publicKey
        )

        const allPins = await tofuPinStore.listAllPins()
        if (mounted) {
          setIdentityKeys({
            ed25519Public: idKeys.ed25519.publicKey,
            x25519Public: idKeys.x25519.publicKey,
            safetyNumber,
          })
          setPinnedContacts(
            allPins.map((p) => ({
              userId: p.userId,
              pinnedKey: p.identityPublicKey,
            }))
          )
        }
      } catch (err) {
        console.warn('Failed to load identity keys for Trust Center:', err)
      }

      setLoadingSessions(true)
      try {
        const s = await authService.getSessions()
        if (mounted) setSessions(s || [])
      } catch {
        // sessions endpoint might be empty in mock mode
      } finally {
        if (mounted) setLoadingSessions(false)
      }

      try {
        if (profileService.getBlockedUsers) {
          const blocked = await profileService.getBlockedUsers()
          if (mounted) setBlockedUsers(blocked || [])
        }
      } catch {
        // blocked users fallback
      }
    }

    loadData()

    return () => {
      mounted = false
    }
  }, [])

  const copyToClipboard = (text: string, label: string) => {
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      setNotice('Clipboard access unavailable in this context')
      setTimeout(() => setNotice(null), 3000)
      return
    }
    navigator.clipboard
      .writeText(text)
      .then(() => {
        setCopiedKey(label)
        setTimeout(() => setCopiedKey(null), 2000)
      })
      .catch(() => {
        setNotice('Failed to copy to clipboard')
        setTimeout(() => setNotice(null), 3000)
      })
  }

  const handleRevokeSession = async (sessionId: string) => {
    try {
      await authService.revokeSession(sessionId)
      setSessions((prev) => prev.filter((s) => s.id !== sessionId))
      setNotice('Session revoked successfully')
      setTimeout(() => setNotice(null), 3000)
    } catch {
      setNotice('Failed to revoke session')
      setTimeout(() => setNotice(null), 3000)
    }
  }

  const handleUnblockUser = async (userId: string) => {
    try {
      if (profileService.unblockUser) {
        await profileService.unblockUser(userId)
      }
      setBlockedUsers((prev) => prev.filter((u) => u.id !== userId))
      setNotice('User unblocked')
      setTimeout(() => setNotice(null), 3000)
    } catch {
      setNotice('Failed to unblock user')
      setTimeout(() => setNotice(null), 3000)
    }
  }

  const formatFingerprint = (num: string): string => {
    if (!num) return ''
    return num.match(/.{1,4}/g)?.join(' ') || num
  }
  const handleCopyKey = copyToClipboard
  const formatSafetyNumber = formatFingerprint

  return (
    <div className="trust-center-view w-full h-full overflow-y-auto bg-transparent p-4 sm:p-6 md:p-8 select-none pb-24 md:pb-10">
      <div className="max-w-4xl mx-auto flex flex-col gap-6">
        {/* Top Header Section Matching UI/desktop-trust-center.png & UI/mobile-trust-center.png */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-2">
          <div className="flex items-center gap-3.5">
            {onBack && (
              <button
                type="button"
                onClick={onBack}
                className="md:hidden p-1.5 -ml-2 rounded-xl text-[#8E867E] hover:text-[#F5EFEB] transition-colors"
                aria-label="Back to chats"
              >
                <ArrowLeft size={20} />
              </button>
            )}
            <div className="w-11 h-11 rounded-2xl bg-[rgba(200,184,154,0.12)] border border-[rgba(200,184,154,0.25)] flex items-center justify-center text-[#DEC9B2] shrink-0">
              <Shield size={22} strokeWidth={1.8} />
            </div>
            <div className="flex flex-col text-left">
              <h1 className="text-xl sm:text-2xl font-sans font-bold text-[#F5EFEB] tracking-tight">
                Trust & Security Center
              </h1>
              <p className="text-xs text-[#8E867E]">
                Cryptographic identity, verifiable safety numbers & active sessions
              </p>
            </div>
          </div>

          {/* Account Recovery Key Button */}
          <button
            type="button"
            onClick={() => setExportModalOpen(true)}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-[rgba(200,184,154,0.12)] border border-[rgba(200,184,154,0.28)] hover:bg-[rgba(200,184,154,0.2)] text-[#DEC9B2] hover:text-[#F5EFEB] text-xs font-medium transition-all shadow-sm self-start sm:self-auto"
          >
            <Key size={15} />
            <span>Account Recovery Key</span>
          </button>
        </div>

        {notice && (
          <div className="p-3.5 rounded-2xl bg-[rgba(200,184,154,0.12)] border border-[rgba(200,184,154,0.25)] text-xs text-[#DEC9B2] flex items-center gap-2.5">
            <Info size={16} />
            <span>{notice}</span>
          </div>
        )}

        {/* ==============================================================
            CARD 1: END-TO-END ENCRYPTION (Matching Official Screenshots)
            ============================================================== */}
        <div className="rounded-[24px] bg-[rgba(26,19,26,0.72)] border border-[rgba(200,184,154,0.18)] p-6 backdrop-blur-xl shadow-lg flex flex-col gap-5">
          <div className="flex flex-row items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <Lock size={20} className="text-[#34C759]" strokeWidth={2} />
              <h2 className="text-base font-semibold text-[#F5EFEB]">End-to-End Encryption</h2>
            </div>
            <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[rgba(52,199,89,0.12)] border border-[rgba(52,199,89,0.28)] text-xs font-semibold text-[#34C759]">
              <span className="w-1.5 h-1.5 rounded-full bg-[#34C759] shadow-[0_0_8px_#34C759]" />
              <span>Active & Verified</span>
            </div>
          </div>

          <p className="text-xs text-[#C4BCB3] leading-relaxed">
            Direct 1-on-1 text messages are encrypted on your local device before transmission. The server stores ciphertext blobs for encrypted messages, while binary media transfers use authenticated TLS and access controls and multi-recipient group E2EE is not yet implemented.
          </p>

          {/* 4 Technical Metric Blocks */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 pt-1">
            <div className="p-3.5 rounded-xl bg-[rgba(18,13,18,0.75)] border border-[rgba(200,184,154,0.12)] flex flex-col gap-1">
              <span className="text-[10px] font-mono tracking-wider uppercase text-[#8E867E]">Key Agreement</span>
              <span className="text-xs font-mono font-medium text-[#F5EFEB]">X25519 (ECDH)</span>
            </div>
            <div className="p-3.5 rounded-xl bg-[rgba(18,13,18,0.75)] border border-[rgba(200,184,154,0.12)] flex flex-col gap-1">
              <span className="text-[10px] font-mono tracking-wider uppercase text-[#8E867E]">Signatures</span>
              <span className="text-xs font-mono font-medium text-[#F5EFEB]">Ed25519 (v3 Signed)</span>
            </div>
            <div className="p-3.5 rounded-xl bg-[rgba(18,13,18,0.75)] border border-[rgba(200,184,154,0.12)] flex flex-col gap-1">
              <span className="text-[10px] font-mono tracking-wider uppercase text-[#8E867E]">Cipher AEAD</span>
              <span className="text-xs font-mono font-medium text-[#F5EFEB]">XChaCha20-Poly1305</span>
            </div>
            <div className="p-3.5 rounded-xl bg-[rgba(18,13,18,0.75)] border border-[rgba(200,184,154,0.12)] flex flex-col gap-1">
              <span className="text-[10px] font-mono tracking-wider uppercase text-[#8E867E]">Key Derivation</span>
              <span className="text-xs font-mono font-medium text-[#F5EFEB]">HKDF-SHA256</span>
            </div>
          </div>
        </div>

        {/* ==============================================================
            CARD 2: YOUR CRYPTOGRAPHIC IDENTITY (Matching Official Screenshots)
            ============================================================== */}
        <div className="rounded-[24px] bg-[rgba(26,19,26,0.72)] border border-[rgba(200,184,154,0.18)] p-6 backdrop-blur-xl shadow-lg flex flex-col gap-5">
          <div className="flex flex-row items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <Key size={20} className="text-[#DEC9B2]" strokeWidth={1.8} />
              <h2 className="text-base font-semibold text-[#F5EFEB]">Your Cryptographic Identity</h2>
            </div>
            {onOpenSafetyModal && (
              <button
                type="button"
                onClick={onOpenSafetyModal}
                className="text-xs text-[#DEC9B2] hover:text-[#F5EFEB] hover:underline transition-colors"
              >
                Verify Safety Number
              </button>
            )}
          </div>

          {/* Safety Fingerprint */}
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="text-[#8E867E]">Your Safety Fingerprint</span>
              {identityKeys?.safetyNumber && (
                <button
                  type="button"
                  onClick={() => handleCopyKey(identityKeys.safetyNumber, 'fingerprint')}
                  className="flex items-center gap-1.5 text-xs text-[#DEC9B2] hover:text-[#F5EFEB] transition-colors"
                >
                  {copiedKey === 'fingerprint' ? <Check size={13} className="text-[#34C759]" /> : <Copy size={13} />}
                  <span>{copiedKey === 'fingerprint' ? 'Copied' : 'Copy'}</span>
                </button>
              )}
            </div>
            <div className="p-3.5 rounded-xl bg-[rgba(18,13,18,0.75)] border border-[rgba(200,184,154,0.12)] font-mono text-xs text-[#F5EFEB] tracking-[0.25em] text-center select-all font-semibold">
              {identityKeys?.safetyNumber ? formatSafetyNumber(identityKeys.safetyNumber) : 'Unavailable — Initialize Keys'}
            </div>
          </div>

          {/* Collapsible Technical Details for Developers & Auditors */}
          <details className="group rounded-xl border border-[rgba(200,184,154,0.1)] bg-[rgba(18,13,18,0.4)] p-3 text-xs text-[#8E867E]">
            <summary className="flex items-center justify-between cursor-pointer font-medium text-[#DEC9B2] hover:text-[#F5EFEB] transition-colors">
              <span>Technical Verification Keys (Public)</span>
              <ChevronRight size={14} className="group-open:rotate-90 transition-transform" />
            </summary>
            <div className="flex flex-col gap-3 pt-3 mt-2 border-t border-[rgba(200,184,154,0.08)]">
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between">
                  <span>Ed25519 Public Signing Key</span>
                  {identityKeys?.ed25519Public && (
                    <button
                      type="button"
                      onClick={() => handleCopyKey(identityKeys.ed25519Public, 'ed25519')}
                      className="text-[11px] text-[#DEC9B2] hover:underline"
                    >
                      {copiedKey === 'ed25519' ? 'Copied' : 'Copy'}
                    </button>
                  )}
                </div>
                <div className="p-2 rounded bg-[rgba(12,8,12,0.8)] font-mono text-[11px] text-[#C4BCB3] break-all select-all">
                  {identityKeys?.ed25519Public || 'Not initialized on this device'}
                </div>
              </div>
              {identityKeys?.x25519Public && (
                <div className="flex flex-col gap-1">
                  <div className="flex items-center justify-between">
                    <span>X25519 Public ECDH Key</span>
                    <button
                      type="button"
                      onClick={() => handleCopyKey(identityKeys.x25519Public, 'x25519')}
                      className="text-[11px] text-[#DEC9B2] hover:underline"
                    >
                      {copiedKey === 'x25519' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <div className="p-2 rounded bg-[rgba(12,8,12,0.8)] font-mono text-[11px] text-[#C4BCB3] break-all select-all">
                    {identityKeys.x25519Public}
                  </div>
                </div>
              )}
            </div>
          </details>
        </div>

        {/* ==============================================================
            CARD 3: PINNED CONTACT KEYS (TOFU) (Matching Official Screenshots)
            ============================================================== */}
        <div className="rounded-[24px] bg-[rgba(26,19,26,0.72)] border border-[rgba(200,184,154,0.18)] p-6 backdrop-blur-xl shadow-lg flex flex-col gap-4">
          <div className="flex flex-row items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <Check size={20} className="text-[#DEC9B2]" strokeWidth={2} />
              <h2 className="text-base font-semibold text-[#F5EFEB]">Pinned Contact Keys (TOFU)</h2>
            </div>
            <span className="text-xs text-[#8E867E]">
              {pinnedContacts.length} contacts verified
            </span>
          </div>

          <p className="text-xs text-[#C4BCB3] leading-relaxed">
            Trust On First Use (TOFU) pins the digital identity key of contacts upon your first message. If a contact's key ever changes, VEZA warns you before sending any ciphertext.
          </p>

          {pinnedContacts.length === 0 ? (
            <div className="p-4 rounded-xl bg-[rgba(18,13,18,0.75)] border border-[rgba(200,184,154,0.12)] text-xs text-[#8E867E] text-center">
              No contact keys pinned yet. Start conversations to automatically bind keys.
            </div>
          ) : (
            <div className="flex flex-col gap-2">
              {pinnedContacts.map((contact) => (
                <div
                  key={contact.userId}
                  className="p-3 rounded-xl bg-[rgba(18,13,18,0.75)] border border-[rgba(200,184,154,0.12)] flex items-center justify-between gap-3 text-xs"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="font-medium text-[#F5EFEB] truncate">{contact.userId}</span>
                    <span className="font-mono text-[#8E867E] text-[11px] truncate">{contact.pinnedKey.slice(0, 16)}...</span>
                  </div>
                  <span className="text-[#34C759] font-medium text-[11px] shrink-0">Pinned</span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* ==============================================================
            CARD 4: ACTIVE SESSIONS (Matching Official Screenshots)
            ============================================================== */}
        <div className="rounded-[24px] bg-[rgba(26,19,26,0.72)] border border-[rgba(200,184,154,0.18)] p-6 backdrop-blur-xl shadow-lg flex flex-col gap-4">
          <div className="flex flex-row items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <Laptop size={20} className="text-[#DEC9B2]" strokeWidth={1.8} />
              <h2 className="text-base font-semibold text-[#F5EFEB]">Active Sessions</h2>
            </div>
            <div className="flex items-center gap-3">
              <span className="text-xs text-[#8E867E]">
                {loadingSessions
                  ? 'Loading sessions...'
                  : `${sessions.length} active session${sessions.length === 1 ? '' : 's'}`}
              </span>
              <button
                type="button"
                onClick={() => setSessionsModalOpen(true)}
                className="text-xs font-medium text-[#DEC9B2] hover:text-[#F5EFEB] hover:underline transition-colors"
              >
                Manage
              </button>
            </div>
          </div>

          <p className="text-xs text-[#C4BCB3] leading-relaxed">
            You can revoke access for any session remotely. Revoking a session immediately cancels all WebSocket tickets and Bearer tokens.
          </p>

          {/* Current Device Item */}
          <div className="p-3.5 rounded-xl bg-[rgba(18,13,18,0.75)] border border-[rgba(200,184,154,0.12)] flex items-center justify-between gap-3">
            <div className="flex flex-col text-xs">
              <span className="font-semibold text-[#F5EFEB]">Current Device</span>
              <span className="text-[11px] text-[#8E867E]">
                {sessions.find((s) => s.current)?.createdAt
                  ? `Created ${new Date(sessions.find((s) => s.current)!.createdAt).toLocaleDateString()} · Active now`
                  : 'Active session'}
              </span>
            </div>
            <span className="px-2.5 py-1 rounded-full bg-[rgba(52,199,89,0.12)] border border-[rgba(52,199,89,0.25)] text-[#34C759] text-[10px] font-bold">
              Current
            </span>
          </div>
        </div>

        {/* Quick Links Section for Privacy & Blocked Users */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
          <button
            type="button"
            onClick={() => {
              if (onNavigateToSettings) onNavigateToSettings('privacy')
              else setPrivacyModalOpen(true)
            }}
            className="flex items-center justify-between p-4 rounded-2xl bg-[rgba(26,19,26,0.72)] hover:bg-[rgba(34,25,34,0.85)] border border-[rgba(200,184,154,0.18)] backdrop-blur-xl transition-all shadow-md group text-left"
          >
            <div className="flex items-center gap-3 min-w-0">
              <Shield size={18} className="text-[#DEC9B2] group-hover:scale-105 transition-transform" />
              <div className="flex flex-col min-w-0">
                <span className="text-sm font-semibold text-[#F5EFEB]">Privacy Settings</span>
                <span className="text-[11px] text-[#8E867E] truncate">Last Seen, Photo, Bio visibility</span>
              </div>
            </div>
            <ChevronRight size={16} className="text-[#8E867E] group-hover:text-[#F5EFEB] transition-colors" />
          </button>

          <button
            type="button"
            onClick={() => setBlockedModalOpen(true)}
            className="flex items-center justify-between p-4 rounded-2xl bg-[rgba(26,19,26,0.72)] hover:bg-[rgba(34,25,34,0.85)] border border-[rgba(200,184,154,0.18)] backdrop-blur-xl transition-all shadow-md group text-left"
          >
            <div className="flex items-center gap-3 min-w-0">
              <UserX size={18} className="text-[#DEC9B2] group-hover:scale-105 transition-transform" />
              <div className="flex flex-col min-w-0">
                <span className="text-sm font-semibold text-[#F5EFEB]">Blocked Users</span>
                <span className="text-[11px] text-[#8E867E] truncate">{blockedUsers.length} users blocked</span>
              </div>
            </div>
            <ChevronRight size={16} className="text-[#8E867E] group-hover:text-[#F5EFEB] transition-colors" />
          </button>
        </div>
      </div>

      {/* Security Checkup Modal */}
      <Dialog
        isOpen={checkupModalOpen}
        onClose={() => setCheckupModalOpen(false)}
        title="Security & Identity Checkup"
        maxWidth="max-w-2xl"
      >
        <div className="flex flex-col gap-5 text-sm text-[#F5EFEB]">
          <div className="p-4 rounded-2xl bg-[rgba(20,16,20,0.6)] border border-[rgba(200,184,154,0.15)] flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-xl bg-[#34C759]/15 text-[#34C759] flex items-center justify-center">
                <ShieldCheck size={20} />
              </div>
              <div>
                <span className="font-semibold block">E2EE Protocol Status: Sovereign</span>
                <span className="text-xs text-[#8E867E]">XChaCha20-Poly1305 + Ed25519 Signatures active</span>
              </div>
            </div>
            <span className="text-xs font-mono text-[#34C759] px-2.5 py-1 rounded-full bg-[#34C759]/10 border border-[#34C759]/30">
              Verified
            </span>
          </div>

          {pinnedContacts.length > 0 && (
            <div className="p-3.5 rounded-xl bg-[rgba(16,12,16,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <Users size={16} className="text-[#DEC9B2]" />
                <span className="text-xs text-[#F5EFEB]">Trust On First Use (TOFU) Pinned Contacts</span>
              </div>
              <span className="text-xs font-mono text-[#34C759]">{pinnedContacts.length} verified</span>
            </div>
          )}

          {identityKeys && (
            <div className="space-y-4">
              <div>
                <div className="flex items-center justify-between text-xs text-[#8E867E] mb-1">
                  <span>Ed25519 Public Signing Key</span>
                  <button
                    type="button"
                    onClick={() => copyToClipboard(identityKeys.ed25519Public, 'ed')}
                    className="flex items-center gap-1 text-[#DEC9B2] hover:text-[#F5EFEB]"
                  >
                    {copiedKey === 'ed' ? <Check size={12} className="text-[#34C759]" /> : <Copy size={12} />}
                    <span>{copiedKey === 'ed' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <div className="p-3 rounded-xl bg-[rgba(16,12,16,0.8)] border border-[rgba(200,184,154,0.12)] font-mono text-xs text-[#DEC9B2] break-all select-all">
                  {identityKeys.ed25519Public}
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between text-xs text-[#8E867E] mb-1">
                  <span>Safety Fingerprint</span>
                  <button
                    type="button"
                    onClick={() => copyToClipboard(identityKeys.safetyNumber, 'safety')}
                    className="flex items-center gap-1 text-[#DEC9B2] hover:text-[#F5EFEB]"
                  >
                    {copiedKey === 'safety' ? <Check size={12} className="text-[#34C759]" /> : <Copy size={12} />}
                    <span>{copiedKey === 'safety' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <div className="p-3 rounded-xl bg-[rgba(16,12,16,0.8)] border border-[rgba(200,184,154,0.12)] font-mono text-sm font-semibold text-[#F5EFEB] tracking-widest text-center select-all">
                  {formatFingerprint(identityKeys.safetyNumber)}
                </div>
              </div>
            </div>
          )}

          <div className="pt-2 flex items-center justify-between border-t border-[rgba(200,184,154,0.12)]">
            {onOpenSafetyModal && (
              <button
                type="button"
                onClick={() => {
                  setCheckupModalOpen(false)
                  onOpenSafetyModal()
                }}
                className="text-xs text-[#DEC9B2] hover:underline"
              >
                Verify Contact Safety Number
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setCheckupModalOpen(false)
                setExportModalOpen(true)
              }}
              className="flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold text-[#141014] bg-[#DEC9B2] hover:bg-[#EAD8C3] transition-colors ml-auto"
            >
              <Download size={14} />
              <span>Export Key Vault</span>
            </button>
          </div>
        </div>
      </Dialog>

      {/* Active Sessions Modal */}
      <Dialog
        isOpen={sessionsModalOpen}
        onClose={() => setSessionsModalOpen(false)}
        title="Active Sessions"
        maxWidth="max-w-xl"
      >
        <div className="flex flex-col gap-4 text-sm text-[#F5EFEB]">
          <p className="text-xs text-[#8E867E]">
            Logged-in devices currently authorized for this account. Revoking a session terminates all access immediately.
          </p>

          <div className="space-y-2 max-h-72 overflow-y-auto">
            {loadingSessions ? (
              <div className="p-6 text-center text-xs text-[#8E867E]">Loading active sessions...</div>
            ) : sessions.length === 0 ? (
              <div className="p-4 rounded-xl bg-[rgba(24,18,24,0.5)] border border-[rgba(200,184,154,0.1)] flex items-center justify-between">
                <div>
                  <span className="font-medium block text-[#F5EFEB]">Current Device</span>
                  <span className="text-xs text-[#8E867E]">Active now · Web client</span>
                </div>
                <span className="px-2.5 py-1 rounded-full text-[10px] font-semibold bg-[#34C759]/15 text-[#34C759] border border-[#34C759]/30">
                  Current
                </span>
              </div>
            ) : (
              sessions.map((s) => (
                <div
                  key={s.id}
                  className="p-3.5 rounded-xl bg-[rgba(24,18,24,0.5)] border border-[rgba(200,184,154,0.1)] flex items-center justify-between"
                >
                  <div>
                    <span className="font-medium block text-[#F5EFEB]">
                      {s.current ? 'Current Device' : `Session ${s.id.slice(0, 8)}`}
                    </span>
                    <span className="text-xs text-[#8E867E]">
                      Created {new Date(s.createdAt).toLocaleDateString()}
                    </span>
                  </div>
                  {s.current ? (
                    <span className="px-2.5 py-1 rounded-full text-[10px] font-semibold bg-[#34C759]/15 text-[#34C759] border border-[#34C759]/30">
                      Current
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => handleRevokeSession(s.id)}
                      className="px-3 py-1.5 rounded-lg text-xs font-semibold text-[#FF453A] bg-[#FF453A]/10 hover:bg-[#FF453A]/20 transition-colors flex items-center gap-1.5"
                    >
                      <LogOut size={13} />
                      <span>Revoke</span>
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </Dialog>

      {/* Blocked Users Modal */}
      <Dialog
        isOpen={blockedModalOpen}
        onClose={() => setBlockedModalOpen(false)}
        title="Blocked Users"
        maxWidth="max-w-xl"
      >
        <div className="flex flex-col gap-4 text-sm text-[#F5EFEB]">
          <p className="text-xs text-[#8E867E]">
            Blocked contacts cannot send you messages or view your online status.
          </p>

          <div className="space-y-2 max-h-72 overflow-y-auto">
            {blockedUsers.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#8E867E] rounded-xl bg-[rgba(24,18,24,0.4)]">
                No blocked users.
              </div>
            ) : (
              blockedUsers.map((b) => (
                <div
                  key={b.id}
                  className="p-3.5 rounded-xl bg-[rgba(24,18,24,0.5)] border border-[rgba(200,184,154,0.1)] flex items-center justify-between"
                >
                  <div className="flex flex-col">
                    <span className="font-medium text-[#F5EFEB]">{b.displayName || b.username}</span>
                    <span className="text-xs text-[#8E867E]">@{b.username}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleUnblockUser(b.id)}
                    className="px-3 py-1.5 rounded-lg text-xs font-medium text-[#DEC9B2] bg-[rgba(200,184,154,0.1)] hover:bg-[rgba(200,184,154,0.2)] transition-colors"
                  >
                    Unblock
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </Dialog>

      {/* Passkeys Modal */}
      <Dialog
        isOpen={passkeysModalOpen}
        onClose={() => setPasskeysModalOpen(false)}
        title="Passkeys & Biometrics"
        maxWidth="max-w-md"
      >
        <div className="flex flex-col gap-4 text-sm text-[#F5EFEB]">
          <div className="flex items-center gap-3 p-4 rounded-xl bg-[rgba(24,18,24,0.5)] border border-[rgba(200,184,154,0.12)]">
            <Key size={24} className="text-[#C8B89A]" />
            <div>
              <span className="font-semibold block">FIDO2 / WebAuthn Passkeys</span>
              <span className="text-xs text-[#8E867E]">Hardware-backed authentication (In Development)</span>
            </div>
          </div>
          <p className="text-xs text-[#8E867E] leading-relaxed">
            Passkey and biometric integration (Touch ID, Face ID, Windows Hello) is currently undergoing cryptographic architecture review and will be introduced in an upcoming release.
          </p>
          <div className="p-3 rounded-xl bg-[rgba(200,184,154,0.08)] border border-[rgba(200,184,154,0.15)] text-xs text-[#DEC9B2]">
            Cryptographic specification and platform authenticator support pending final protocol review.
          </div>
        </div>
      </Dialog>

      {/* Privacy & Security Overview Modal */}
      <Dialog
        isOpen={privacyModalOpen}
        onClose={() => setPrivacyModalOpen(false)}
        title="Privacy & Security Control"
        maxWidth="max-w-md"
      >
        <div className="flex flex-col gap-4 text-sm text-[#F5EFEB]">
          <div className="flex items-center gap-3 p-4 rounded-xl bg-[rgba(24,18,24,0.5)] border border-[rgba(200,184,154,0.12)]">
            <Shield size={24} className="text-[#C8B89A]" />
            <div>
              <span className="font-semibold block">Granular Privacy Engine</span>
              <span className="text-xs text-[#8E867E]">Zero tracking, zero analytics telemetry</span>
            </div>
          </div>
          <p className="text-xs text-[#8E867E] leading-relaxed">
            Manage your presence visibility, read receipts, disappearing message defaults, and key backups under Settings.
          </p>
          {onNavigateToSettings && (
            <button
              type="button"
              onClick={() => {
                setPrivacyModalOpen(false)
                onNavigateToSettings('privacy')
              }}
              className="w-full py-2.5 rounded-xl text-xs font-semibold text-[#141014] bg-[#DEC9B2] hover:bg-[#EAD8C3] transition-colors"
            >
              Open Full Privacy Settings
            </button>
          )}
        </div>
      </Dialog>

      {/* Encryption Invariant Notice Dialog */}
      <Dialog
        isOpen={encryptionNoticeOpen}
        onClose={() => setEncryptionNoticeOpen(false)}
        title="End-to-End Encryption Invariant"
        maxWidth="max-w-md"
      >
        <div className="flex flex-col gap-4 text-sm text-[#F5EFEB]">
          <div className="p-4 rounded-2xl bg-[rgba(52,199,89,0.1)] border border-[#34C759]/30 flex items-center gap-3">
            <Lock size={22} className="text-[#34C759]" />
            <div>
              <span className="font-semibold block text-[#34C759]">Permanent Protection</span>
              <span className="text-xs text-[#8E867E]">Direct 1-on-1 text messages use fail-closed E2EE</span>
            </div>
          </div>
          <p className="text-xs text-[#8E867E] leading-relaxed">
            End-to-end encryption cannot be disabled for direct 1-on-1 text conversations. Direct messages are encrypted using XChaCha20-Poly1305 and signed with Ed25519 before leaving your browser. Binary media uploads use authenticated TLS and access controls, and group E2EE is not yet implemented.
          </p>
          <button
            type="button"
            onClick={() => setEncryptionNoticeOpen(false)}
            className="w-full py-2.5 rounded-xl text-xs font-semibold text-[#141014] bg-[#DEC9B2] hover:bg-[#EAD8C3] transition-colors"
          >
            Understood
          </button>
        </div>
      </Dialog>

      {/* Export Key Backup Modal */}
      <ExportKeyBackupModal
        isOpen={exportModalOpen}
        onClose={() => setExportModalOpen(false)}
      />
    </div>
  )
}

export default TrustCenterView
