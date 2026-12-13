import React, { useState, useEffect, useRef } from 'react'
import {
  User as UserIcon,
  MessageSquare,
  Shield,
  HardDrive,
  Palette,
  Play,
  CheckCheck,
  MoreHorizontal,
  HelpCircle,
  FileText,
  LogOut,
  ChevronRight,
  Camera,
  Copy,
  Check,
  ArrowLeft,
  Lock,
  Smartphone,
  Trash2,
  FolderOpen,
  Image as ImageIcon,
  KeyRound,
  Download,
  AlertTriangle,
  Eye,
} from 'lucide-react'
import { VerifiedBadge } from '../../components/ui/VerifiedBadge'
import { RibbonWave } from '../../components/layout/RibbonWave'
import { Dialog } from '../../components/ui/Dialog'
import { Button } from '../../components/ui/Button'
import { TextField } from '../../components/ui/TextField'
import { Toggle } from '../../components/ui/Toggle'
import { CustomSelect } from '../../components/ui/CustomSelect'
import { ExportKeyBackupModal } from '../crypto/ExportKeyBackupModal'
import { authService, profileService } from '../../services/serviceRegistry'
import { cryptoService } from '../../services/crypto/cryptoService'
import type {
  User,
  UserSettings,
  AccentColor,
  ChatWidth,
  PrivacyVisibility,
  AutoDownloadMode,
  BlockedUser,
  SessionItem,
} from '../../types/models'

export type SettingsSection = 'overview' | 'account' | 'chat' | 'privacy' | 'storage' | 'appearance'

function formatStorageBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)))
  const val = bytes / Math.pow(1024, i)
  return `${i === 0 ? Math.round(val) : val < 10 ? val.toFixed(1) : Math.round(val)} ${units[i]}`
}

function calculateStoragePercentage(used: number, quota: number): { percentNum: number; percentStr: string } {
  const u = Number.isFinite(used) && used >= 0 ? used : 0
  const q = Number.isFinite(quota) && quota > 0 ? quota : 0
  if (q === 0 || u === 0) {
    return { percentNum: 0, percentStr: '0%' }
  }
  const raw = (u / q) * 100
  if (raw > 100) {
    return { percentNum: 100, percentStr: '100%' }
  }
  if (raw < 0.1) {
    return { percentNum: Math.max(0.5, raw), percentStr: '< 0.1%' }
  }
  if (raw < 10) {
    return { percentNum: raw, percentStr: `${raw.toFixed(1)}%` }
  }
  return { percentNum: Math.round(raw), percentStr: `${Math.round(raw)}%` }
}

export interface SettingsViewProps {
  user: User
  settings: UserSettings
  onUpdateSettings: (updates: Partial<UserSettings>) => Promise<void>
  onUpdateProfile: (updates: Partial<User>) => Promise<void>
  onUpdateAvatar: (file: File) => Promise<void>
  onSignOut: () => void
  onAccountDeleted?: () => Promise<void> | void
  onNotice: (msg: string) => void
  initialSection?: SettingsSection
  onSectionChange?: (section: SettingsSection) => void
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  user,
  settings,
  onUpdateSettings,
  onUpdateProfile,
  onUpdateAvatar,
  onSignOut,
  onAccountDeleted,
  onNotice,
  initialSection = 'account',
  onSectionChange,
}) => {
  const [activeSection, setActiveSection] = useState<SettingsSection>(() => {
    if (typeof window !== 'undefined') {
      const p = new URLSearchParams(window.location.search).get('section')
      if (p && ['overview', 'account', 'chat', 'privacy', 'storage', 'appearance'].includes(p)) {
        return p as SettingsSection
      }
      if (window.innerWidth < 768) {
        return 'overview'
      }
    }
    return initialSection
  })

  useEffect(() => {
    onSectionChange?.(activeSection)
  }, [activeSection, onSectionChange])

  const changeSection = (sec: SettingsSection) => {
    setActiveSection(sec)
    onSectionChange?.(sec)
    if (typeof window !== 'undefined') {
      const url = new URL(window.location.href)
      url.searchParams.set('section', sec)
      window.history.replaceState({}, '', url.toString())
    }
  }
  const [copiedUsername, setCopiedUsername] = useState(false)
  const [editProfileOpen, setEditProfileOpen] = useState(false)
  const [signOutConfirmOpen, setSignOutConfirmOpen] = useState(false)
  const [clearCacheConfirmOpen, setClearCacheConfirmOpen] = useState(false)
  const [blockedUsersOpen, setBlockedUsersOpen] = useState(false)
  const [securityModalOpen, setSecurityModalOpen] = useState(false)
  const [sessionsModalOpen, setSessionsModalOpen] = useState(false)
  const [helpModalOpen, setHelpModalOpen] = useState(false)
  const [aboutModalOpen, setAboutModalOpen] = useState(false)
  const [exportModalOpen, setExportModalOpen] = useState(false)
  const [deleteAccountOpen, setDeleteAccountOpen] = useState(false)
  const [deletePassword, setDeletePassword] = useState('')
  const [deleteConfirmation, setDeleteConfirmation] = useState('')
  const [deleteError, setDeleteError] = useState('')
  const [isDeletingAccount, setIsDeletingAccount] = useState(false)

  // Draft profile inputs
  const [draftName, setDraftName] = useState(user.displayName || user.username)
  const [draftTagline, setDraftTagline] = useState(user.tagline || '')
  const [draftBirthday, setDraftBirthday] = useState(user.birthday || '')
  const [savingProfile, setSavingProfile] = useState(false)
  const [failedAvatarUrl, setFailedAvatarUrl] = useState<string | null>(null)

  // Blocked users & sessions state from backend
  const [blockedUsers, setBlockedUsers] = useState<BlockedUser[]>([])
  const [sessions, setSessions] = useState<SessionItem[]>([])
  const [loadingBlocked, setLoadingBlocked] = useState(false)
  const [safetyNumber, setSafetyNumber] = useState<string>('•••• •••• ••••')

  // Storage / Cache calculations
  const [cacheSizeStr, setCacheSizeStr] = useState('0 KB')
  const [storageUsage, setStorageUsage] = useState({
    usedStr: '0 B',
    quotaStr: '50 GB',
    percentNum: 0,
    percentStr: '0%',
  })
  const [storageCategories] = useState({
    photos: '0 B',
    videos: '0 B',
    documents: '0 B',
    audio: '0 B',
  })
  const fileInputRef = useRef<HTMLInputElement>(null)

  // Load Safety Number, Storage Estimate & Sessions
  useEffect(() => {
    let isMounted = true
    const initData = async () => {
      try {
        const id = await cryptoService.ensureIdentityKeys()
        if (isMounted && id?.x25519?.publicKey) {
          const uId = user.id || 'veza-self'
          const num = await cryptoService.getSafetyNumber(uId, id.x25519.publicKey, uId, id.x25519.publicKey)
          setSafetyNumber(num)
        }
      } catch {
        if (isMounted) setSafetyNumber('Key Verification Pending')
      }

      // Calculate approximate local cached bytes
      if (typeof window !== 'undefined' && window.localStorage) {
        let total = 0
        for (let i = 0; i < localStorage.length; i++) {
          const key = localStorage.key(i)
          if (key) {
            total += (key.length + (localStorage.getItem(key)?.length || 0)) * 2
          }
        }
        if (total < 1024 * 1024) {
          const kb = (total / 1024).toFixed(1)
          if (isMounted) setCacheSizeStr(`${kb} KB`)
        } else {
          const mb = (total / (1024 * 1024)).toFixed(2)
          if (isMounted) setCacheSizeStr(`${mb} MB`)
        }
      }

      // Estimate real browser storage
      if (typeof navigator !== 'undefined' && navigator.storage && navigator.storage.estimate) {
        try {
          const est = await navigator.storage.estimate()
          const used = Number(est.usage) || 0
          const quota = Number(est.quota) || (50 * 1024 * 1024 * 1024)
          const usedStr = formatStorageBytes(used)
          const quotaStr = formatStorageBytes(quota)
          const { percentNum, percentStr } = calculateStoragePercentage(used, quota)
          if (isMounted) {
            setStorageUsage({ usedStr, quotaStr, percentNum, percentStr })
          }
        } catch (err) {
          console.debug('Storage estimate unavailable:', err)
        }
      }

      // Load blocked users and sessions from backend
      try {
        if (profileService.getBlockedUsers) {
          const bList = await profileService.getBlockedUsers()
          if (isMounted) setBlockedUsers(bList)
        }
        if (profileService.getSessions) {
          const sList = await profileService.getSessions()
          if (isMounted) setSessions(sList)
        }
      } catch (err) {
        console.debug('Failed to preload privacy/session items:', err)
      }
    }
    initData()
    return () => {
      isMounted = false
    }
  }, [user.id])

  // Load blocked users when opening modal
  const loadBlockedUsers = async () => {
    try {
      setLoadingBlocked(true)
      if (profileService.getBlockedUsers) {
        const list = await profileService.getBlockedUsers()
        setBlockedUsers(list)
      }
    } catch (err) {
      console.warn('Failed to load blocked users:', err)
    } finally {
      setLoadingBlocked(false)
    }
  }

  // Load active sessions
  const loadSessions = async () => {
    try {
      if (profileService.getSessions) {
        const list = await profileService.getSessions()
        setSessions(list)
      }
    } catch (err) {
      console.warn('Failed to load sessions:', err)
    }
  }

  const handleCopyUsername = async () => {
    try {
      await navigator.clipboard.writeText(user.username.startsWith('@') ? user.username : `@${user.username}`)
      setCopiedUsername(true)
      onNotice('Username copied to clipboard')
      setTimeout(() => setCopiedUsername(false), 2000)
    } catch {
      onNotice(`@${user.username}`)
    }
  }

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    try {
      await onUpdateAvatar(file)
      onNotice('Profile photo updated')
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Photo upload failed')
    }
  }

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!draftName.trim()) {
      onNotice('Display name cannot be empty')
      return
    }
    try {
      setSavingProfile(true)
      await onUpdateProfile({
        displayName: draftName.trim(),
        tagline: draftTagline.trim(),
        birthday: draftBirthday.trim(),
      })
      setEditProfileOpen(false)
      onNotice('Profile updated successfully')
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Failed to update profile')
    } finally {
      setSavingProfile(false)
    }
  }

  const handleClearCache = () => {
    // Safely clear media and non-essential caches without touching credentials, drafts, or identity keys
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        const preserveKeys = new Set([
          'veza_user_id',
          'veza-theme',
          'veza-accent',
          'veza_crypto_state_v2',
          'veza_legacy_identity_owner_id',
          'veza_first_visit_completed',
        ])
        const toDelete: string[] = []
        for (let i = 0; i < localStorage.length; i++) {
          const key = localStorage.key(i)
          if (
            key &&
            !preserveKeys.has(key) &&
            !key.startsWith('veza_key_') &&
            !key.startsWith('veza_e2ee_identity_enc_') &&
            !key.startsWith('veza_tofu_pin_') &&
            !key.startsWith('veza_pin_') &&
            !key.startsWith('veza_draft_')
          ) {
            toDelete.push(key)
          }
        }
        toDelete.forEach((k) => localStorage.removeItem(k))

        let remaining = 0
        for (let i = 0; i < localStorage.length; i++) {
          const key = localStorage.key(i)
          if (key) {
            remaining += (key.length + (localStorage.getItem(key)?.length || 0)) * 2
          }
        }
        setCacheSizeStr(
          remaining < 1024 * 1024
            ? `${(remaining / 1024).toFixed(1)} KB`
            : `${(remaining / (1024 * 1024)).toFixed(2)} MB`
        )
      }
      setClearCacheConfirmOpen(false)
      onNotice('Local media and thumbnail cache cleared safely')
    } catch {
      onNotice('Failed to clear cache')
    }
  }

  const handleUnblock = async (blockedId: string) => {
    try {
      if (profileService.unblockUser) {
        await profileService.unblockUser(blockedId)
        setBlockedUsers((prev) => prev.filter((u) => u.id !== blockedId))
        onNotice('User unblocked')
      }
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Failed to unblock user')
    }
  }

  const accentColors: { id: AccentColor; name: string; hex: string }[] = [
    { id: 'champagne', name: 'Champagne', hex: '#C8B89A' },
    { id: 'rose', name: 'Rose', hex: '#E08E8B' },
    { id: 'lavender', name: 'Lavender', hex: '#B8A5D6' },
    { id: 'blue', name: 'Sky Blue', hex: '#7EA7DE' },
    { id: 'mint', name: 'Mint', hex: '#83C2A5' },
    { id: 'gold', name: 'Sun Gold', hex: '#E5B869' },
    { id: 'peach', name: 'Peach', hex: '#E59B7D' },
    { id: 'purple', name: 'Purple', hex: '#9D85D6' },
  ]

  const wallpapers = [
    { id: 'default', name: 'Default', thumb: '/assets/wallpapers/default.svg' },
    { id: 'ribbon-wave', name: 'Ribbon Wave', thumb: '/assets/wallpapers/ribbon-wave.svg' },
    { id: 'midnight-mountains', name: 'Mountains', thumb: '/assets/wallpapers/midnight-mountains.svg' },
    { id: 'night-sky', name: 'Night Sky', thumb: '/assets/wallpapers/night-sky.svg' },
    { id: 'misty-forest', name: 'Misty Forest', thumb: '/assets/wallpapers/misty-forest.svg' },
    { id: 'cherry-blossoms', name: 'Cherry Blossoms', thumb: '/assets/wallpapers/cherry-blossoms.svg' },
  ]

  // Render Left Navigation List (Middle column on desktop / Full on mobile when section is overview)
  const renderNavList = () => (
    <div className="flex flex-col h-full bg-[#100E0C]/75 backdrop-blur-xl border-r border-[rgba(200,184,154,0.12)] w-full md:w-[280px] min-w-[280px] p-4 select-none overflow-y-auto">
      {/* Header */}
      <div className="mb-4">
        <h1 className="text-xl font-sans font-bold tracking-tight text-[#F2EFE8]">Settings</h1>
        <p className="text-xs text-[#77736B]">Manage your experience on VEZA</p>
      </div>

      {/* User Profile Card (only shown on mobile overview, matching photo_1 panel 4; hidden on desktop) */}
      <div className="md:hidden flex items-center gap-3.5 p-3.5 mb-4 rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl">
        <div className="w-12 h-12 min-w-[3rem] min-h-[3rem] max-w-[3rem] max-h-[3rem] aspect-square rounded-full overflow-hidden border border-[#C8B89A]/40 bg-[#1C1B19] flex items-center justify-center shrink-0">
          {user.avatarUrl && failedAvatarUrl !== user.avatarUrl ? (
            <img
              src={user.avatarUrl}
              alt={user.displayName}
              className="w-full h-full object-cover aspect-square block"
              onError={() => setFailedAvatarUrl(user.avatarUrl || null)}
            />
          ) : (
            <span className="text-base font-sans font-bold text-[#DEC9B2]">
              {((user.displayName || user.username || 'Rythnx').slice(0, 1) || 'R').toUpperCase()}
            </span>
          )}
        </div>
        <div className="flex flex-col min-w-0">
          <div className="flex items-center gap-1.5 truncate">
            <span className="text-sm font-semibold text-[#F2EFE8] truncate">{user.displayName || user.username || 'Rythnx'}</span>
            <VerifiedBadge size={14} />
          </div>
          <span className="text-xs text-[#77736B] truncate font-mono">@{user.username ? user.username.replace(/^@/, '') : 'rythnx'}</span>
          <div className="flex items-center gap-1.5 mt-0.5">
            <span className="w-1.5 h-1.5 rounded-full bg-[#34C759]" />
            <span className="text-[10px] text-[#DEC9B2]">Online</span>
          </div>
        </div>
      </div>

      {/* Main Sections */}
      <div className="flex flex-col gap-1">
        <button
          type="button"
          onClick={() => changeSection('account')}
          className={`flex items-center justify-between p-3 rounded-xl transition-all text-left ${
            activeSection === 'account'
              ? 'bg-[rgba(200,184,154,0.16)] text-[#F2EFE8] border border-[rgba(200,184,154,0.25)] shadow-sm'
              : 'hover:bg-[rgba(255,255,255,0.04)] text-[#B0ACA3] border border-transparent'
          }`}
        >
          <div className="flex items-center gap-3">
            <UserIcon size={18} className={activeSection === 'account' ? 'text-[#DEC9B2]' : 'text-[#827E76]'} />
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Account</span>
            </div>
          </div>
          <ChevronRight size={16} className={activeSection === 'account' ? 'text-[#DEC9B2]' : 'text-[#54514B]'} />
        </button>

        <button
          type="button"
          onClick={() => changeSection('chat')}
          className={`flex items-center justify-between p-3 rounded-xl transition-all text-left ${
            activeSection === 'chat'
              ? 'bg-[rgba(200,184,154,0.16)] text-[#F2EFE8] border border-[rgba(200,184,154,0.25)] shadow-sm'
              : 'hover:bg-[rgba(255,255,255,0.04)] text-[#B0ACA3] border border-transparent'
          }`}
        >
          <div className="flex items-center gap-3">
            <MessageSquare size={18} className={activeSection === 'chat' ? 'text-[#DEC9B2]' : 'text-[#827E76]'} />
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Chat Settings</span>
            </div>
          </div>
          <ChevronRight size={16} className={activeSection === 'chat' ? 'text-[#DEC9B2]' : 'text-[#54514B]'} />
        </button>

        <button
          type="button"
          onClick={() => changeSection('privacy')}
          className={`flex items-center justify-between p-3 rounded-xl transition-all text-left ${
            activeSection === 'privacy'
              ? 'bg-[rgba(200,184,154,0.16)] text-[#F2EFE8] border border-[rgba(200,184,154,0.25)] shadow-sm'
              : 'hover:bg-[rgba(255,255,255,0.04)] text-[#B0ACA3] border border-transparent'
          }`}
        >
          <div className="flex items-center gap-3">
            <Shield size={18} className={activeSection === 'privacy' ? 'text-[#DEC9B2]' : 'text-[#827E76]'} />
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Privacy & Security</span>
            </div>
          </div>
          <ChevronRight size={16} className={activeSection === 'privacy' ? 'text-[#DEC9B2]' : 'text-[#54514B]'} />
        </button>

        <button
          type="button"
          onClick={() => changeSection('storage')}
          className={`flex items-center justify-between p-3 rounded-xl transition-all text-left ${
            activeSection === 'storage'
              ? 'bg-[rgba(200,184,154,0.16)] text-[#F2EFE8] border border-[rgba(200,184,154,0.25)] shadow-sm'
              : 'hover:bg-[rgba(255,255,255,0.04)] text-[#B0ACA3] border border-transparent'
          }`}
        >
          <div className="flex items-center gap-3">
            <HardDrive size={18} className={activeSection === 'storage' ? 'text-[#DEC9B2]' : 'text-[#827E76]'} />
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Data & Storage</span>
            </div>
          </div>
          <ChevronRight size={16} className={activeSection === 'storage' ? 'text-[#DEC9B2]' : 'text-[#54514B]'} />
        </button>

        <button
          type="button"
          onClick={() => changeSection('appearance')}
          className={`flex items-center justify-between p-3 rounded-xl transition-all text-left ${
            activeSection === 'appearance'
              ? 'bg-[rgba(200,184,154,0.16)] text-[#F2EFE8] border border-[rgba(200,184,154,0.25)] shadow-sm'
              : 'hover:bg-[rgba(255,255,255,0.04)] text-[#B0ACA3] border border-transparent'
          }`}
        >
          <div className="flex items-center gap-3">
            <Palette size={18} className={activeSection === 'appearance' ? 'text-[#DEC9B2]' : 'text-[#827E76]'} />
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Appearance</span>
            </div>
          </div>
          <ChevronRight size={16} className={activeSection === 'appearance' ? 'text-[#DEC9B2]' : 'text-[#54514B]'} />
        </button>
      </div>

      {/* Group 2: Quick Chat Toggles Matching UI/desktop-settings.png */}
      <div className="hidden md:flex flex-col gap-1 pt-2">
        <button
          type="button"
          onClick={() => changeSection('chat')}
          className="flex items-center justify-between p-3 rounded-xl hover:bg-[rgba(255,255,255,0.04)] text-[#B0ACA3] border border-transparent transition-all text-left"
        >
          <div className="flex items-center gap-3">
            <Play size={18} className="text-[#827E76]" />
            <span className="text-sm font-medium text-[#F2EFE8]">Chat Animations</span>
          </div>
          <ChevronRight size={16} className="text-[#54514B]" />
        </button>

        <button
          type="button"
          onClick={() => changeSection('chat')}
          className="flex items-center justify-between p-3 rounded-xl hover:bg-[rgba(255,255,255,0.04)] text-[#B0ACA3] border border-transparent transition-all text-left"
        >
          <div className="flex items-center gap-3">
            <CheckCheck size={18} className="text-[#827E76]" />
            <span className="text-sm font-medium text-[#F2EFE8]">Read Receipts</span>
          </div>
          <ChevronRight size={16} className="text-[#54514B]" />
        </button>

        <button
          type="button"
          onClick={() => changeSection('chat')}
          className="flex items-center justify-between p-3 rounded-xl hover:bg-[rgba(255,255,255,0.04)] text-[#B0ACA3] border border-transparent transition-all text-left"
        >
          <div className="flex items-center gap-3">
            <MoreHorizontal size={18} className="text-[#827E76]" />
            <span className="text-sm font-medium text-[#F2EFE8]">Typing Indicator</span>
          </div>
          <ChevronRight size={16} className="text-[#54514B]" />
        </button>
      </div>

      {/* Mobile Card with Live Switches Matching UI/mobile-settings.png */}
      <div className="md:hidden flex flex-col rounded-2xl bg-[rgba(26,19,26,0.72)] border border-[rgba(200,184,154,0.18)] divide-y divide-[rgba(200,184,154,0.08)] overflow-hidden shadow-lg backdrop-blur-xl mt-3">
        <div className="flex items-center justify-between p-4">
          <div className="flex items-center gap-3">
            <Play size={18} className="text-[#827E76]" />
            <span className="text-sm font-medium text-[#F2EFE8]">Chat Animations</span>
          </div>
          <Toggle
            checked={Boolean(settings.chatAnimations !== false)}
            onChange={(checked) => onUpdateSettings({ chatAnimations: checked })}
            ariaLabel="Chat animations"
          />
        </div>

        <div className="flex items-center justify-between p-4">
          <div className="flex items-center gap-3">
            <CheckCheck size={18} className="text-[#827E76]" />
            <span className="text-sm font-medium text-[#F2EFE8]">Read Receipts</span>
          </div>
          <Toggle
            checked={Boolean(settings.readReceipts !== false)}
            onChange={(checked) => onUpdateSettings({ readReceipts: checked })}
            ariaLabel="Read receipts"
          />
        </div>

        <div className="flex items-center justify-between p-4">
          <div className="flex items-center gap-3">
            <MoreHorizontal size={18} className="text-[#827E76]" />
            <span className="text-sm font-medium text-[#F2EFE8]">Typing Indicator</span>
          </div>
          <Toggle
            checked={Boolean(settings.typingIndicator !== false)}
            onChange={(checked) => onUpdateSettings({ typingIndicator: checked })}
            ariaLabel="Typing indicator"
          />
        </div>
      </div>

      {/* Info & Logout */}
      <div className="mt-auto pt-4 border-t border-[rgba(200,184,154,0.1)] flex flex-col gap-1">
        <button
          type="button"
          onClick={() => setHelpModalOpen(true)}
          className="flex items-center gap-3 p-2.5 rounded-xl hover:bg-[rgba(255,255,255,0.04)] text-[#B0ACA3] hover:text-[#F2EFE8] text-xs font-medium transition-colors text-left"
        >
          <HelpCircle size={17} className="text-[#77736B]" />
          <span>Help & Support</span>
        </button>

        <button
          type="button"
          onClick={() => setAboutModalOpen(true)}
          className="flex items-center gap-3 p-2.5 rounded-xl hover:bg-[rgba(255,255,255,0.04)] text-[#B0ACA3] hover:text-[#F2EFE8] text-xs font-medium transition-colors text-left"
        >
          <FileText size={17} className="text-[#77736B]" />
          <span>About VEZA</span>
        </button>

        <button
          type="button"
          onClick={() => setSignOutConfirmOpen(true)}
          className="flex items-center gap-3 p-2.5 rounded-xl text-[#C77D75] hover:bg-[#C77D75]/10 text-xs font-medium transition-colors text-left mt-1"
        >
          <LogOut size={17} />
          <span>Sign out</span>
        </button>
      </div>
    </div>
  )

  // SECTION 1: ACCOUNT (matching photo_5)
  const renderAccount = () => (
    <div className="flex-1 overflow-y-auto p-4 md:p-8 flex flex-col gap-6 relative max-w-[800px]">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={() => changeSection('overview')}
          className="md:hidden p-1.5 rounded-lg text-[#827E76] hover:text-[#F2EFE8]"
        >
          <ArrowLeft size={20} />
        </button>
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-[rgba(30,28,26,0.7)] border border-[rgba(200,184,154,0.16)] flex items-center justify-center text-[#DEC9B2]">
            <UserIcon size={20} />
          </div>
          <div>
            <h2 className="text-xl font-sans font-bold text-[#F2EFE8]">Account</h2>
            <p className="text-xs text-[#77736B]">Manage your account and profile</p>
          </div>
        </div>
      </div>

      {/* Hero Card with Avatar & Change Photo */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-lg">
        <div className="flex items-center gap-4">
          <div className="w-20 h-20 min-w-[5rem] min-h-[5rem] max-w-[5rem] max-h-[5rem] aspect-square rounded-full overflow-hidden border-2 border-[#C8B89A]/40 bg-[#1C1B19] flex items-center justify-center shrink-0 shadow-md">
            {user.avatarUrl && failedAvatarUrl !== user.avatarUrl ? (
              <img
                src={user.avatarUrl}
                alt={user.displayName}
                className="w-full h-full object-cover aspect-square block"
                onError={() => setFailedAvatarUrl(user.avatarUrl || null)}
              />
            ) : (
              <span className="text-2xl font-sans font-bold text-[#DEC9B2]">
                {((user.displayName || user.username || 'Rythnx').slice(0, 1) || 'R').toUpperCase()}
              </span>
            )}
          </div>
          <div className="flex flex-col">
            <div className="flex items-center gap-1.5">
              <span className="text-base font-semibold text-[#F2EFE8]">
                {user.displayName || user.username || 'Rythnx'}
              </span>
              <VerifiedBadge size={16} />
            </div>
            <span className="text-xs text-[#77736B] font-mono">@{user.username ? user.username.replace(/^@/, '') : 'rythnx'}</span>
            <div className="flex items-center gap-1.5 mt-1.5">
              <span className="w-2 h-2 rounded-full bg-[#34C759]" />
              <span className="text-xs text-[#DEC9B2]">Online</span>
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          className="flex items-center gap-2 px-4 py-2 rounded-xl bg-[rgba(30,28,26,0.7)] border border-[#C8B89A]/40 text-xs font-medium text-[#DEC9B2] hover:bg-[#C8B89A] hover:text-[#141311] transition-all self-start sm:self-auto shadow-sm"
        >
          <Camera size={15} />
          <span>Change Photo</span>
        </button>
        <input
          ref={fileInputRef}
          type="file"
          accept="image/*"
          className="hidden"
          style={{ display: 'none' }}
          onChange={handleFileChange}
        />
      </div>

      {/* Form / Detail Rows */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl divide-y divide-[#1F1E1B] overflow-hidden shadow-lg">
        <button
          type="button"
          onClick={() => {
            setDraftName(user.displayName || user.username)
            setDraftTagline(user.tagline || '')
            setDraftBirthday(user.birthday || '')
            setEditProfileOpen(true)
          }}
          className="w-full flex items-center justify-between p-4 hover:bg-[rgba(255,255,255,0.03)] transition-colors text-left"
        >
          <div className="flex items-center gap-3.5">
            <div className="w-9 h-9 rounded-lg bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2]">
              <UserIcon size={16} />
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Display Name</span>
              <span className="text-xs text-[#77736B]">Your name on VEZA</span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-sm text-[#F2EFE8]">{user.displayName || user.username}</span>
            <ChevronRight size={16} className="text-[#54514B]" />
          </div>
        </button>

        <div className="flex items-center justify-between p-4 hover:bg-[rgba(255,255,255,0.03)] transition-colors">
          <div className="flex items-center gap-3.5">
            <div className="w-9 h-9 rounded-lg bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2]">
              <span className="text-sm font-bold font-mono">@</span>
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Username</span>
              <span className="text-xs text-[#77736B]">Your unique username</span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-sm font-mono text-[#F2EFE8]">@{user.username.replace(/^@/, '')}</span>
            <button
              type="button"
              onClick={handleCopyUsername}
              className="p-1.5 rounded hover:text-[#DEC9B2] text-[#77736B]"
              title="Copy"
            >
              {copiedUsername ? <Check size={16} className="text-[#34C759]" /> : <Copy size={16} />}
            </button>
          </div>
        </div>

        <button
          type="button"
          onClick={() => {
            setDraftName(user.displayName || user.username)
            setDraftTagline(user.tagline || '')
            setDraftBirthday(user.birthday || '')
            setEditProfileOpen(true)
          }}
          className="w-full flex flex-col sm:flex-row sm:items-center justify-between p-4 gap-2.5 sm:gap-4 hover:bg-[rgba(255,255,255,0.03)] transition-colors text-left"
        >
          <div className="flex items-center gap-3.5 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2] shrink-0">
              <span className="text-sm font-sans font-bold">“</span>
            </div>
            <div className="flex flex-col min-w-0">
              <span className="text-sm font-medium text-[#F2EFE8]">Bio</span>
              <span className="text-xs text-[#77736B]">A short description about you</span>
            </div>
          </div>
          <div className="flex items-center justify-between sm:justify-end gap-2 pl-[46px] sm:pl-0 sm:max-w-[340px] w-full sm:w-auto">
            <span className="text-sm text-[#F2EFE8] break-words whitespace-normal text-left sm:text-right line-clamp-3 sm:line-clamp-2">
              {user.tagline || 'Add a bio...'}
            </span>
            <ChevronRight size={16} className="text-[#54514B] shrink-0" />
          </div>
        </button>

        <button
          type="button"
          onClick={() => {
            setDraftName(user.displayName || user.username)
            setDraftTagline(user.tagline || '')
            setDraftBirthday(user.birthday || '')
            setEditProfileOpen(true)
          }}
          className="w-full flex items-center justify-between p-4 hover:bg-[rgba(255,255,255,0.03)] transition-colors text-left"
        >
          <div className="flex items-center gap-3.5">
            <div className="w-9 h-9 rounded-lg bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2]">
              <span className="text-xs font-bold">12</span>
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Birthday</span>
              <span className="text-xs text-[#77736B]">Your birthday (not public)</span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-sm text-[#F2EFE8]">{user.birthday || 'Jun 20'}</span>
            <ChevronRight size={16} className="text-[#54514B]" />
          </div>
        </button>
      </div>

      {/* Danger Zone: Account Deletion */}
      <div className="rounded-2xl bg-[rgba(40,16,16,0.45)] border border-[#FF453A]/30 backdrop-blur-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-lg">
        <div className="flex items-start gap-3.5">
          <div className="w-9 h-9 rounded-lg bg-[#FF453A]/15 border border-[#FF453A]/30 flex items-center justify-center text-[#FF453A] shrink-0">
            <AlertTriangle size={16} />
          </div>
          <div className="flex flex-col">
            <span className="text-sm font-semibold text-[#F2EFE8]">Delete Account</span>
            <p className="text-xs text-[#B0ACA3] leading-relaxed mt-0.5">
              Permanently deactivate your account, revoke all sessions, and schedule erasure of your personal profile, keys, and unreferenced files.
            </p>
          </div>
        </div>
        <Button
          variant="danger"
          onClick={() => {
            setDeletePassword('')
            setDeleteConfirmation('')
            setDeleteError('')
            setDeleteAccountOpen(true)
          }}
          className="shrink-0"
        >
          Delete Account
        </Button>
      </div>
    </div>
  )

  // SECTION 2: CHAT SETTINGS (matching photo_6)
  const renderChatSettings = () => (
    <div className="flex-1 overflow-y-auto p-4 md:p-8 flex flex-col gap-6 relative max-w-[800px]">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={() => changeSection('overview')}
          className="md:hidden p-1.5 rounded-lg text-[#827E76] hover:text-[#F2EFE8]"
        >
          <ArrowLeft size={20} />
        </button>
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-[rgba(30,28,26,0.7)] border border-[rgba(200,184,154,0.16)] flex items-center justify-center text-[#DEC9B2]">
            <MessageSquare size={20} />
          </div>
          <div>
            <h2 className="text-xl font-sans font-bold text-[#F2EFE8]">Chat Settings</h2>
            <p className="text-xs text-[#77736B]">Customize your chatting experience</p>
          </div>
        </div>
      </div>

      {/* Card 1: Wallpaper & Background preview */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-lg">
        <div className="flex items-center gap-3.5 min-w-0">
          <div className="w-10 h-10 rounded-xl bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2] shrink-0">
            <ImageIcon size={18} />
          </div>
          <div className="flex flex-col min-w-0">
            <span className="text-sm font-medium text-[#F2EFE8]">Wallpaper & Background</span>
            <p className="text-xs text-[#77736B] leading-relaxed">Set a wallpaper for your chats</p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => changeSection('appearance')}
          className="flex items-center justify-between sm:justify-start gap-3 p-2 rounded-xl border border-[rgba(200,184,154,0.18)] hover:border-[#C8B89A] transition-all bg-[rgba(11,11,10,0.8)] w-full sm:w-auto"
        >
          <div className="flex items-center gap-2.5">
            <div className="w-20 h-11 rounded-lg overflow-hidden border border-[#24221E] shrink-0">
              <img
                src={`/assets/wallpapers/${settings.chatBackground || 'default'}.svg`}
                alt="Wallpaper"
                className="w-full h-full object-cover"
              />
            </div>
            <span className="text-xs text-[#DEC9B2] font-medium sm:hidden">Change Wallpaper</span>
          </div>
          <ChevronRight size={16} className="text-[#54514B] shrink-0 mr-0.5" />
        </button>
      </div>

      {/* Card 2: Message Appearance Live Preview */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-lg">
        <div className="flex items-center gap-3.5">
          <div className="w-10 h-10 rounded-xl bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2]">
            <MessageSquare size={18} />
          </div>
          <div>
            <span className="text-sm font-medium text-[#F2EFE8]">Message Appearance</span>
            <p className="text-xs text-[#77736B]">Customize how your messages look</p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          {/* Mini bubble preview */}
          <div className="p-2.5 rounded-xl bg-[rgba(11,11,10,0.85)] border border-[rgba(200,184,154,0.14)] flex flex-col gap-1.5 w-[200px]">
            <div className="self-start px-2 py-1 rounded-lg bg-[rgba(30,28,26,0.9)] text-[10px] text-[#F2EFE8]">
              Incoming message <span className="text-[9px] text-[#77736B]">11:51 AM</span>
            </div>
            <div className="self-end px-2 py-1 rounded-lg bg-[#DEC9B2] text-[10px] text-[#141311] font-medium flex items-center gap-1 shadow-sm">
              <span>Your message</span>
              <CheckCheck size={11} />
            </div>
          </div>
          <button
            type="button"
            onClick={() => changeSection('appearance')}
            className="p-1 text-[#54514B] hover:text-[#DEC9B2]"
          >
            <ChevronRight size={16} />
          </button>
        </div>
      </div>

      {/* Card 3: Toggles */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl divide-y divide-[#1F1E1B] overflow-hidden shadow-lg">
        <div className="flex items-center justify-between p-4">
          <div className="flex items-center gap-3.5">
            <div className="w-9 h-9 rounded-lg bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2]">
              <Play size={16} />
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Chat Animations</span>
              <span className="text-xs text-[#77736B]">Enable smooth animations in chats</span>
            </div>
          </div>
          <Toggle
            checked={Boolean(settings.chatAnimations ?? true)}
            onChange={(val) => onUpdateSettings({ chatAnimations: val })}
            ariaLabel="Toggle chat animations"
          />
        </div>

        <div className="flex items-center justify-between p-4">
          <div className="flex items-center gap-3.5">
            <div className="w-9 h-9 rounded-lg bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2]">
              <CheckCheck size={16} />
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Read Receipts</span>
              <span className="text-xs text-[#77736B]">Show when you've read messages</span>
            </div>
          </div>
          <Toggle
            checked={Boolean(settings.readReceipts ?? true)}
            onChange={(val) => onUpdateSettings({ readReceipts: val })}
            ariaLabel="Toggle read receipts"
          />
        </div>

        <div className="flex items-center justify-between p-4">
          <div className="flex items-center gap-3.5">
            <div className="w-9 h-9 rounded-lg bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2]">
              <MoreHorizontal size={16} />
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Typing Indicator</span>
              <span className="text-xs text-[#77736B]">Show when you are typing</span>
            </div>
          </div>
          <Toggle
            checked={Boolean(settings.typingIndicator ?? true)}
            onChange={(val) => onUpdateSettings({ typingIndicator: val })}
            ariaLabel="Toggle typing indicator"
          />
        </div>

        <div className="flex items-center justify-between p-4">
          <div className="flex items-center gap-3.5">
            <div className="w-9 h-9 rounded-lg bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2]">
              <span className="text-xs font-mono">🔗</span>
            </div>
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Link Preview</span>
              <span className="text-xs text-[#77736B]">Show rich previews for shared links</span>
            </div>
          </div>
          <Toggle
            checked={Boolean(settings.linkPreview ?? true)}
            onChange={(val) => onUpdateSettings({ linkPreview: val })}
            ariaLabel="Toggle link preview"
          />
        </div>
      </div>
    </div>
  )

  // SECTION 3: PRIVACY & SECURITY (matching photo_7)
  const renderPrivacy = () => (
    <div className="flex-1 overflow-y-auto p-4 md:p-8 flex flex-col gap-6 relative max-w-[800px]">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={() => changeSection('overview')}
          className="md:hidden p-1.5 rounded-lg text-[#827E76] hover:text-[#F2EFE8]"
        >
          <ArrowLeft size={20} />
        </button>
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-[rgba(30,28,26,0.7)] border border-[rgba(200,184,154,0.16)] flex items-center justify-center text-[#DEC9B2]">
            <Shield size={20} />
          </div>
          <div>
            <h2 className="text-xl font-sans font-bold text-[#F2EFE8]">Privacy & Security</h2>
            <p className="text-xs text-[#77736B]">Control your privacy, security, and how you appear on VEZA</p>
          </div>
        </div>
      </div>

      {/* Card 1: Privacy Dropdowns */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col gap-4 shadow-lg">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#C8B89A]">
          <Shield size={14} />
          <span>Privacy</span>
        </div>

        <div className="divide-y divide-[#1F1E1B]">
          <div className="flex items-center justify-between py-3">
            <div className="flex items-center gap-3">
              <Eye size={16} className="text-[#77736B]" />
              <div className="flex flex-col">
                <span className="text-sm font-medium text-[#F2EFE8]">Last Seen</span>
                <span className="text-xs text-[#77736B]">Who can see your last seen time</span>
              </div>
            </div>
            <CustomSelect
              value={settings.lastSeenVisibility || 'everyone'}
              options={[
                { value: 'everyone', label: 'Everyone' },
                { value: 'contacts', label: 'My Contacts' },
                { value: 'nobody', label: 'Nobody' },
              ]}
              onChange={(val) => onUpdateSettings({ lastSeenVisibility: val as PrivacyVisibility })}
              ariaLabel="Last seen visibility"
            />
          </div>

          <div className="flex items-center justify-between py-3">
            <div className="flex items-center gap-3">
              <UserIcon size={16} className="text-[#77736B]" />
              <div className="flex flex-col">
                <span className="text-sm font-medium text-[#F2EFE8]">Profile Photo</span>
                <span className="text-xs text-[#77736B]">Who can see your profile photo</span>
              </div>
            </div>
            <CustomSelect
              value={settings.profilePhotoVisibility || 'everyone'}
              options={[
                { value: 'everyone', label: 'Everyone' },
                { value: 'contacts', label: 'My Contacts' },
                { value: 'nobody', label: 'Nobody' },
              ]}
              onChange={(val) => onUpdateSettings({ profilePhotoVisibility: val as PrivacyVisibility })}
              ariaLabel="Profile photo visibility"
            />
          </div>

          <div className="flex items-center justify-between py-3">
            <div className="flex items-center gap-3">
              <span className="text-sm font-sans font-bold text-[#77736B]">i</span>
              <div className="flex flex-col">
                <span className="text-sm font-medium text-[#F2EFE8]">About / Bio</span>
                <span className="text-xs text-[#77736B]">Who can see your bio</span>
              </div>
            </div>
            <CustomSelect
              value={settings.bioVisibility || 'everyone'}
              options={[
                { value: 'everyone', label: 'Everyone' },
                { value: 'contacts', label: 'My Contacts' },
                { value: 'nobody', label: 'Nobody' },
              ]}
              onChange={(val) => onUpdateSettings({ bioVisibility: val as PrivacyVisibility })}
              ariaLabel="Bio visibility"
            />
          </div>
        </div>
      </div>

      {/* Card 2: Security & Encryption */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col gap-4 shadow-lg">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#C8B89A]">
          <Lock size={14} />
          <span>Security</span>
        </div>

        <div className="divide-y divide-[#1F1E1B]">
          {/* Blocked Users */}
          <button
            type="button"
            onClick={() => {
              loadBlockedUsers()
              setBlockedUsersOpen(true)
            }}
            className="w-full flex items-center justify-between py-3 hover:bg-[rgba(255,255,255,0.03)] rounded-lg text-left transition-colors"
          >
            <div className="flex items-center gap-3">
              <AlertTriangle size={16} className="text-[#77736B]" />
              <div className="flex flex-col">
                <span className="text-sm font-medium text-[#F2EFE8]">Blocked Users</span>
                <span className="text-xs text-[#77736B]">Manage users you've blocked</span>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs text-[#827E76] font-mono">{blockedUsers.length}</span>
              <ChevronRight size={16} className="text-[#54514B]" />
            </div>
          </button>

          {/* Chat Encryption (matching UI/desktop-settings-privacy.png) */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between py-3.5 gap-2.5 sm:gap-4">
            <div className="flex items-start sm:items-center gap-3 min-w-0">
              <KeyRound size={16} className="text-[#77736B]" />
              <div className="flex flex-col min-w-0">
                <span className="text-sm font-medium text-[#F2EFE8]">Chat Encryption</span>
                <span className="text-xs text-[#77736B] leading-relaxed">
                  Client-side E2EE for 1-on-1 text chats (X25519 + XChaCha20-Poly1305 + Ed25519)
                </span>
              </div>
            </div>
            <div className="flex items-center self-start sm:self-auto pl-11 sm:pl-0 shrink-0">
              <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[rgba(52,199,89,0.1)] border border-[rgba(52,199,89,0.25)] text-xs font-medium text-[#34C759] shadow-sm select-none">
                <Lock size={12} className="text-[#34C759]" />
                <span>Always Active (Mandatory)</span>
              </div>
            </div>
          </div>

          {/* Account Recovery Key */}
          <button
            type="button"
            onClick={() => setExportModalOpen(true)}
            className="w-full flex items-center justify-between py-3 hover:bg-[rgba(255,255,255,0.03)] rounded-lg text-left transition-colors"
          >
            <div className="flex items-center gap-3">
              <KeyRound size={16} className="text-[#C8B89A]" />
              <div className="flex flex-col">
                <span className="text-sm font-medium text-[#F2EFE8]">Account Recovery Key</span>
                <span className="text-xs text-[#77736B]">256-bit emergency recovery key to unlock chats if password is reset</span>
              </div>
            </div>
            <ChevronRight size={16} className="text-[#54514B]" />
          </button>

          {/* Passkeys */}
          <div className="flex items-center justify-between py-3">
            <div className="flex items-center gap-3">
              <Shield size={16} className="text-[#77736B]" />
              <div className="flex flex-col">
                <span className="text-sm font-medium text-[#F2EFE8]">Passkeys & Biometrics</span>
                <span className="text-xs text-[#77736B]">Passwordless sign-in with Touch ID, Face ID, or security key</span>
              </div>
            </div>
            <span className="px-2.5 py-1 rounded-full text-[11px] font-medium bg-[rgba(200,184,154,0.08)] text-[#A89F91] border border-[rgba(200,184,154,0.14)]">Coming soon</span>
          </div>
        </div>
      </div>

      {/* Card 3: Active Sessions (matching photo_7) */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col gap-4 shadow-lg">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#C8B89A]">
          <Smartphone size={14} />
          <span>Active Sessions</span>
        </div>

        <button
          type="button"
          onClick={() => {
            loadSessions()
            setSessionsModalOpen(true)
          }}
          className="flex items-center justify-between p-3 rounded-xl bg-[rgba(30,28,26,0.7)] border border-[rgba(200,184,154,0.16)] hover:border-[#C8B89A]/50 transition-all text-left"
        >
          <div className="flex items-center gap-3">
            <Smartphone size={18} className="text-[#DEC9B2]" />
            <div className="flex flex-col">
              <span className="text-sm font-medium text-[#F2EFE8]">Devices</span>
              <span className="text-xs text-[#77736B]">Manage your connected devices</span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="px-2.5 py-1 rounded-lg bg-[rgba(36,33,29,0.9)] border border-[rgba(200,184,154,0.16)] text-xs font-medium text-[#DEC9B2]">
              💻 {sessions.length > 0 ? `${sessions.length} active ${sessions.length === 1 ? 'session' : 'sessions'}` : '1 active session'}
            </span>
            <ChevronRight size={16} className="text-[#54514B]" />
          </div>
        </button>
      </div>
    </div>
  )

  // SECTION 4: DATA & STORAGE (matching photo_8)
  const renderStorage = () => (
    <div className="flex-1 overflow-y-auto p-4 md:p-8 flex flex-col gap-6 relative max-w-[800px]">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={() => changeSection('overview')}
          className="md:hidden p-1.5 rounded-lg text-[#827E76] hover:text-[#F2EFE8]"
        >
          <ArrowLeft size={20} />
        </button>
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-[rgba(30,28,26,0.7)] border border-[rgba(200,184,154,0.16)] flex items-center justify-center text-[#DEC9B2]">
            <HardDrive size={20} />
          </div>
          <div>
            <h2 className="text-xl font-sans font-bold text-[#F2EFE8]">Data & Storage</h2>
            <p className="text-xs text-[#77736B]">Manage your storage, downloads, and data usage</p>
          </div>
        </div>
      </div>

      {/* Card 1: Storage Usage Progress Bar & Categories */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-6 flex flex-col gap-5 shadow-lg">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3.5">
            <div className="w-10 h-10 rounded-xl bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2]">
              <HardDrive size={18} />
            </div>
            <div>
              <span className="text-sm font-medium text-[#F2EFE8]">Storage Usage</span>
              <p className="text-xs text-[#77736B] font-mono">{storageUsage.usedStr} of {storageUsage.quotaStr} used</p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setClearCacheConfirmOpen(true)}
            className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-[rgba(30,28,26,0.8)] border border-[rgba(200,184,154,0.16)] text-xs font-medium text-[#DEC9B2] hover:bg-[rgba(200,184,154,0.2)] transition-colors"
          >
            <FolderOpen size={14} />
            <span>Manage Storage</span>
          </button>
        </div>

        {/* Progress Bar */}
        <div className="flex items-center gap-3">
          <div className="flex-1 h-3 rounded-full bg-[#1F1E1B] overflow-hidden p-0.5">
            <div
              className="h-full rounded-full bg-gradient-to-r from-[#C8B89A] to-[#EAD6B8] transition-all duration-300"
              style={{ width: `${Math.min(100, storageUsage.percentNum)}%` }}
            />
          </div>
          <span className="text-xs font-mono font-medium text-[#DEC9B2] min-w-[44px] text-right">{storageUsage.percentStr}</span>
        </div>

        {/* Category Breakdown */}
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 pt-2 text-xs">
          <div className="flex flex-col">
            <span className="text-[#77736B]">📷 Photos</span>
            <span className="font-mono text-[#F2EFE8] font-medium">{storageCategories.photos}</span>
          </div>
          <div className="flex flex-col">
            <span className="text-[#77736B]">🎬 Videos</span>
            <span className="font-mono text-[#F2EFE8] font-medium">{storageCategories.videos}</span>
          </div>
          <div className="flex flex-col">
            <span className="text-[#77736B]">📄 Documents</span>
            <span className="font-mono text-[#F2EFE8] font-medium">{storageCategories.documents}</span>
          </div>
          <div className="flex flex-col">
            <span className="text-[#77736B]">🎵 Audio</span>
            <span className="font-mono text-[#F2EFE8] font-medium">{storageCategories.audio}</span>
          </div>
          <div className="flex flex-col">
            <span className="text-[#77736B]">••• App & Cache</span>
            <span className="font-mono text-[#F2EFE8] font-medium">{cacheSizeStr}</span>
          </div>
        </div>
      </div>

      {/* Card 2: Auto-Download Media */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col gap-4 shadow-lg">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Download size={18} className="text-[#DEC9B2]" />
            <div>
              <span className="text-sm font-medium text-[#F2EFE8]">Auto-Download Media</span>
              <p className="text-xs text-[#77736B]">Automatically download media in chats</p>
            </div>
          </div>
          <Toggle
            checked={Boolean(settings.autoPlayMedia ?? true)}
            onChange={(val) => onUpdateSettings({ autoPlayMedia: val })}
            ariaLabel="Toggle auto-download"
          />
        </div>

        <div className="divide-y divide-[#1F1E1B] pt-2">
          <div className="flex items-center justify-between py-2.5">
            <span className="text-xs font-medium text-[#F2EFE8]">Photos</span>
            <CustomSelect
              value={settings.autoDownloadPhotos || 'wifi'}
              options={[
                { value: 'always', label: 'Always' },
                { value: 'wifi', label: 'Wi-Fi only' },
                { value: 'never', label: 'Never' },
              ]}
              onChange={(val) => onUpdateSettings({ autoDownloadPhotos: val as AutoDownloadMode })}
              ariaLabel="Auto-download photos"
            />
          </div>

          <div className="flex items-center justify-between py-2.5">
            <span className="text-xs font-medium text-[#F2EFE8]">Videos</span>
            <CustomSelect
              value={settings.autoDownloadVideos || 'wifi'}
              options={[
                { value: 'always', label: 'Always' },
                { value: 'wifi', label: 'Wi-Fi only' },
                { value: 'never', label: 'Never' },
              ]}
              onChange={(val) => onUpdateSettings({ autoDownloadVideos: val as AutoDownloadMode })}
              ariaLabel="Auto-download videos"
            />
          </div>

          <div className="flex items-center justify-between py-2.5">
            <span className="text-xs font-medium text-[#F2EFE8]">Documents</span>
            <CustomSelect
              value={settings.autoDownloadDocuments || 'wifi'}
              options={[
                { value: 'always', label: 'Always' },
                { value: 'wifi', label: 'Wi-Fi only' },
                { value: 'never', label: 'Never' },
              ]}
              onChange={(val) => onUpdateSettings({ autoDownloadDocuments: val as AutoDownloadMode })}
              ariaLabel="Auto-download documents"
            />
          </div>
        </div>
      </div>

      {/* Card 3: Cache size & Clear Cache Button */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 shadow-lg">
        <div className="flex items-center gap-3.5 min-w-0">
          <div className="w-10 h-10 rounded-xl bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2] shrink-0">
            <FolderOpen size={18} />
          </div>
          <div className="flex flex-col min-w-0">
            <span className="text-sm font-medium text-[#F2EFE8]">Cache</span>
            <p className="text-xs text-[#77736B] leading-relaxed">Cached media speeds up the app</p>
          </div>
        </div>

        <div className="flex items-center justify-between sm:justify-end gap-3 w-full sm:w-auto pt-2 sm:pt-0 border-t sm:border-t-0 border-[rgba(200,184,154,0.08)]">
          <div className="flex items-center gap-2">
            <span className="text-xs text-[#77736B] sm:hidden">Stored:</span>
            <span className="text-xs font-mono font-medium text-[#DEC9B2]">{cacheSizeStr}</span>
          </div>
          <button
            type="button"
            onClick={() => setClearCacheConfirmOpen(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[rgba(30,28,26,0.8)] border border-[rgba(200,184,154,0.16)] text-xs font-medium text-[#DEC9B2] hover:bg-[#C77D75]/20 hover:text-[#C77D75] transition-colors shadow-sm"
          >
            <Trash2 size={13} />
            <span>Clear Cache</span>
          </button>
        </div>
      </div>

      {/* Card 4: Network Usage (matching photo_8) */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3.5 shadow-lg">
        <div className="flex items-center gap-3.5 min-w-0">
          <div className="w-10 h-10 rounded-xl bg-[rgba(24,23,22,0.8)] border border-[rgba(200,184,154,0.12)] flex items-center justify-center text-[#DEC9B2] shrink-0">
            <span className="text-base">🌐</span>
          </div>
          <div className="flex flex-col min-w-0">
            <span className="text-sm font-medium text-[#F2EFE8]">Network Usage</span>
            <p className="text-xs text-[#77736B] leading-relaxed">Encrypted tunnel active (TLS 1.3 + E2EE)</p>
          </div>
        </div>

        <div className="flex items-center justify-between sm:justify-end gap-2 pl-[46px] sm:pl-0">
          <span className="text-xs font-mono text-[#DEC9B2]">Active · 0 B unencrypted</span>
          <ChevronRight size={16} className="text-[#54514B] shrink-0" />
        </div>
      </div>
    </div>
  )

  // SECTION 5: APPEARANCE (matching photo_9)
  const renderAppearance = () => (
    <div className="flex-1 overflow-y-auto p-4 md:p-8 flex flex-col gap-6 relative max-w-[800px]">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={() => changeSection('overview')}
          className="md:hidden p-1.5 rounded-lg text-[#827E76] hover:text-[#F2EFE8]"
        >
          <ArrowLeft size={20} />
        </button>
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-[rgba(30,28,26,0.7)] border border-[rgba(200,184,154,0.16)] flex items-center justify-center text-[#DEC9B2]">
            <Palette size={20} />
          </div>
          <div>
            <h2 className="text-xl font-sans font-bold text-[#F2EFE8]">Appearance</h2>
            <p className="text-xs text-[#77736B]">Customize the look and feel of VEZA</p>
          </div>
        </div>
      </div>

      {/* Card 1: Theme Cards (Dark, Light, System) */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col gap-3.5 shadow-lg">
        <div>
          <span className="text-sm font-medium text-[#F2EFE8]">Theme</span>
          <p className="text-xs text-[#77736B]">Choose your preferred theme</p>
        </div>

        <div className="grid grid-cols-3 gap-3">
          <button
            type="button"
            onClick={() => onUpdateSettings({ theme: 'dark' })}
            className={`relative p-3 rounded-xl border flex flex-col items-center gap-2 transition-all ${
              settings.theme === 'dark'
                ? 'border-[#C8B89A] bg-[rgba(30,28,25,0.8)] shadow-md shadow-[#C8B89A]/10'
                : 'border-[rgba(200,184,154,0.14)] bg-[rgba(20,18,15,0.6)] hover:border-[#3D3A35]'
            }`}
          >
            <div className="w-full h-14 rounded-lg bg-[#0B0B0A] border border-[#24221E] overflow-hidden relative flex items-center justify-center">
              <RibbonWave opacity={0.65} />
            </div>
            <span className="text-xs font-medium text-[#F2EFE8]">Dark</span>
            {settings.theme === 'dark' && (
              <span className="absolute top-2 right-2 w-4 h-4 rounded-full bg-[#C8B89A] text-[#141311] flex items-center justify-center">
                <Check size={11} strokeWidth={3} />
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => onUpdateSettings({ theme: 'light' })}
            className={`relative p-3 rounded-xl border flex flex-col items-center gap-2 transition-all ${
              settings.theme === 'light'
                ? 'border-[#C8B89A] bg-[rgba(30,28,25,0.8)] shadow-md shadow-[#C8B89A]/10'
                : 'border-[rgba(200,184,154,0.14)] bg-[rgba(20,18,15,0.6)] hover:border-[#3D3A35]'
            }`}
          >
            <div className="w-full h-14 rounded-lg bg-[#FAF9F7] border border-[#D8D4CC] flex items-center justify-center">
              <span className="text-xs text-[#8F785C] font-sans font-semibold">VEZA</span>
            </div>
            <span className="text-xs font-medium text-[#F2EFE8]">Light</span>
            {settings.theme === 'light' && (
              <span className="absolute top-2 right-2 w-4 h-4 rounded-full bg-[#C8B89A] text-[#141311] flex items-center justify-center">
                <Check size={11} strokeWidth={3} />
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => onUpdateSettings({ theme: 'system' })}
            className={`relative p-3 rounded-xl border flex flex-col items-center gap-2 transition-all ${
              settings.theme === 'system'
                ? 'border-[#C8B89A] bg-[rgba(30,28,25,0.8)] shadow-md shadow-[#C8B89A]/10'
                : 'border-[rgba(200,184,154,0.14)] bg-[rgba(20,18,15,0.6)] hover:border-[#3D3A35]'
            }`}
          >
            <div className="w-full h-14 rounded-lg bg-gradient-to-r from-[#0B0B0A] to-[#FAF9F7] border border-[#24221E] flex items-center justify-center">
              <span className="text-xs font-mono font-bold text-[#DEC9B2]">Auto</span>
            </div>
            <span className="text-xs font-medium text-[#F2EFE8]">System</span>
            {settings.theme === 'system' && (
              <span className="absolute top-2 right-2 w-4 h-4 rounded-full bg-[#C8B89A] text-[#141311] flex items-center justify-center">
                <Check size={11} strokeWidth={3} />
              </span>
            )}
          </button>
        </div>
      </div>

      {/* Card 2: Accent Color Picker (8 circles matching photo_9) */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col gap-3.5 shadow-lg">
        <div>
          <span className="text-sm font-medium text-[#F2EFE8]">Accent Color</span>
          <p className="text-xs text-[#77736B]">Personalize VEZA with your favorite color</p>
        </div>

        <div className="grid grid-cols-4 sm:grid-cols-8 gap-3 sm:gap-3.5 py-1 justify-items-center">
          {accentColors.map((color) => {
            const isSelected = (settings.accentColor || 'champagne') === color.id
            return (
              <button
                key={color.id}
                type="button"
                onClick={() => onUpdateSettings({ accentColor: color.id })}
                className="relative w-9 h-9 sm:w-10 sm:h-10 rounded-full flex items-center justify-center transition-transform hover:scale-110 active:scale-95 shadow-sm"
                style={{ backgroundColor: color.hex }}
                title={color.name}
                aria-label={`Select ${color.name} accent`}
              >
                {isSelected && <Check size={16} className="text-[#141311]" strokeWidth={2.8} />}
              </button>
            )
          })}
        </div>
      </div>

      {/* Card 3: Chat Background Wallpapers (Grid matching photo_9) */}
      <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col gap-3.5 shadow-lg">
        <div>
          <span className="text-sm font-medium text-[#F2EFE8]">Chat Background</span>
          <p className="text-xs text-[#77736B]">Set a background for your chats</p>
        </div>

        <div className="grid grid-cols-3 sm:grid-cols-6 gap-3">
          {wallpapers.map((wp) => {
            const isSelected = (settings.chatBackground || 'default') === wp.id
            return (
              <button
                key={wp.id}
                type="button"
                onClick={() => onUpdateSettings({ chatBackground: wp.id })}
                className={`relative rounded-xl overflow-hidden border transition-all flex flex-col items-center gap-1.5 p-1 ${
                  isSelected
                    ? 'border-[#C8B89A] bg-[rgba(30,28,25,0.8)] shadow-md shadow-[#C8B89A]/15'
                    : 'border-[rgba(200,184,154,0.14)] bg-[rgba(20,18,15,0.6)] hover:border-[#3D3A35]'
                }`}
              >
                <div className="w-full h-14 rounded-lg overflow-hidden border border-[#24221E] relative">
                  <img src={wp.thumb} alt={wp.name} className="w-full h-full object-cover" />
                  {isSelected && (
                    <span className="absolute top-1 right-1 w-4 h-4 rounded-full bg-[#C8B89A] text-[#141311] flex items-center justify-center">
                      <Check size={10} strokeWidth={3} />
                    </span>
                  )}
                </div>
                <span className="text-[10px] font-medium text-[#F2EFE8] truncate w-full text-center">
                  {wp.name}
                </span>
              </button>
            )
          })}
        </div>
      </div>

      {/* Card 4: Message Style, Font Size & Chat Width */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Message Style */}
        <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col gap-3 shadow-lg">
          <div>
            <span className="text-sm font-medium text-[#F2EFE8]">Message Style</span>
            <p className="text-xs text-[#77736B]">Choose how messages look</p>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => onUpdateSettings({ messageStyle: 'rounded' })}
              className={`p-3 rounded-xl border flex flex-col items-center gap-2 transition-all ${
                (settings.messageStyle || 'rounded') === 'rounded'
                  ? 'border-[#C8B89A] bg-[rgba(30,28,25,0.8)] shadow-sm'
                  : 'border-[rgba(200,184,154,0.14)] bg-[rgba(20,18,15,0.6)]'
              }`}
            >
              <div className="w-16 h-7 rounded-full bg-[#DEC9B2] border border-[#C8B89A]" />
              <span className="text-xs font-medium text-[#F2EFE8]">Rounded</span>
            </button>

            <button
              type="button"
              onClick={() => onUpdateSettings({ messageStyle: 'bubble' })}
              className={`p-3 rounded-xl border flex flex-col items-center gap-2 transition-all ${
                settings.messageStyle === 'bubble'
                  ? 'border-[#C8B89A] bg-[rgba(30,28,25,0.8)] shadow-sm'
                  : 'border-[rgba(200,184,154,0.14)] bg-[rgba(20,18,15,0.6)]'
              }`}
            >
              <div className="w-16 h-7 rounded-lg rounded-br-none bg-[#DEC9B2] border border-[#C8B89A]" />
              <span className="text-xs font-medium text-[#F2EFE8]">Bubble</span>
            </button>
          </div>
        </div>

        {/* Font Size & Chat Width */}
        <div className="rounded-2xl bg-[rgba(20,18,15,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-xl p-5 flex flex-col justify-between gap-4 shadow-lg">
          <div>
            <span className="text-sm font-medium text-[#F2EFE8]">Font Size</span>
            <p className="text-xs text-[#77736B]">Adjust text size across the app</p>
            <div className="flex items-center gap-3 mt-3">
              <span className="text-xs text-[#77736B]">A</span>
              <input
                type="range"
                min="1"
                max="3"
                step="1"
                value={settings.fontSize === 'small' ? 1 : settings.fontSize === 'large' ? 3 : 2}
                onChange={(e) => {
                  const val = Number(e.target.value)
                  onUpdateSettings({ fontSize: val === 1 ? 'small' : val === 3 ? 'large' : 'medium' })
                }}
                className="flex-1 accent-[#C8B89A]"
              />
              <span className="text-base text-[#F2EFE8]">A</span>
            </div>
          </div>

          <div>
            <span className="text-sm font-medium text-[#F2EFE8]">Chat Width</span>
            <div className="grid grid-cols-3 gap-2 mt-2">
              {(['compact', 'medium', 'wide'] as ChatWidth[]).map((w) => (
                <button
                  key={w}
                  type="button"
                  onClick={() => onUpdateSettings({ chatWidth: w })}
                  className={`py-1.5 px-2 rounded-lg text-xs font-medium capitalize border transition-all ${
                    (settings.chatWidth || 'medium') === w
                      ? 'bg-[#DEC9B2] text-[#141311] border-[#C8B89A] shadow-sm'
                      : 'bg-[rgba(24,23,22,0.8)] text-[#77736B] border-[rgba(200,184,154,0.12)]'
                  }`}
                >
                  {w}
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  )

  return (
    <div className="settings-container flex-1 flex h-full overflow-hidden bg-transparent select-none">
      {/* Middle Navigation Column (Always on desktop; on mobile shown if overview or md viewport) */}
      <div className={`h-full ${activeSection === 'overview' ? 'flex flex-1' : 'hidden md:flex'}`}>
        {renderNavList()}
      </div>

      {/* Right Detail Column */}
      <div
        className={`h-full flex-1 overflow-hidden ${
          activeSection === 'overview' ? 'hidden md:flex' : 'flex'
        }`}
      >
        {activeSection === 'account' && renderAccount()}
        {activeSection === 'chat' && renderChatSettings()}
        {activeSection === 'privacy' && renderPrivacy()}
        {activeSection === 'storage' && renderStorage()}
        {activeSection === 'appearance' && renderAppearance()}
        {activeSection === 'overview' && (
          <div className="hidden md:flex flex-1 items-center justify-center p-8 text-center text-[#77736B]">
            Select a category from the left to configure settings.
          </div>
        )}
      </div>

      {/* MODAL 1: Edit Profile */}
      <Dialog
        isOpen={editProfileOpen}
        title="Edit Profile"
        onClose={() => !savingProfile && setEditProfileOpen(false)}
      >
        <form onSubmit={handleSaveProfile} className="flex flex-col gap-4">
          <TextField
            label="Display Name"
            value={draftName}
            onChange={(e) => setDraftName(e.target.value)}
            placeholder="Your name"
            required
          />

          <div className="flex flex-col gap-1.5">
            <label className="text-xs font-medium text-[#B0ACA3]">Bio</label>
            <textarea
              value={draftTagline}
              onChange={(e) => setDraftTagline(e.target.value)}
              placeholder="Tell others a little about yourself..."
              rows={3}
              maxLength={160}
              className="w-full px-3.5 py-2.5 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.16)] text-sm text-[#F2EFE8] placeholder-[#54514B] focus:border-[#C8B89A] focus:outline-none"
            />
            <span className="text-[10px] text-[#77736B] self-end">{draftTagline.length}/160</span>
          </div>

          <TextField
            label="Birthday (YYYY-MM-DD)"
            value={draftBirthday}
            onChange={(e) => setDraftBirthday(e.target.value)}
            placeholder="e.g. 1998-06-20"
          />

          <div className="flex justify-end gap-3 mt-4 pt-3 border-t border-[rgba(200,184,154,0.12)]">
            <Button
              type="button"
              variant="secondary"
              onClick={() => setEditProfileOpen(false)}
              disabled={savingProfile}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={savingProfile}>
              {savingProfile ? 'Saving...' : 'Save'}
            </Button>
          </div>
        </form>
      </Dialog>

      {/* MODAL 2: Blocked Users Manager */}
      <Dialog
        isOpen={blockedUsersOpen}
        title="Blocked Users"
        onClose={() => setBlockedUsersOpen(false)}
      >
        <div className="flex flex-col gap-3">
          <p className="text-xs text-[#77736B]">
            Blocked users cannot send you messages or view your presence.
          </p>
          <div className="max-h-[300px] overflow-y-auto space-y-2 mt-2">
            {loadingBlocked ? (
              <div className="py-6 text-center text-xs text-[#77736B]">Loading blocked users...</div>
            ) : blockedUsers.length === 0 ? (
              <div className="py-6 text-center text-xs text-[#77736B]">No blocked users.</div>
            ) : (
              blockedUsers.map((u) => (
                <div
                  key={u.id}
                  className="flex items-center justify-between p-3 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.16)]"
                >
                  <div className="flex flex-col">
                    <span className="text-sm font-medium text-[#F2EFE8]">{u.displayName}</span>
                    <span className="text-xs text-[#77736B]">@{u.username}</span>
                  </div>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => handleUnblock(u.id)}
                  >
                    Unblock
                  </Button>
                </div>
              ))
            )}
          </div>
        </div>
      </Dialog>

      {/* MODAL 3: Active Sessions */}
      <Dialog
        isOpen={sessionsModalOpen}
        title="Active Connected Sessions"
        onClose={() => setSessionsModalOpen(false)}
      >
        <div className="flex flex-col gap-3">
          <p className="text-xs text-[#77736B]">
            Cryptographically signed Bearer sessions currently authorized to access your account.
          </p>
          <div className="max-h-[360px] overflow-y-auto space-y-2.5 mt-2">
            {sessions.map((s) => (
              <div
                key={s.id}
                className="flex items-center justify-between p-3.5 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.16)] gap-3"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <Smartphone size={18} className="text-[#C8B89A] shrink-0" />
                  <div className="flex flex-col min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-sm font-medium text-[#F2EFE8] truncate">
                        {s.deviceName || (s.current ? 'Current Device' : 'Authorized Device')}
                      </span>
                      {s.current ? (
                        <span className="px-1.5 py-0.5 rounded text-[10px] bg-[#34C759]/20 text-[#34C759] font-medium border border-[#34C759]/30">
                          This Device
                        </span>
                      ) : (
                        <span className="px-1.5 py-0.5 rounded text-[10px] bg-[rgba(200,184,154,0.1)] text-[#DEC9B2] font-medium">
                          Active
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-2 text-[11px] text-[#77736B] font-mono mt-0.5 flex-wrap">
                      <span>Connected {new Date(s.createdAt).toLocaleDateString()}</span>
                      {s.ipAddress && <span>· {s.ipAddress}</span>}
                    </div>
                  </div>
                </div>

                {!s.current && (
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={async () => {
                      try {
                        if (profileService.revokeSession) {
                          await profileService.revokeSession(s.id)
                        }
                        setSessions((prev) => prev.filter((item) => item.id !== s.id))
                        onNotice('Session revoked successfully.')
                      } catch {
                        onNotice('Failed to revoke session.')
                      }
                    }}
                    className="shrink-0 text-xs px-2.5 py-1"
                  >
                    Revoke
                  </Button>
                )}
              </div>
            ))}
          </div>
        </div>
      </Dialog>

      {/* MODAL 4: Safety Number / Encryption Verification */}
      <Dialog
        isOpen={securityModalOpen}
        title="End-to-End Encryption"
        onClose={() => setSecurityModalOpen(false)}
      >
        <div className="flex flex-col items-center text-center gap-4 py-2">
          <div className="w-14 h-14 rounded-2xl bg-[#C8B89A]/15 border border-[#C8B89A]/40 flex items-center justify-center text-[#C8B89A]">
            <KeyRound size={28} />
          </div>

          <div className="flex flex-col gap-1">
            <h3 className="text-base font-medium text-[#F2EFE8]">Authenticated Multi-ECDH Active</h3>
            <p className="text-xs text-[#77736B] max-w-sm">
              Direct 1-on-1 text messages are encrypted using X25519 ECDH + XChaCha20-Poly1305 with Ed25519 identity key signatures. Media transfers use authenticated TLS with access-controlled storage.
            </p>
          </div>

          <div className="p-4 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.16)] w-full">
            <span className="text-[10px] text-[#77736B] uppercase font-mono tracking-wider">
              Your Cryptographic Safety Number
            </span>
            <div className="text-lg font-mono font-semibold tracking-widest text-[#DEC9B2] mt-1 select-all">
              {safetyNumber}
            </div>
          </div>
        </div>
      </Dialog>

      {/* MODAL 5: Clear Cache Confirm */}
      <Dialog
        isOpen={clearCacheConfirmOpen}
        title="Clear Cache?"
        onClose={() => setClearCacheConfirmOpen(false)}
      >
        <div className="flex flex-col gap-3">
          <p className="text-sm text-[#F2EFE8]">
            This will remove locally cached media previews and temporary attachments.
          </p>
          <p className="text-xs text-[#8DA88C]">
            ✓ Your credentials, identity keys, sessions, and encrypted messages are protected and will NOT be deleted.
          </p>
          <div className="flex justify-end gap-3 mt-4 pt-3 border-t border-[rgba(200,184,154,0.12)]">
            <Button variant="secondary" onClick={() => setClearCacheConfirmOpen(false)}>
              Cancel
            </Button>
            <Button variant="primary" onClick={handleClearCache}>
              Clear Cache
            </Button>
          </div>
        </div>
      </Dialog>

      {/* MODAL 6: Sign Out Confirm */}
      <Dialog
        isOpen={signOutConfirmOpen}
        title="Sign Out of VEZA?"
        onClose={() => setSignOutConfirmOpen(false)}
      >
        <div className="flex flex-col gap-3">
          <p className="text-sm text-[#F2EFE8]">
            Are you sure you want to sign out? Your session will be revoked and active WebSockets will disconnect immediately.
          </p>
          <div className="flex justify-end gap-3 mt-4 pt-3 border-t border-[rgba(200,184,154,0.12)]">
            <Button variant="secondary" onClick={() => setSignOutConfirmOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              onClick={() => {
                setSignOutConfirmOpen(false)
                onSignOut()
              }}
            >
              Sign out
            </Button>
          </div>
        </div>
      </Dialog>

      {/* MODAL 7: Help & Support */}
      <Dialog
        isOpen={helpModalOpen}
        title="Help & Support"
        onClose={() => setHelpModalOpen(false)}
      >
        <div className="flex flex-col gap-3 text-xs text-[#B0ACA3]">
          <p className="text-sm text-[#F2EFE8] font-medium">VEZA Support Center</p>
          <p>
            VEZA is built for private, calm communication. If you encounter issues with key negotiation, OTP delivery, or media downloads:
          </p>
          <ul className="list-disc pl-4 space-y-1 text-[#827E76]">
            <li>Ensure your browser supports WebCrypto and WebSockets.</li>
            <li>Double-check spam folders for SMTP 6-digit OTP codes.</li>
            <li>Safety numbers can be verified in person for end-to-end assurance.</li>
          </ul>
        </div>
      </Dialog>

      {/* MODAL 8: About VEZA */}
      <Dialog
        isOpen={aboutModalOpen}
        title="About VEZA"
        onClose={() => setAboutModalOpen(false)}
      >
        <div className="flex flex-col items-center text-center gap-3 py-2">
          <div className="w-12 h-12 flex items-center justify-center">
            <img src="/brand/veza-mark.png" alt="VEZA" className="w-10 h-10 object-contain" />
          </div>
          <div className="text-base font-sans font-bold text-[#F2EFE8]">VEZA v1.0.0</div>
          <div className="text-xs text-[#C8B89A] italic">A quieter place to talk.</div>
          <p className="text-xs text-[#77736B] max-w-sm mt-1">
            Engineered with React 18, TypeScript, Go 1.26, PostgreSQL 14+, and X25519/XChaCha20-Poly1305 end-to-end cryptography.
          </p>
          <div className="text-[10px] text-[#54514B] font-mono mt-2">Privacy-first messaging</div>
        </div>
      </Dialog>

      {/* Export Key Backup Modal */}
      <ExportKeyBackupModal
        isOpen={exportModalOpen}
        onClose={() => setExportModalOpen(false)}
      />

      {/* MODAL 9: Delete Account Confirm */}
      <Dialog
        isOpen={deleteAccountOpen}
        title="Delete Your VEZA Account"
        onClose={() => {
          if (!isDeletingAccount) setDeleteAccountOpen(false)
        }}
      >
        <div className="flex flex-col gap-3">
          <div className="rounded-xl bg-[#FF453A]/10 border border-[#FF453A]/30 p-3 text-xs text-[#F2EFE8] space-y-1.5">
            <p className="font-semibold text-[#FF453A]">This action is irreversible.</p>
            <ul className="list-disc pl-4 space-y-1 text-[#B0ACA3]">
              <li>Your profile, email, sessions, cryptographic keys, and personal settings will be erased.</li>
              <li>Unreferenced files and avatars will be queued for cleanup; deletion completes asynchronously in the background.</li>
              <li>Messages you sent to other users remain visible in their conversations as &ldquo;Deleted Account&rdquo;, and shared or forwarded files remain accessible to recipients who still hold valid references.</li>
            </ul>
          </div>

          <TextField
            label="Current Password"
            type="password"
            value={deletePassword}
            onChange={(e) => setDeletePassword(e.target.value)}
            placeholder="Enter your password to verify identity"
            disabled={isDeletingAccount}
          />

          <TextField
            label="Type DELETE to confirm"
            type="text"
            value={deleteConfirmation}
            onChange={(e) => setDeleteConfirmation(e.target.value)}
            placeholder="DELETE"
            disabled={isDeletingAccount}
          />

          {deleteError && (
            <p className="text-xs text-[#FF453A] bg-[#FF453A]/10 border border-[#FF453A]/20 rounded-lg px-3 py-2">
              {deleteError}
            </p>
          )}

          <div className="flex justify-end gap-3 mt-3 pt-3 border-t border-[rgba(200,184,154,0.12)]">
            <Button
              type="button"
              variant="secondary"
              disabled={isDeletingAccount}
              onClick={() => setDeleteAccountOpen(false)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="danger"
              disabled={isDeletingAccount || !deletePassword || deleteConfirmation.trim() !== 'DELETE'}
              onClick={async () => {
                if (isDeletingAccount) return
                setDeleteError('')
                setIsDeletingAccount(true)
                try {
                  await authService.deleteAccount(deletePassword, deleteConfirmation.trim())
                  setDeleteAccountOpen(false)
                  if (onAccountDeleted) {
                    await onAccountDeleted()
                  } else {
                    onSignOut()
                  }
                } catch (err: unknown) {
                  setDeleteError(err instanceof Error ? err.message : 'Failed to delete account.')
                } finally {
                  setIsDeletingAccount(false)
                }
              }}
            >
              {isDeletingAccount ? 'Deleting Account...' : 'Delete My Account'}
            </Button>
          </div>
        </div>
      </Dialog>
    </div>
  )
}

export default SettingsView

