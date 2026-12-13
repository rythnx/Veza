import React, { useState, useEffect } from 'react'
import {
  Compass,
  Search,
  Users,
  Globe,
  MessageSquare,
  EyeOff,
  Flag,
  Sliders,
  Sparkles,
  RefreshCw,
  X,
} from 'lucide-react'
import { Avatar } from '../../components/ui/Avatar'
import { VerifiedBadge } from '../../components/ui/VerifiedBadge'
import { Button } from '../../components/ui/Button'
import { Dialog } from '../../components/ui/Dialog'
import {
  discoverService,
  type DiscoverPerson,
  type DiscoverGroup,
  type DiscoverPreferences,
} from '../../services/discover/discoverService'
import { messagingService } from '../../services/serviceRegistry'
import { ReportModal } from './ReportModal'

export interface DiscoverViewProps {
  onSelectConversation: (conversationId: string | number) => void
  onNotice?: (msg: string) => void
}

export const DiscoverView: React.FC<DiscoverViewProps> = ({
  onSelectConversation,
  onNotice,
}) => {
  const [category, setCategory] = useState<'all' | 'people' | 'groups'>(() => {
    if (typeof window !== 'undefined') {
      const tab = new URLSearchParams(window.location.search).get('tab')
      if (tab === 'people' || tab === 'groups' || tab === 'all') return tab
    }
    return 'all'
  })
  const [searchQuery, setSearchQuery] = useState('')
  const [people, setPeople] = useState<DiscoverPerson[]>([])
  const [groups, setGroups] = useState<DiscoverGroup[]>([])
  const [loading, setLoading] = useState(true)
  const [searching, setSearching] = useState(false)
  const [refreshing, setRefreshing] = useState(false)

  // Report Modal State
  const [reportTarget, setReportTarget] = useState<{
    targetUserId?: string
    conversationId?: string
    targetName?: string
  } | null>(() => {
    if (typeof window !== 'undefined' && new URLSearchParams(window.location.search).has('report')) {
      return { targetUserId: 'usr-clara-01', targetName: 'Clara Oswald' }
    }
    return null
  })

  // Preferences Modal State
  const [prefsOpen, setPrefsOpen] = useState(() => {
    if (typeof window !== 'undefined') {
      return new URLSearchParams(window.location.search).has('prefs')
    }
    return false
  })
  const [prefs, setPrefs] = useState<DiscoverPreferences>({ is_discoverable: true, interests: [] })
  const [interestsInput, setInterestsInput] = useState('')
  const [savingPrefs, setSavingPrefs] = useState(false)

  const loadDiscoverData = async (isCancelled?: () => boolean) => {
    setLoading(true)
    try {
      const [peopleList, groupsList] = await Promise.all([
        discoverService.getPeople(24, 0),
        discoverService.getGroups(12, 0),
      ])
      if (!isCancelled?.()) {
        setPeople(peopleList)
        setGroups(groupsList)
      }
    } catch (err) {
      console.error('Failed to load discover data:', err)
    } finally {
      if (!isCancelled?.()) {
        setLoading(false)
      }
    }
  }

  useEffect(() => {
    let cancelled = false
    discoverService.getPreferences().then((p) => {
      if (!cancelled && p) {
        setPrefs(p)
        setInterestsInput((p.interests || []).join(', '))
      }
    }).catch(() => {})
    return () => {
      cancelled = true
    }
  }, [])

  // Fetch initial/reset feed or run debounced search
  useEffect(() => {
    let cancelled = false
    if (!searchQuery.trim()) {
      const timer = setTimeout(() => {
        if (!cancelled) {
          loadDiscoverData(() => cancelled)
        }
      }, 0)
      return () => {
        cancelled = true
        clearTimeout(timer)
      }
    }

    const timer = setTimeout(async () => {
      if (!cancelled) setSearching(true)
      try {
        const results = await discoverService.search(searchQuery.trim(), category, 24, 0)
        if (!cancelled) {
          setPeople(results.people)
          setGroups(results.groups)
        }
      } catch (err) {
        console.error('Discover search failed:', err)
      } finally {
        if (!cancelled) setSearching(false)
      }
    }, 280)

    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [searchQuery, category])

  const handleRefresh = async () => {
    setRefreshing(true)
    await loadDiscoverData()
    setRefreshing(false)
    onNotice?.('Discover feed refreshed')
  }

  const handleHidePerson = async (personId: string, name: string) => {
    try {
      await discoverService.hideRecommendation(personId)
      setPeople((prev) => prev.filter((p) => p.id !== personId))
      onNotice?.(`Hidden recommendations for ${name}`)
    } catch (err) {
      console.error('Hide person failed:', err)
    }
  }

  const handleJoinGroup = async (group: DiscoverGroup) => {
    try {
      const conv = await messagingService.joinPublicGroup(group.id)
      onNotice?.(`Joined ${group.title}!`)
      onSelectConversation(conv.id)
    } catch (err: unknown) {
      console.error('Join group failed:', err)
      onNotice?.(err instanceof Error ? err.message : 'Failed to join group')
    }
  }

  const handleStartChat = async (person: DiscoverPerson) => {
    try {
      const conv = await messagingService.getOrCreateConversation(person.id, {
        display_name: person.displayName,
        username: person.username,
        avatar_url: person.avatarUrl,
      })
      onSelectConversation(conv.id)
    } catch (err) {
      console.error('Start chat failed:', err)
      onNotice?.('Could not open conversation')
    }
  }

  const handleSavePreferences = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingPrefs(true)
    try {
      const parsedTags = interestsInput
        .split(/[,;]+/)
        .map((t) => t.trim())
        .filter(Boolean)
      const updated = await discoverService.updatePreferences({
        isDiscoverable: prefs.is_discoverable,
        interests: parsedTags,
      })
      setPrefs(updated)
      setPrefsOpen(false)
      onNotice?.('Discovery preferences saved!')
      loadDiscoverData()
    } catch (err) {
      console.error('Save preferences failed:', err)
    } finally {
      setSavingPrefs(false)
    }
  }

  const showGroups = category === 'all' || category === 'groups'
  const showPeople = category === 'all' || category === 'people'

  return (
    <div className="discover-view w-full h-full overflow-y-auto bg-transparent p-4 sm:p-6 md:p-8 select-none pb-24 md:pb-10">
      <div className="max-w-5xl mx-auto flex flex-col gap-6">
        {/* Top Header Section */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-2">
          <div className="flex items-center gap-3.5">
            <div className="w-11 h-11 rounded-2xl bg-[rgba(200,184,154,0.12)] border border-[rgba(200,184,154,0.25)] flex items-center justify-center text-[#DEC9B2] shrink-0">
              <Compass size={22} strokeWidth={1.8} />
            </div>
            <div className="flex flex-col text-left">
              <h1 className="text-xl sm:text-2xl font-sans font-bold text-[#F5EFEB] tracking-tight">
                Discover & Explore
              </h1>
              <p className="text-xs text-[#8E867E]">
                Find verified peers, public communities, and shared interests across VEZA
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 self-start sm:self-auto">
            <button
              type="button"
              onClick={handleRefresh}
              className={`p-2 rounded-xl bg-[rgba(200,184,154,0.08)] border border-[rgba(200,184,154,0.18)] hover:bg-[rgba(200,184,154,0.14)] text-[#DEC9B2] transition-all ${
                refreshing ? 'animate-spin' : ''
              }`}
              title="Refresh recommendations"
            >
              <RefreshCw size={15} />
            </button>
            <button
              type="button"
              onClick={() => setPrefsOpen(true)}
              className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-[rgba(200,184,154,0.1)] border border-[rgba(200,184,154,0.22)] hover:bg-[rgba(200,184,154,0.18)] text-[#DEC9B2] text-xs font-medium transition-all shadow-sm"
            >
              <Sliders size={14} />
              <span>Preferences</span>
            </button>
          </div>
        </div>

        {/* Search Bar & Instant Category Pills */}
        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search size={16} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-[#827E76]" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search people by name, @username, interest, or community..."
              className="w-full pl-10 pr-9 py-2.5 rounded-2xl bg-[rgba(24,20,17,0.7)] border border-[rgba(200,184,154,0.18)] text-xs text-[#F2EFE8] focus:border-[#C8B89A] focus:outline-none placeholder-[#827E76] shadow-sm"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery('')}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-[#827E76] hover:text-[#F2EFE8]"
              >
                <X size={14} />
              </button>
            )}
          </div>

          <div className="flex items-center gap-1 p-1 rounded-2xl bg-[rgba(20,18,16,0.6)] border border-[rgba(200,184,154,0.14)] shrink-0">
            <button
              type="button"
              onClick={() => setCategory('all')}
              className={`px-3 py-1.5 rounded-xl text-xs font-medium transition-colors ${
                category === 'all'
                  ? 'bg-[#C8B89A]/20 text-[#F2EFE8] border border-[#C8B89A]/30'
                  : 'text-[#827E76] hover:text-[#DEC9B2]'
              }`}
            >
              All
            </button>
            <button
              type="button"
              onClick={() => setCategory('people')}
              className={`px-3 py-1.5 rounded-xl text-xs font-medium transition-colors ${
                category === 'people'
                  ? 'bg-[#C8B89A]/20 text-[#F2EFE8] border border-[#C8B89A]/30'
                  : 'text-[#827E76] hover:text-[#DEC9B2]'
              }`}
            >
              People
            </button>
            <button
              type="button"
              onClick={() => setCategory('groups')}
              className={`px-3 py-1.5 rounded-xl text-xs font-medium transition-colors ${
                category === 'groups'
                  ? 'bg-[#C8B89A]/20 text-[#F2EFE8] border border-[#C8B89A]/30'
                  : 'text-[#827E76] hover:text-[#DEC9B2]'
              }`}
            >
              Communities
            </button>
          </div>
        </div>

        {searching && (
          <div className="text-xs text-[#C8B89A] flex items-center justify-center gap-2 py-4 animate-pulse">
            <Sparkles size={14} />
            <span>Searching discover network...</span>
          </div>
        )}

        {/* SECTION 1: PUBLIC COMMUNITIES */}
        {showGroups && (
          <div className="flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Globe size={16} className="text-[#C8B89A]" />
                <h2 className="text-sm font-semibold text-[#F2EFE8]">
                  Public Communities {groups.length > 0 && `(${groups.length})`}
                </h2>
              </div>
            </div>

            {loading ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                {[1, 2, 3].map((i) => (
                  <div
                    key={i}
                    className="h-32 rounded-2xl bg-[rgba(26,22,18,0.4)] border border-[rgba(200,184,154,0.1)] animate-pulse"
                  />
                ))}
              </div>
            ) : groups.length === 0 ? (
              <div className="p-6 rounded-2xl bg-[rgba(24,20,16,0.5)] border border-[rgba(200,184,154,0.1)] text-xs text-[#827E76] text-center">
                No active public communities found. Use "New Group" to create the first community!
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                {groups.map((group) => (
                  <div
                    key={group.id}
                    className="p-4 rounded-2xl bg-[rgba(26,22,18,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-md flex flex-col justify-between gap-3 hover:border-[#C8B89A]/40 transition-all shadow-sm group"
                  >
                    <div className="flex items-start justify-between gap-2.5">
                      <div className="flex items-center gap-3 min-w-0">
                        <Avatar
                          name={group.title}
                          initials={group.title.slice(0, 2).toUpperCase()}
                          avatarUrl={group.avatarUrl}
                          size="md"
                        />
                        <div className="flex flex-col min-w-0">
                          <h3 className="text-xs font-semibold text-[#F2EFE8] truncate group-hover:text-[#DEC9B2] transition-colors">
                            {group.title}
                          </h3>
                          <span className="text-[11px] text-[#827E76]">
                            {group.memberCount} / {group.memberLimit} members
                          </span>
                        </div>
                      </div>
                      <span className="inline-flex items-center gap-1 text-[10px] font-medium px-2 py-0.5 rounded-full bg-[#8DA88C]/15 border border-[#8DA88C]/30 text-[#8DA88C] shrink-0">
                        <Globe size={10} /> Public
                      </span>
                    </div>

                    {group.description && (
                      <p className="text-[11px] text-[#C4BCB3] line-clamp-2 leading-relaxed">
                        {group.description}
                      </p>
                    )}

                    <div className="flex items-center justify-between pt-2 border-t border-[rgba(200,184,154,0.08)]">
                      <button
                        type="button"
                        onClick={() =>
                          setReportTarget({
                            conversationId: group.id,
                            targetName: `Community "${group.title}"`,
                          })
                        }
                        className="p-1 rounded text-[#827E76] hover:text-amber-300 transition-colors"
                        title="Report community"
                      >
                        <Flag size={13} />
                      </button>

                      <Button
                        variant="primary"
                        onClick={() => handleJoinGroup(group)}
                        className="py-1 px-3 text-xs"
                      >
                        Join Community
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* SECTION 2: DISCOVER PEOPLE */}
        {showPeople && (
          <div className="flex flex-col gap-3 pt-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Users size={16} className="text-[#C8B89A]" />
                <h2 className="text-sm font-semibold text-[#F2EFE8]">
                  People to Connect With {people.length > 0 && `(${people.length})`}
                </h2>
              </div>
            </div>

            {loading ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                {[1, 2, 3, 4, 5, 6].map((i) => (
                  <div
                    key={i}
                    className="h-44 rounded-2xl bg-[rgba(26,22,18,0.4)] border border-[rgba(200,184,154,0.1)] animate-pulse"
                  />
                ))}
              </div>
            ) : people.length === 0 ? (
              <div className="p-8 rounded-2xl bg-[rgba(24,20,16,0.5)] border border-[rgba(200,184,154,0.1)] text-xs text-[#827E76] text-center flex flex-col items-center gap-2">
                <Users size={24} className="text-[#827E76]" />
                <span>No recommended users found matching your criteria.</span>
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3.5">
                {people.map((person) => (
                  <div
                    key={person.id}
                    className="p-4 rounded-2xl bg-[rgba(26,22,18,0.7)] border border-[rgba(200,184,154,0.16)] backdrop-blur-md flex flex-col justify-between gap-3 hover:border-[#C8B89A]/40 transition-all shadow-sm"
                  >
                    <div className="flex flex-col gap-2.5">
                      {/* Top: Avatar, Names, Verified */}
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-3 min-w-0">
                          <Avatar
                            name={person.displayName || person.username}
                            initials={(person.displayName || person.username).slice(0, 2).toUpperCase()}
                            avatarUrl={person.avatarUrl}
                            size="md"
                          />
                          <div className="flex flex-col min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className="text-xs font-semibold text-[#F2EFE8] truncate">
                                {person.displayName || person.username}
                              </span>
                              {person.isVerified && <VerifiedBadge size={13} />}
                            </div>
                            <span className="text-[11px] text-[#827E76] font-mono truncate">
                              @{person.username}
                            </span>
                          </div>
                        </div>

                        {/* Hide & Report Buttons */}
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            onClick={() => handleHidePerson(person.id, person.displayName || person.username)}
                            className="p-1 rounded text-[#827E76] hover:text-[#DEC9B2] transition-colors"
                            title="Hide recommendation"
                          >
                            <EyeOff size={13} />
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              setReportTarget({
                                targetUserId: person.id,
                                targetName: `@${person.username}`,
                              })
                            }
                            className="p-1 rounded text-[#827E76] hover:text-amber-300 transition-colors"
                            title="Report account"
                          >
                            <Flag size={13} />
                          </button>
                        </div>
                      </div>

                      {/* Bio / Tagline */}
                      {person.tagline && (
                        <p className="text-[11px] text-[#C4BCB3] line-clamp-2 leading-relaxed">
                          {person.tagline}
                        </p>
                      )}

                      {/* Match Reason Banner */}
                      {person.matchReason && (
                        <div className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-lg bg-[rgba(200,184,154,0.08)] border border-[rgba(200,184,154,0.14)] text-[10px] text-[#DEC9B2] self-start font-medium">
                          <Sparkles size={11} className="text-[#C8B89A] shrink-0" />
                          <span className="truncate">{person.matchReason}</span>
                        </div>
                      )}

                      {/* Interest Badges */}
                      {person.interests && person.interests.length > 0 && (
                        <div className="flex flex-wrap gap-1 pt-1">
                          {person.interests.slice(0, 3).map((tag) => (
                            <span
                              key={tag}
                              className="text-[10px] px-2 py-0.5 rounded-full bg-[rgba(30,26,22,0.8)] border border-[rgba(200,184,154,0.12)] text-[#A89F91]"
                            >
                              {tag}
                            </span>
                          ))}
                          {person.interests.length > 3 && (
                            <span className="text-[10px] text-[#827E76] self-center">
                              +{person.interests.length - 3}
                            </span>
                          )}
                        </div>
                      )}
                    </div>

                    {/* Action: Send Encrypted Message */}
                    <div className="pt-2 border-t border-[rgba(200,184,154,0.08)] flex justify-end">
                      <Button
                        variant="secondary"
                        onClick={() => handleStartChat(person)}
                        className="w-full justify-center py-1.5 text-xs gap-1.5"
                      >
                        <MessageSquare size={13} />
                        <span>Message</span>
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Report Modal */}
      {reportTarget && (
        <ReportModal
          isOpen={!!reportTarget}
          targetUserId={reportTarget.targetUserId}
          conversationId={reportTarget.conversationId}
          targetName={reportTarget.targetName}
          onClose={() => setReportTarget(null)}
          onNotice={onNotice}
        />
      )}

      {/* Discovery Preferences Modal */}
      {prefsOpen && (
        <Dialog
          isOpen={prefsOpen}
          title="Discovery Preferences"
          onClose={() => setPrefsOpen(false)}
          maxWidth={460}
        >
          <form onSubmit={handleSavePreferences} className="flex flex-col gap-4 py-1">
            <div className="flex flex-col gap-1">
              <h3 className="text-sm font-semibold text-[#F2EFE8]">Privacy & Discovery</h3>
              <p className="text-xs text-[#827E76] leading-relaxed">
                Control whether your profile is suggested to other peers and what interest tags you match on.
              </p>
            </div>

            <label className="flex items-start gap-3 p-3 rounded-xl bg-[rgba(30,26,22,0.6)] border border-[rgba(200,184,154,0.14)] cursor-pointer">
              <input
                type="checkbox"
                checked={prefs.is_discoverable}
                onChange={(e) => setPrefs({ ...prefs, is_discoverable: e.target.checked })}
                className="mt-0.5 rounded border-[rgba(200,184,154,0.2)] bg-[rgba(24,22,19,0.7)] text-[#C8B89A] focus:ring-0"
              />
              <div className="flex flex-col">
                <span className="text-xs font-semibold text-[#F2EFE8]">
                  Appear in Discover & Explore
                </span>
                <span className="text-[11px] text-[#827E76]">
                  When disabled, other users cannot find you in recommendations or public exploration.
                </span>
              </div>
            </label>

            <div className="flex flex-col gap-1">
              <label className="text-xs font-medium text-[#DEC9B2]">
                Your Interest Tags (Comma-separated)
              </label>
              <textarea
                value={interestsInput}
                onChange={(e) => setInterestsInput(e.target.value)}
                placeholder="e.g. Cryptography, Security, Open Source, React, Distributed Systems"
                rows={3}
                className="w-full p-2.5 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.16)] text-xs text-[#F2EFE8] focus:border-[#C8B89A] focus:outline-none resize-none"
              />
              <span className="text-[11px] text-[#827E76]">
                Used purely client-side and server-side to match relevant peers.
              </span>
            </div>

            <div className="flex justify-end gap-2.5 mt-2">
              <Button type="button" variant="secondary" onClick={() => setPrefsOpen(false)} disabled={savingPrefs}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={savingPrefs}>
                {savingPrefs ? 'Saving...' : 'Save Preferences'}
              </Button>
            </div>
          </form>
        </Dialog>
      )}
    </div>
  )
}
