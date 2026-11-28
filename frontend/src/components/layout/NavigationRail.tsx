import React from 'react'
import { MessageCircle, Shield, Settings as SettingsIcon, User, Users, MoreVertical, Compass } from 'lucide-react'
import { BrandMark } from '../ui/BrandMark'

export type NavRoute = 'chats' | 'discover' | 'trust' | 'settings' | 'profile' | 'contacts'

export interface NavigationRailProps {
  route: NavRoute
  unreadTotal?: number
  onRouteChange: (next: NavRoute) => void
  onOpenContacts?: () => void
  style?: React.CSSProperties
}

export const NavigationRail: React.FC<NavigationRailProps> = ({
  route,
  unreadTotal = 0,
  onRouteChange,
  onOpenContacts,
  style,
}) => {
  return (
    <aside
      className="navigation-rail desktop-sidebar hidden md:flex flex-col justify-between w-[240px] min-w-[240px] h-full bg-[rgba(18,13,18,0.85)] backdrop-blur-2xl border-r border-[rgba(200,184,154,0.14)] p-4 select-none shrink-0"
      aria-label="Main navigation"
      style={style}
    >
      <div className="flex flex-col gap-6">
        {/* Top Logo and options */}
        <div className="px-2 py-1 flex items-center justify-between">
          <BrandMark size={22} showWordmark={true} />
          <button
            type="button"
            className="p-1.5 rounded-xl text-[#8E867E] hover:text-[#F5EFEB] hover:bg-[rgba(200,184,154,0.08)] transition-colors"
            title="Settings & Options"
            aria-label="Settings & Options"
            onClick={() => onRouteChange('settings')}
          >
            <MoreVertical size={17} />
          </button>
        </div>

        {/* Primary Nav Links in Original Official Order: Profile, Chats, Contacts, Trust Center, Settings */}
        <nav className="flex flex-col gap-1.5" aria-label="Primary sections">
          {/* 1. Profile */}
          <button
            type="button"
            className={`nav-rail-item flex items-center gap-3 px-3.5 py-2.5 rounded-2xl text-sm font-medium transition-all ${
              route === 'profile'
                ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.28)] shadow-sm'
                : 'text-[#C4BCB3] hover:text-[#F5EFEB] hover:bg-[rgba(200,184,154,0.08)]'
            }`}
            onClick={() => onRouteChange('profile')}
            aria-current={route === 'profile' ? 'page' : undefined}
          >
            <User size={19} className={route === 'profile' ? 'text-[#DEC9B2]' : 'text-[#8E867E]'} />
            <span>Profile</span>
          </button>

          {/* 2. Chats */}
          <button
            type="button"
            className={`nav-rail-item flex items-center justify-between px-3.5 py-2.5 rounded-2xl text-sm font-medium transition-all ${
              route === 'chats'
                ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.28)] shadow-sm'
                : 'text-[#C4BCB3] hover:text-[#F5EFEB] hover:bg-[rgba(200,184,154,0.08)]'
            }`}
            onClick={() => onRouteChange('chats')}
            aria-current={route === 'chats' ? 'page' : undefined}
          >
            <div className="flex items-center gap-3">
              <MessageCircle size={19} className={route === 'chats' ? 'text-[#DEC9B2]' : 'text-[#8E867E]'} />
              <span>Chats</span>
            </div>
            {unreadTotal > 0 && (
              <span className="inline-flex items-center justify-center min-w-[18px] h-[18px] px-1.5 rounded-full bg-[#EAD8C3] text-[#14110E] text-[10px] font-bold">
                {unreadTotal}
              </span>
            )}
          </button>

          {/* Discover & Explore */}
          <button
            type="button"
            className={`nav-rail-item flex items-center gap-3 px-3.5 py-2.5 rounded-2xl text-sm font-medium transition-all ${
              route === 'discover'
                ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.28)] shadow-sm'
                : 'text-[#C4BCB3] hover:text-[#F5EFEB] hover:bg-[rgba(200,184,154,0.08)]'
            }`}
            onClick={() => onRouteChange('discover')}
            aria-current={route === 'discover' ? 'page' : undefined}
          >
            <Compass size={19} className={route === 'discover' ? 'text-[#DEC9B2]' : 'text-[#8E867E]'} />
            <span>Discover</span>
          </button>

          {/* 3. Contacts */}
          <button
            type="button"
            className={`nav-rail-item flex items-center gap-3 px-3.5 py-2.5 rounded-2xl text-sm font-medium transition-all ${
              route === 'contacts'
                ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.28)] shadow-sm'
                : 'text-[#C4BCB3] hover:text-[#F5EFEB] hover:bg-[rgba(200,184,154,0.08)]'
            }`}
            onClick={() => {
              if (onOpenContacts) onOpenContacts()
              else onRouteChange('chats')
            }}
            aria-current={route === 'contacts' ? 'page' : undefined}
          >
            <Users size={19} className={route === 'contacts' ? 'text-[#DEC9B2]' : 'text-[#8E867E]'} />
            <span>Contacts</span>
          </button>

          {/* 4. Trust Center */}
          <button
            type="button"
            className={`nav-rail-item flex items-center gap-3 px-3.5 py-2.5 rounded-2xl text-sm font-medium transition-all ${
              route === 'trust'
                ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.28)] shadow-sm'
                : 'text-[#C4BCB3] hover:text-[#F5EFEB] hover:bg-[rgba(200,184,154,0.08)]'
            }`}
            onClick={() => onRouteChange('trust')}
            aria-current={route === 'trust' ? 'page' : undefined}
          >
            <Shield size={19} className={route === 'trust' ? 'text-[#DEC9B2]' : 'text-[#8E867E]'} />
            <span>Trust Center</span>
          </button>

          {/* 5. Settings */}
          <button
            type="button"
            className={`nav-rail-item flex items-center gap-3 px-3.5 py-2.5 rounded-2xl text-sm font-medium transition-all ${
              route === 'settings'
                ? 'bg-[rgba(200,184,154,0.14)] text-[#F5EFEB] border border-[rgba(200,184,154,0.28)] shadow-sm'
                : 'text-[#C4BCB3] hover:text-[#F5EFEB] hover:bg-[rgba(200,184,154,0.08)]'
            }`}
            onClick={() => onRouteChange('settings')}
            aria-current={route === 'settings' ? 'page' : undefined}
          >
            <SettingsIcon size={19} className={route === 'settings' ? 'text-[#DEC9B2]' : 'text-[#8E867E]'} />
            <span>Settings</span>
          </button>
        </nav>
      </div>

      {/* Footer Branding Matching Screenshots */}
      <div className="px-3 py-3 border-t border-[rgba(200,184,154,0.08)] text-center flex flex-col items-center">
        <div className="text-[12px] font-bold tracking-[0.24em] text-[#C8B89A] font-sans">VEZA</div>
        <div className="text-[10px] text-[#8E867E] tracking-wide mt-0.5">Private · Fast · Premium</div>
      </div>
    </aside>
  )
}
