/**
 * VEZA Service Registry
 *
 * Central dependency injection container.
 * Seamlessly toggles between local mock services and production Go backend adapters.
 * Defaults to production real API (isMockMode = false).
 */

import { MockAuthService, HttpAuthService, type IAuthService } from './auth/authService'
import { MockMessagingService, HttpMessagingService, type IMessagingService } from './messaging/messagingService'
import { MockProfileService, HttpProfileService, type IProfileService } from './profile/profileService'
import { MockSettingsService, HttpSettingsService, type ISettingsService } from './settings/settingsService'
import { MockRealtimeService, WebSocketRealtimeService, type IRealtimeService } from './events/realtimeService'
import { MockUsersService, HttpUsersService, type IUsersService } from './users/usersService'

export const isMockMode =
  !import.meta.env.PROD && (
    import.meta.env.VITE_USE_MOCK_SERVICES === 'true' ||
    (typeof window !== 'undefined' &&
      (localStorage.getItem('veza_mock_mode') === 'true' ||
        new URLSearchParams(window.location.search).has('mock')))
  )

export const authService: IAuthService = isMockMode ? new MockAuthService() : new HttpAuthService()

export const messagingService: IMessagingService = isMockMode
  ? new MockMessagingService()
  : new HttpMessagingService()

export const profileService: IProfileService = isMockMode
  ? new MockProfileService()
  : new HttpProfileService()

export const settingsService: ISettingsService = isMockMode
  ? new MockSettingsService()
  : new HttpSettingsService()

export const realtimeService: IRealtimeService = isMockMode
  ? new MockRealtimeService()
  : new WebSocketRealtimeService()

export const usersService: IUsersService = isMockMode
  ? new MockUsersService()
  : new HttpUsersService()
