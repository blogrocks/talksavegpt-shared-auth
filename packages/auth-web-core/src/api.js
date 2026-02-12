const DEFAULT_API_BASE_URL = '/api'

function normalizeApiBaseUrl(baseUrl) {
  const raw = String(baseUrl || DEFAULT_API_BASE_URL).trim()
  if (!raw) return DEFAULT_API_BASE_URL
  return raw.endsWith('/') ? raw.slice(0, -1) : raw
}

export function createAuthApi(options = {}) {
  const apiBaseUrl = normalizeApiBaseUrl(options.apiBaseUrl)

  async function apiFetch(path, requestOptions = {}) {
    return fetch(`${apiBaseUrl}${path}`, {
      credentials: 'include',
      ...requestOptions
    })
  }

  async function fetchCurrentUser() {
    const response = await apiFetch('/auth/me')
    if (response.status === 401) return null
    if (!response.ok) {
      throw new Error('Failed to fetch user')
    }
    const data = await response.json()
    return data.user || null
  }

  async function loginUser(payload) {
    const response = await apiFetch('/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
    const data = await response.json().catch(() => ({}))
    if (!response.ok) {
      throw new Error(data.error || 'Failed to login')
    }
    return data.user
  }

  async function registerUser(payload) {
    const response = await apiFetch('/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
    const data = await response.json().catch(() => ({}))
    if (!response.ok) {
      throw new Error(data.error || 'Failed to register')
    }
    return data.user
  }

  async function logoutUser() {
    const response = await apiFetch('/auth/logout', { method: 'POST' })
    if (!response.ok) {
      throw new Error('Failed to logout')
    }
  }

  async function fetchPublicAuthConfig() {
    const response = await apiFetch('/config')
    if (!response.ok) {
      throw new Error('Failed to fetch config')
    }
    const data = await response.json()
    return {
      turnstileSiteKey: data.turnstileSiteKey || '',
      googleOAuthEnabled: Boolean(data.googleOAuthEnabled)
    }
  }

  return {
    apiFetch,
    fetchCurrentUser,
    loginUser,
    registerUser,
    logoutUser,
    fetchPublicAuthConfig
  }
}

const defaultApi = createAuthApi()

export const apiFetch = defaultApi.apiFetch
export const fetchCurrentUser = defaultApi.fetchCurrentUser
export const loginUser = defaultApi.loginUser
export const registerUser = defaultApi.registerUser
export const logoutUser = defaultApi.logoutUser
export const fetchPublicAuthConfig = defaultApi.fetchPublicAuthConfig

export function buildProviderLoginUrl(provider, redirectPath) {
  const safeProvider = String(provider || '').trim().toLowerCase()
  const safeRedirect = typeof redirectPath === 'string' && redirectPath.startsWith('/') && !redirectPath.startsWith('//')
    ? redirectPath
    : '/'
  return `/api/auth/${encodeURIComponent(safeProvider)}?redirect=${encodeURIComponent(safeRedirect)}`
}
