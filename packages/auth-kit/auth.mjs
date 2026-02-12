import crypto from 'crypto'
import express from 'express'
import {
  clearSessionCookie,
  createSessionToken,
  getSessionPayload,
  setSessionCookie
} from './session.mjs'

function parseCookieHeader(header) {
  if (!header) return {}
  return header.split(';').reduce((acc, part) => {
    const [rawKey, ...rawValue] = part.trim().split('=')
    if (!rawKey) return acc
    acc[rawKey] = decodeURIComponent(rawValue.join('='))
    return acc
  }, {})
}

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase()
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
}

function sanitizeRedirectPath(redirectPath) {
  if (!redirectPath || typeof redirectPath !== 'string') return '/'
  if (!redirectPath.startsWith('/')) return '/'
  if (redirectPath.startsWith('//')) return '/'
  return redirectPath
}

function timingSafeEqual(a, b) {
  const aa = Buffer.from(String(a))
  const bb = Buffer.from(String(b))
  if (aa.length !== bb.length) return false
  return crypto.timingSafeEqual(aa, bb)
}

function getBaseUrl(req) {
  const forwardedProto = req.get('X-Forwarded-Proto')
  const protocol = forwardedProto ? forwardedProto.split(',')[0].trim() : req.protocol
  return `${protocol}://${req.get('host')}`
}

function getFrontendOrigin(req, config) {
  const originHeader = req.get('origin')
  const referer = req.get('referer')
  let refererOrigin = ''
  if (referer) {
    try {
      refererOrigin = new URL(referer).origin
    } catch {
      refererOrigin = ''
    }
  }
  return config.FRONTEND_URL || originHeader || refererOrigin || getBaseUrl(req)
}

function getRedirectUri(configValue, fallbackBase, suffix) {
  if (configValue) return configValue
  return `${fallbackBase}${suffix}`
}

function setOauthCookies(res, provider, state, redirectPath, origin) {
  const options = {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: 10 * 60 * 1000
  }
  res.cookie(`oauth_state_${provider}`, state, options)
  res.cookie(`oauth_redirect_${provider}`, redirectPath, options)
  res.cookie(`oauth_origin_${provider}`, origin, options)
}

function getOauthCookies(req, provider) {
  const cookies = parseCookieHeader(req.headers?.cookie || '')
  return {
    state: cookies[`oauth_state_${provider}`],
    redirectPath: cookies[`oauth_redirect_${provider}`] || '/',
    origin: cookies[`oauth_origin_${provider}`] || ''
  }
}

function clearOauthCookies(res, provider) {
  const options = { path: '/' }
  res.clearCookie(`oauth_state_${provider}`, options)
  res.clearCookie(`oauth_redirect_${provider}`, options)
  res.clearCookie(`oauth_origin_${provider}`, options)
}

function buildRedirectUrl(origin, path, error) {
  const safeOrigin = origin || ''
  const safePath = sanitizeRedirectPath(path)
  const url = new URL(safePath, safeOrigin || 'http://localhost')
  if (!origin) {
    return safePath
  }
  if (error) {
    url.searchParams.set('error', error)
  }
  return url.toString()
}

function getRequestIp(req) {
  const forwarded = req.headers['x-forwarded-for']
  if (typeof forwarded === 'string' && forwarded.length > 0) {
    return forwarded.split(',')[0].trim()
  }
  return req.ip
}

function isUserStoreReady(deps) {
  if (typeof deps.isUserStoreReady === 'function') {
    return Boolean(deps.isUserStoreReady())
  }
  return true
}

function getStoreUnavailableMessage() {
  return {
    error: 'mongodb_disabled',
    message: 'MongoDB is not enabled. Set ENABLE_MONGODB=true in your environment file.'
  }
}

function enforceStrictStore(res, deps, strictUserStore) {
  if (!strictUserStore) return true
  if (isUserStoreReady(deps)) return true
  res.status(503).json(getStoreUnavailableMessage())
  return false
}

async function verifyTurnstileToken(token, req, config) {
  if (!config.TURNSTILE_SECRET_KEY) {
    return { ok: true, skipped: true }
  }
  if (!token) {
    return { ok: false, error: 'turnstile_missing' }
  }

  const params = new URLSearchParams({
    secret: config.TURNSTILE_SECRET_KEY,
    response: token
  })
  const remoteIp = getRequestIp(req)
  if (remoteIp) {
    params.set('remoteip', remoteIp)
  }

  const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: params.toString()
  })
  const data = await response.json()
  if (!response.ok || !data.success) {
    return { ok: false, error: 'turnstile_failed', data }
  }
  return { ok: true }
}

async function exchangeGoogleToken(config, code, redirectUri) {
  const tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: config.OAUTH_GOOGLE_CLIENT_ID,
      client_secret: config.OAUTH_GOOGLE_CLIENT_SECRET,
      redirect_uri: redirectUri,
      grant_type: 'authorization_code'
    }).toString()
  })
  const tokenData = await tokenResponse.json()
  if (!tokenResponse.ok) {
    throw new Error(tokenData.error_description || 'google_token_exchange_failed')
  }
  return tokenData
}

async function fetchGoogleProfile(accessToken) {
  const profileResponse = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
    headers: { Authorization: `Bearer ${accessToken}` }
  })
  const profile = await profileResponse.json()
  if (!profileResponse.ok) {
    throw new Error(profile.error || 'google_profile_failed')
  }
  return profile
}

function createFallbackCredentialVerifier(config) {
  const fallbackUser = {
    id: config.AUTH_USER_ID || 'local-user',
    email: config.AUTH_USER_EMAIL || null,
    name: config.AUTH_USER_NAME || null,
    provider: 'local'
  }

  return (normalizedEmail, password) => {
    const expectedEmail = normalizeEmail(config.AUTH_USER_EMAIL)
    const expectedPassword = String(config.AUTH_USER_PASSWORD || '')
    const plainPassword = String(password || '')
    if (!expectedEmail || !expectedPassword) return null
    if (!timingSafeEqual(normalizedEmail, expectedEmail)) return null
    if (!timingSafeEqual(plainPassword, expectedPassword)) return null
    return fallbackUser
  }
}

export function getPublicAuthConfig(config) {
  return {
    turnstileSiteKey: config.TURNSTILE_SITE_KEY || '',
    googleOAuthEnabled: Boolean(config.OAUTH_GOOGLE_CLIENT_ID && config.OAUTH_GOOGLE_CLIENT_SECRET)
  }
}

export function createAuthRouter(config, options = {}) {
  const router = express.Router()
  const deps = options.deps || {}
  const loginPath = sanitizeRedirectPath(options.loginPath || '/login')
  const minPasswordLength = Number(options.minPasswordLength || 8)
  const strictUserStore = options.strictUserStore === true

  const verifyFallbackCredentials = typeof options.verifyFallbackCredentials === 'function'
    ? options.verifyFallbackCredentials
    : createFallbackCredentialVerifier(config)

  async function verifyLoginCredentials(email, password) {
    const normalizedEmail = normalizeEmail(email)
    const plainPassword = String(password || '')
    if (!normalizedEmail || !plainPassword) return null

    if (isUserStoreReady(deps) && typeof deps.verifyLocalUser === 'function') {
      const user = await deps.verifyLocalUser(normalizedEmail, plainPassword)
      if (user) return user
    }

    if (typeof verifyFallbackCredentials === 'function') {
      return verifyFallbackCredentials(normalizedEmail, plainPassword)
    }
    return null
  }

  router.get('/me', async (req, res) => {
    try {
      const payload = getSessionPayload(req, config)
      if (!payload?.sub) {
        return res.status(401).json({ error: 'unauthorized' })
      }

      if (!enforceStrictStore(res, deps, strictUserStore)) {
        return
      }

      if (isUserStoreReady(deps) && typeof deps.getUserById === 'function') {
        const user = await deps.getUserById(payload.sub)
        if (!user) {
          clearSessionCookie(res, config)
          return res.status(401).json({ error: 'unauthorized' })
        }
        return res.json({ ok: true, user })
      }

      return res.json({
        ok: true,
        user: {
          id: payload.sub,
          email: payload.email || null,
          name: payload.name || null,
          avatar: payload.avatar || null,
          provider: payload.provider || 'local'
        }
      })
    } catch (error) {
      return res.status(500).json({ error: 'auth_failed', message: error.message })
    }
  })

  router.post('/logout', (req, res) => {
    clearSessionCookie(res, config)
    return res.json({ ok: true })
  })

  router.post('/register', async (req, res) => {
    try {
      if (!isUserStoreReady(deps)) {
        return res.status(503).json(getStoreUnavailableMessage())
      }
      if (!config.AUTH_JWT_SECRET) {
        return res.status(500).json({ error: 'auth_secret_missing' })
      }
      if (
        typeof deps.getUserByEmail !== 'function'
        || typeof deps.createLocalUser !== 'function'
      ) {
        return res.status(500).json({ error: 'auth_store_not_configured' })
      }

      const email = normalizeEmail(req.body?.email)
      const password = String(req.body?.password || '')
      const name = String(req.body?.name || '').trim()
      const turnstileToken = String(req.body?.turnstileToken || '')

      if (!email || !isValidEmail(email)) {
        return res.status(400).json({ error: 'invalid_email' })
      }
      if (password.length < minPasswordLength) {
        return res.status(400).json({ error: 'invalid_password' })
      }

      const turnstileResult = await verifyTurnstileToken(turnstileToken, req, config)
      if (!turnstileResult.ok) {
        return res.status(400).json({ error: turnstileResult.error })
      }

      const existing = await deps.getUserByEmail(email)
      if (existing) {
        return res.status(409).json({ error: 'email_exists' })
      }

      const user = await deps.createLocalUser({
        email,
        password,
        name: name || null
      })
      const sessionToken = createSessionToken(user, config)
      setSessionCookie(res, config, sessionToken)
      return res.json({ ok: true, user })
    } catch (error) {
      return res.status(500).json({ error: 'register_failed', message: error.message })
    }
  })

  router.post('/login', async (req, res) => {
    try {
      if (!enforceStrictStore(res, deps, strictUserStore)) {
        return
      }
      if (!config.AUTH_JWT_SECRET) {
        return res.status(500).json({ error: 'auth_secret_missing' })
      }

      const email = normalizeEmail(req.body?.email)
      const password = String(req.body?.password || '')
      if (!email || !isValidEmail(email) || !password) {
        return res.status(400).json({ error: 'invalid_credentials' })
      }

      const user = await verifyLoginCredentials(email, password)
      if (!user) {
        return res.status(401).json({ error: 'invalid_credentials' })
      }

      const sessionToken = createSessionToken(user, config)
      setSessionCookie(res, config, sessionToken)
      return res.json({ ok: true, user })
    } catch (error) {
      return res.status(500).json({ error: 'login_failed', message: error.message })
    }
  })

  router.get('/google', (req, res) => {
    if (!config.OAUTH_GOOGLE_CLIENT_ID || !config.OAUTH_GOOGLE_CLIENT_SECRET) {
      return res.status(500).json({ error: 'oauth_not_configured' })
    }
    if (!config.AUTH_JWT_SECRET) {
      return res.status(500).json({ error: 'auth_secret_missing' })
    }
    if (!isUserStoreReady(deps)) {
      return res.status(503).json(getStoreUnavailableMessage())
    }

    const state = crypto.randomBytes(16).toString('hex')
    const redirectPath = sanitizeRedirectPath(req.query?.redirect)
    const origin = getFrontendOrigin(req, config)
    setOauthCookies(res, 'google', state, redirectPath, origin)

    const baseUrl = getBaseUrl(req)
    const redirectUri = getRedirectUri(
      config.OAUTH_GOOGLE_REDIRECT_URI,
      baseUrl,
      '/api/auth/google/callback'
    )

    const authUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth')
    authUrl.searchParams.set('client_id', config.OAUTH_GOOGLE_CLIENT_ID)
    authUrl.searchParams.set('redirect_uri', redirectUri)
    authUrl.searchParams.set('response_type', 'code')
    authUrl.searchParams.set('scope', 'openid email profile')
    authUrl.searchParams.set('state', state)
    authUrl.searchParams.set('prompt', 'select_account')
    return res.redirect(authUrl.toString())
  })

  router.get('/google/callback', async (req, res) => {
    const { code, state, error } = req.query || {}
    const cookies = getOauthCookies(req, 'google')
    const redirectUri = getRedirectUri(
      config.OAUTH_GOOGLE_REDIRECT_URI,
      getBaseUrl(req),
      '/api/auth/google/callback'
    )

    clearOauthCookies(res, 'google')

    if (error || !code || !state || state !== cookies.state) {
      const failUrl = buildRedirectUrl(cookies.origin, loginPath, 'google')
      return res.redirect(failUrl)
    }

    if (!isUserStoreReady(deps)) {
      return res.status(503).json(getStoreUnavailableMessage())
    }
    if (typeof deps.findOrCreateOAuthUser !== 'function') {
      return res.status(500).json({ error: 'auth_store_not_configured' })
    }

    try {
      const tokenData = await exchangeGoogleToken(config, code, redirectUri)
      const profile = await fetchGoogleProfile(tokenData.access_token)
      const user = await deps.findOrCreateOAuthUser({
        provider: 'google',
        providerUserId: profile.sub,
        email: profile.email,
        name: profile.name,
        avatar: profile.picture
      })

      const sessionToken = createSessionToken(user, config)
      setSessionCookie(res, config, sessionToken)

      const redirectUrl = buildRedirectUrl(cookies.origin, cookies.redirectPath)
      return res.redirect(redirectUrl)
    } catch {
      const failUrl = buildRedirectUrl(cookies.origin, loginPath, 'google')
      return res.redirect(failUrl)
    }
  })

  return router
}
