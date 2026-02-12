import crypto from 'crypto'
import express from 'express'
import {
  createAccessToken,
  createRefreshToken,
  getRefreshTokenPayload,
  getSessionPayload
} from './session.mjs'

const AUTH_CODE_TTL_MS = 5 * 60 * 1000
const authCodeStore = new Map()

function parseDurationSeconds(value, fallbackSeconds) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return Math.max(1, Math.floor(value))
  }
  if (typeof value !== 'string') return fallbackSeconds
  const match = value.trim().match(/^(\d+)([smhd])?$/i)
  if (!match) return fallbackSeconds
  const amount = Number(match[1])
  const unit = (match[2] || 's').toLowerCase()
  const multipliers = { s: 1, m: 60, h: 3600, d: 86400 }
  return amount * (multipliers[unit] || 1)
}

function sanitizeRedirectPath(redirectPath) {
  if (!redirectPath || typeof redirectPath !== 'string') return '/'
  if (!redirectPath.startsWith('/')) return '/'
  if (redirectPath.startsWith('//')) return '/'
  return redirectPath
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

function cleanupExpiredCodes() {
  const now = Date.now()
  for (const [code, entry] of authCodeStore.entries()) {
    if (entry.expiresAt <= now) authCodeStore.delete(code)
  }
}

function saveAuthCode(entry) {
  cleanupExpiredCodes()
  authCodeStore.set(entry.code, entry)
}

function consumeAuthCode(code, clientId) {
  cleanupExpiredCodes()
  const entry = authCodeStore.get(code)
  if (!entry) return null
  authCodeStore.delete(code)
  if (entry.clientId !== clientId) return null
  if (entry.expiresAt <= Date.now()) return null
  return entry
}

function getAllowedRedirectUris(config) {
  const raw = config.OAUTH_REDIRECT_URIS || ''
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
}

function getOAuthClient(config) {
  if (!config.OAUTH_CLIENT_ID || !config.OAUTH_CLIENT_SECRET) return null
  return {
    clientId: config.OAUTH_CLIENT_ID,
    clientSecret: config.OAUTH_CLIENT_SECRET,
    redirectUris: getAllowedRedirectUris(config)
  }
}

function isRedirectUriAllowed(redirectUri, redirectUris) {
  if (!redirectUri || redirectUris.length === 0) return false
  return redirectUris.includes(redirectUri)
}

function resolveClientCredentials(req, body) {
  const header = req.get('authorization')
  if (header && header.startsWith('Basic ')) {
    const encoded = header.slice(6).trim()
    try {
      const decoded = Buffer.from(encoded, 'base64').toString('utf8')
      const [clientId, clientSecret] = decoded.split(':')
      return { clientId, clientSecret }
    } catch {
      return { clientId: null, clientSecret: null }
    }
  }
  return {
    clientId: body.client_id || null,
    clientSecret: body.client_secret || null
  }
}

function base64UrlEncode(buffer) {
  return buffer
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '')
}

function computeCodeChallenge(verifier, method) {
  if (!verifier) return null
  if (!method || method.toLowerCase() === 'plain') return verifier
  if (method.toLowerCase() === 's256') {
    const hash = crypto.createHash('sha256').update(verifier).digest()
    return base64UrlEncode(hash)
  }
  return null
}

function respondOAuthError(res, redirectUri, state, error, description) {
  if (redirectUri) {
    const url = new URL(redirectUri)
    url.searchParams.set('error', error)
    if (state) url.searchParams.set('state', state)
    if (description) url.searchParams.set('error_description', description)
    return res.redirect(url.toString())
  }
  return res.status(400).json({ error, error_description: description })
}

function buildAuthReturnTo({ responseType, clientId, redirectUri, state, scope, codeChallenge, codeChallengeMethod }) {
  const query = new URLSearchParams()
  query.set('response_type', responseType)
  query.set('client_id', clientId)
  query.set('redirect_uri', redirectUri)
  if (state) query.set('state', state)
  if (scope) query.set('scope', scope)
  if (codeChallenge) {
    query.set('code_challenge', codeChallenge)
    query.set('code_challenge_method', codeChallengeMethod)
  }
  return `/api/oauth/authorize?${query.toString()}`
}

function getUserFromPayload(payload) {
  return {
    id: payload.sub,
    email: payload.email || null,
    name: payload.name || null,
    avatar: payload.avatar || null,
    provider: payload.provider || 'local'
  }
}

export function createOAuthRouter(config, options = {}) {
  const router = express.Router()
  const deps = options.deps || {}
  const strictUserStore = options.strictUserStore === true
  const verifyUserOnToken = options.verifyUserOnToken === undefined
    ? strictUserStore
    : options.verifyUserOnToken === true
  const loginPath = sanitizeRedirectPath(options.loginPath || '/login')

  router.use(express.urlencoded({ extended: false }))

  router.get('/authorize', async (req, res) => {
    if (!config.AUTH_JWT_SECRET) {
      return res.status(500).json({ error: 'auth_secret_missing' })
    }
    if (!enforceStrictStore(res, deps, strictUserStore)) {
      return
    }

    const responseType = String(req.query?.response_type || '')
    const clientId = String(req.query?.client_id || '')
    const redirectUri = String(req.query?.redirect_uri || '')
    const state = req.query?.state ? String(req.query.state) : null
    const scope = req.query?.scope ? String(req.query.scope) : null
    const codeChallenge = req.query?.code_challenge ? String(req.query.code_challenge) : null
    const codeChallengeMethod = req.query?.code_challenge_method
      ? String(req.query.code_challenge_method)
      : 'plain'

    const client = getOAuthClient(config)
    if (!client) {
      return res.status(500).json({ error: 'oauth_not_configured' })
    }
    if (!redirectUri) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'redirect_uri missing' })
    }
    if (!clientId || clientId !== client.clientId) {
      return res.status(400).json({ error: 'invalid_client' })
    }
    if (!isRedirectUriAllowed(redirectUri, client.redirectUris)) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'redirect_uri not allowed' })
    }
    if (codeChallenge && !['plain', 's256'].includes(codeChallengeMethod.toLowerCase())) {
      return respondOAuthError(res, redirectUri, state, 'invalid_request', 'unsupported_code_challenge_method')
    }
    if (!responseType || responseType !== 'code') {
      return respondOAuthError(res, redirectUri, state, 'unsupported_response_type')
    }

    const session = getSessionPayload(req, config)
    if (!session?.sub) {
      const returnTo = buildAuthReturnTo({
        responseType,
        clientId,
        redirectUri,
        state,
        scope,
        codeChallenge,
        codeChallengeMethod
      })
      return res.redirect(`${loginPath}?redirect=${encodeURIComponent(returnTo)}`)
    }

    let user = getUserFromPayload(session)
    if (isUserStoreReady(deps) && typeof deps.getUserById === 'function') {
      const dbUser = await deps.getUserById(session.sub)
      if (!dbUser) {
        const returnTo = buildAuthReturnTo({
          responseType,
          clientId,
          redirectUri,
          state,
          scope,
          codeChallenge,
          codeChallengeMethod
        })
        return res.redirect(`${loginPath}?redirect=${encodeURIComponent(returnTo)}`)
      }
      user = dbUser
    }

    const code = crypto.randomBytes(24).toString('hex')
    saveAuthCode({
      code,
      clientId,
      user,
      userId: user.id,
      redirectUri,
      scope,
      codeChallenge,
      codeChallengeMethod,
      expiresAt: Date.now() + AUTH_CODE_TTL_MS
    })

    const redirectUrl = new URL(redirectUri)
    redirectUrl.searchParams.set('code', code)
    if (state) redirectUrl.searchParams.set('state', state)
    return res.redirect(redirectUrl.toString())
  })

  router.post('/token', async (req, res) => {
    if (!config.AUTH_JWT_SECRET) {
      return res.status(500).json({ error: 'auth_secret_missing' })
    }
    if (!enforceStrictStore(res, deps, strictUserStore)) {
      return
    }

    const body = req.body || {}
    const grantType = body.grant_type
    const { clientId, clientSecret } = resolveClientCredentials(req, body)
    const client = getOAuthClient(config)
    if (!client || client.clientSecret !== clientSecret || clientId !== client.clientId) {
      return res.status(401).json({ error: 'invalid_client' })
    }

    const accessExpiresIn = parseDurationSeconds(config.OAUTH_ACCESS_TOKEN_EXPIRES_IN || '1h', 3600)
    const refreshExpiresIn = parseDurationSeconds(
      config.OAUTH_REFRESH_TOKEN_EXPIRES_IN || '30d',
      30 * 24 * 60 * 60
    )

    if (grantType === 'authorization_code') {
      const code = body.code
      const redirectUri = body.redirect_uri
      if (!code || !redirectUri) {
        return res.status(400).json({ error: 'invalid_request' })
      }

      const record = consumeAuthCode(code, clientId)
      if (!record || record.redirectUri !== redirectUri) {
        return res.status(400).json({ error: 'invalid_grant' })
      }
      if (record.codeChallenge) {
        const verifier = body.code_verifier
        const expected = computeCodeChallenge(verifier, record.codeChallengeMethod)
        if (!expected || expected !== record.codeChallenge) {
          return res.status(400).json({ error: 'invalid_grant' })
        }
      }

      let user = record.user
      if (verifyUserOnToken && isUserStoreReady(deps) && typeof deps.getUserById === 'function') {
        const dbUser = await deps.getUserById(record.userId || record.user?.id)
        if (!dbUser) {
          return res.status(400).json({ error: 'invalid_grant' })
        }
        user = dbUser
      }

      const accessToken = createAccessToken(user, config, { clientId, scope: record.scope })
      const refreshToken = createRefreshToken(user, config, { clientId, scope: record.scope })

      res.set('Cache-Control', 'no-store')
      return res.json({
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: accessExpiresIn,
        refresh_token: refreshToken,
        refresh_token_expires_in: refreshExpiresIn,
        scope: record.scope || ''
      })
    }

    if (grantType === 'refresh_token') {
      const refreshToken = body.refresh_token
      if (!refreshToken) {
        return res.status(400).json({ error: 'invalid_request' })
      }

      const payload = getRefreshTokenPayload(refreshToken, config)
      if (!payload || (payload.clientId && payload.clientId !== clientId)) {
        return res.status(400).json({ error: 'invalid_grant' })
      }

      let user = getUserFromPayload(payload)
      if (verifyUserOnToken && isUserStoreReady(deps) && typeof deps.getUserById === 'function') {
        const dbUser = await deps.getUserById(payload.sub)
        if (!dbUser) {
          return res.status(400).json({ error: 'invalid_grant' })
        }
        user = dbUser
      }

      const accessToken = createAccessToken(user, config, { clientId, scope: payload.scope || null })

      res.set('Cache-Control', 'no-store')
      return res.json({
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: accessExpiresIn,
        refresh_token: refreshToken,
        refresh_token_expires_in: refreshExpiresIn,
        scope: payload.scope || ''
      })
    }

    return res.status(400).json({ error: 'unsupported_grant_type' })
  })

  return router
}
