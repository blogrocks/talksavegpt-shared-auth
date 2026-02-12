import jwt from 'jsonwebtoken'

const DEFAULT_COOKIE_NAME = 'talksavegpt_session'
const DEFAULT_MAX_AGE_DAYS = 30

function parseCookieHeader(header) {
  if (!header) return {}
  return header.split(';').reduce((acc, part) => {
    const [rawKey, ...rawValue] = part.trim().split('=')
    if (!rawKey) return acc
    acc[rawKey] = decodeURIComponent(rawValue.join('='))
    return acc
  }, {})
}

function getCookieName(config) {
  return config.AUTH_COOKIE_NAME || DEFAULT_COOKIE_NAME
}

function getBearerToken(req) {
  const header = req.get?.('Authorization') || req.headers?.authorization
  if (!header || typeof header !== 'string') return null
  const [scheme, token] = header.trim().split(/\s+/)
  if (!scheme || scheme.toLowerCase() !== 'bearer') return null
  return token || null
}

function buildUserPayload(user) {
  return {
    sub: user.id,
    email: user.email || null,
    name: user.name || null,
    avatar: user.avatar || null,
    provider: user.provider || 'local'
  }
}

export function getSessionPayload(req, config) {
  const secret = config.AUTH_JWT_SECRET
  if (!secret) return null
  const cookies = parseCookieHeader(req.headers?.cookie || '')
  const token = cookies[getCookieName(config)]
  if (!token) return null
  try {
    const payload = jwt.verify(token, secret)
    if (payload?.tokenUse && payload.tokenUse !== 'session') return null
    return payload
  } catch {
    return null
  }
}

export function getAccessTokenPayload(req, config) {
  const secret = config.AUTH_JWT_SECRET
  if (!secret) return null
  const token = getBearerToken(req)
  if (!token) return null
  try {
    const payload = jwt.verify(token, secret)
    if (payload?.tokenUse !== 'access') return null
    return payload
  } catch {
    return null
  }
}

export function getRefreshTokenPayload(token, config) {
  const secret = config.AUTH_JWT_SECRET
  if (!secret || !token) return null
  try {
    const payload = jwt.verify(token, secret)
    if (payload?.tokenUse !== 'refresh') return null
    return payload
  } catch {
    return null
  }
}

export function attachUser(config) {
  return (req, res, next) => {
    const payload = getSessionPayload(req, config) || getAccessTokenPayload(req, config)
    if (payload?.sub) {
      req.user = {
        id: payload.sub,
        email: payload.email || null,
        name: payload.name || null,
        avatar: payload.avatar || null,
        provider: payload.provider || 'local'
      }
    }
    next()
  }
}

export function requireUser(config) {
  return (req, res, next) => {
    const payload = getSessionPayload(req, config) || getAccessTokenPayload(req, config)
    if (!payload?.sub) {
      return res.status(401).json({ error: 'unauthorized' })
    }
    req.user = {
      id: payload.sub,
      email: payload.email || null,
      name: payload.name || null,
      avatar: payload.avatar || null,
      provider: payload.provider || 'local'
    }
    return next()
  }
}

export function createSessionToken(user, config) {
  if (!config.AUTH_JWT_SECRET) {
    throw new Error('AUTH_JWT_SECRET is not configured')
  }
  const payload = {
    ...buildUserPayload(user),
    tokenUse: 'session'
  }
  return jwt.sign(payload, config.AUTH_JWT_SECRET, {
    expiresIn: config.AUTH_JWT_EXPIRES_IN || '30d'
  })
}

export function createAccessToken(user, config, options = {}) {
  if (!config.AUTH_JWT_SECRET) {
    throw new Error('AUTH_JWT_SECRET is not configured')
  }
  const payload = {
    ...buildUserPayload(user),
    tokenUse: 'access',
    clientId: options.clientId || null,
    scope: options.scope || null
  }
  return jwt.sign(payload, config.AUTH_JWT_SECRET, {
    expiresIn: config.OAUTH_ACCESS_TOKEN_EXPIRES_IN || '1h'
  })
}

export function createRefreshToken(user, config, options = {}) {
  if (!config.AUTH_JWT_SECRET) {
    throw new Error('AUTH_JWT_SECRET is not configured')
  }
  const payload = {
    ...buildUserPayload(user),
    tokenUse: 'refresh',
    clientId: options.clientId || null,
    scope: options.scope || null
  }
  return jwt.sign(payload, config.AUTH_JWT_SECRET, {
    expiresIn: config.OAUTH_REFRESH_TOKEN_EXPIRES_IN || '30d'
  })
}

export function setSessionCookie(res, config, token) {
  const maxAgeDays = Number(config.AUTH_COOKIE_MAX_AGE_DAYS || DEFAULT_MAX_AGE_DAYS)
  const maxAgeMs = Number.isFinite(maxAgeDays) ? maxAgeDays * 24 * 60 * 60 * 1000 : undefined
  const secure = typeof config.AUTH_COOKIE_SECURE === 'boolean'
    ? config.AUTH_COOKIE_SECURE
    : process.env.NODE_ENV === 'production'

  res.cookie(getCookieName(config), token, {
    httpOnly: true,
    sameSite: 'lax',
    secure,
    maxAge: maxAgeMs,
    path: '/'
  })
}

export function clearSessionCookie(res, config) {
  res.clearCookie(getCookieName(config), { path: '/' })
}
