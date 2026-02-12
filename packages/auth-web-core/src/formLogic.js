export const EMPTY_FORM = {
  name: '',
  email: '',
  password: '',
  confirm: ''
}

export const EMPTY_ERRORS = {
  email: '',
  password: '',
  confirm: ''
}

export function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase()
}

export function getEmailError(value) {
  const trimmed = String(value || '').trim()
  if (!trimmed) return '请输入邮箱'
  const isValid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)
  return isValid ? '' : '请输入有效邮箱'
}

export function getPasswordError(value, mode) {
  const text = String(value || '')
  if (!text) return '请输入密码'
  if (mode === 'register' && text.length < 8) return '密码至少 8 位'
  return ''
}

export function getConfirmError(value, password) {
  const text = String(value || '')
  if (!text) return '请再次输入密码'
  return text === String(password || '') ? '' : '两次密码不一致'
}

export function mapAuthErrorMessage(errorCode) {
  if (errorCode === 'invalid_credentials') return '邮箱或密码错误'
  if (errorCode === 'invalid_email') return '邮箱格式不正确'
  if (errorCode === 'invalid_password') return '密码至少 8 位'
  if (errorCode === 'email_exists') return '该邮箱已注册'
  if (errorCode === 'turnstile_missing') return '请完成人机校验'
  if (errorCode === 'turnstile_failed') return '人机校验失败，请重试'
  if (errorCode === 'oauth_not_configured') return 'Google 登录未配置'
  if (errorCode === 'mongodb_disabled') return '当前环境未启用注册登录存储'
  if (errorCode === 'auth_secret_missing') return '服务端认证配置缺失'
  return '请求失败，请稍后重试'
}

export function parseRedirectPath(location) {
  const from = location?.state?.from
  if (from?.pathname) {
    return `${from.pathname}${from.search || ''}`
  }
  const queryRedirect = new URLSearchParams(location?.search || '').get('redirect')
  if (queryRedirect && queryRedirect.startsWith('/') && !queryRedirect.startsWith('//')) {
    return queryRedirect
  }
  return '/'
}
