import { useEffect, useRef, useState } from 'react'
import { createAuthApi } from '../api.js'
import {
  EMPTY_ERRORS,
  EMPTY_FORM,
  getConfirmError,
  getEmailError,
  getPasswordError,
  mapAuthErrorMessage,
  normalizeEmail
} from '../formLogic.js'

const defaultApi = createAuthApi()

export function useAuthFormController({ mode, onAuthSuccess, api = defaultApi }) {
  const [formError, setFormError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [turnstileSiteKey, setTurnstileSiteKey] = useState('')
  const [googleOAuthEnabled, setGoogleOAuthEnabled] = useState(false)
  const [turnstileToken, setTurnstileToken] = useState('')
  const [formState, setFormState] = useState({
    login: { ...EMPTY_FORM },
    register: { ...EMPTY_FORM }
  })
  const [fieldErrorsByMode, setFieldErrorsByMode] = useState({
    login: { ...EMPTY_ERRORS },
    register: { ...EMPTY_ERRORS }
  })

  const turnstileRef = useRef(null)
  const turnstileWidgetId = useRef(null)

  const formData = formState[mode]
  const fieldErrors = fieldErrorsByMode[mode]

  useEffect(() => {
    let active = true
    async function loadConfig() {
      try {
        const config = await api.fetchPublicAuthConfig()
        if (!active) return
        setTurnstileSiteKey(config.turnstileSiteKey || '')
        setGoogleOAuthEnabled(Boolean(config.googleOAuthEnabled))
      } catch {
        if (!active) return
        setTurnstileSiteKey('')
        setGoogleOAuthEnabled(false)
      }
    }
    loadConfig()
    return () => {
      active = false
    }
  }, [api])

  useEffect(() => {
    setFormError('')
  }, [mode])

  useEffect(() => {
    if (mode !== 'register' || !turnstileSiteKey) {
      setTurnstileToken('')
      if (window.turnstile && turnstileWidgetId.current !== null) {
        window.turnstile.remove(turnstileWidgetId.current)
        turnstileWidgetId.current = null
      }
      return
    }

    let active = true

    function renderWidget() {
      if (!active) return
      if (window.turnstile && turnstileRef.current) {
        if (turnstileWidgetId.current !== null) {
          window.turnstile.remove(turnstileWidgetId.current)
        }
        turnstileWidgetId.current = window.turnstile.render(turnstileRef.current, {
          sitekey: turnstileSiteKey,
          size: 'flexible',
          callback: (token) => setTurnstileToken(token),
          'error-callback': () => setTurnstileToken(''),
          'expired-callback': () => setTurnstileToken('')
        })
      } else {
        setTimeout(renderWidget, 200)
      }
    }

    renderWidget()
    return () => {
      active = false
    }
  }, [mode, turnstileSiteKey])

  function updateFieldErrors(nextErrors) {
    setFieldErrorsByMode((prev) => {
      const current = prev[mode]
      let changed = false
      const next = { ...current }
      Object.entries(nextErrors).forEach(([key, value]) => {
        if (current[key] !== value) {
          next[key] = value
          changed = true
        }
      })
      if (!changed) return prev
      return { ...prev, [mode]: next }
    })
  }

  function updateFieldError(field, value) {
    updateFieldErrors({ [field]: value })
  }

  function handleChange(field) {
    return (event) => {
      const value = event.target.value
      setFormState((prev) => ({
        ...prev,
        [mode]: { ...prev[mode], [field]: value }
      }))

      if (field === 'email' && fieldErrors.email) {
        updateFieldError('email', getEmailError(value))
        return
      }
      if (field === 'password') {
        if (fieldErrors.password) {
          updateFieldError('password', getPasswordError(value, mode))
        }
        if (mode === 'register' && fieldErrors.confirm) {
          updateFieldError('confirm', getConfirmError(formData.confirm, value))
        }
        return
      }
      if (field === 'confirm' && fieldErrors.confirm) {
        updateFieldError('confirm', getConfirmError(value, formData.password))
      }
    }
  }

  function handleBlur(field) {
    return () => {
      if (field === 'email') {
        updateFieldError('email', getEmailError(formData.email))
        return
      }
      if (field === 'password') {
        updateFieldError('password', getPasswordError(formData.password, mode))
        if (mode === 'register' && fieldErrors.confirm) {
          updateFieldError('confirm', getConfirmError(formData.confirm, formData.password))
        }
        return
      }
      if (field === 'confirm' && mode === 'register') {
        updateFieldError('confirm', getConfirmError(formData.confirm, formData.password))
      }
    }
  }

  async function handleSubmit(event) {
    event.preventDefault()
    setFormError('')

    const email = normalizeEmail(formData.email)
    const password = formData.password
    const emailError = getEmailError(email)
    const passwordError = getPasswordError(password, mode)
    const confirmError = mode === 'register'
      ? getConfirmError(formData.confirm, password)
      : ''

    updateFieldErrors({
      email: emailError,
      password: passwordError,
      confirm: confirmError
    })

    if (emailError || passwordError || confirmError) {
      return
    }

    if (mode === 'register' && turnstileSiteKey && !turnstileToken) {
      setFormError('请完成人机校验')
      return
    }

    setSubmitting(true)
    try {
      const payload = { email, password }
      if (mode === 'register') {
        payload.name = formData.name.trim()
        payload.turnstileToken = turnstileToken
      }

      const user = mode === 'login'
        ? await api.loginUser(payload)
        : await api.registerUser(payload)

      onAuthSuccess(user)
    } catch (error) {
      const message = mapAuthErrorMessage(error?.message || '')
      setFormError(message)
      if (window.turnstile && turnstileWidgetId.current !== null) {
        window.turnstile.reset(turnstileWidgetId.current)
      }
      setTurnstileToken('')
    } finally {
      setSubmitting(false)
    }
  }

  return {
    formData,
    fieldErrors,
    formError,
    submitting,
    turnstileSiteKey,
    googleOAuthEnabled,
    turnstileRef,
    handleChange,
    handleBlur,
    handleSubmit
  }
}
