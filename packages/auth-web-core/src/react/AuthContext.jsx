import { createContext, useContext, useEffect, useMemo, useState } from 'react'
import { createAuthApi } from '../api.js'

const AuthContext = createContext(null)
const defaultApi = createAuthApi()

export function AuthProvider({ children, api = defaultApi }) {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true

    async function loadUser() {
      try {
        const currentUser = await api.fetchCurrentUser()
        if (!active) return
        setUser(currentUser)
      } catch (err) {
        if (!active) return
        setError(err?.message || 'Failed to load user')
      } finally {
        if (active) setLoading(false)
      }
    }

    loadUser()
    return () => {
      active = false
    }
  }, [api])

  async function signOut() {
    await api.logoutUser()
    setUser(null)
  }

  const value = useMemo(() => ({
    user,
    setUser,
    loading,
    error,
    signOut
  }), [user, loading, error])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error('useAuth must be used within AuthProvider')
  }
  return ctx
}
