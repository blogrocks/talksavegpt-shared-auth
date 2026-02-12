export {
  apiFetch,
  buildProviderLoginUrl,
  createAuthApi,
  fetchCurrentUser,
  fetchPublicAuthConfig,
  loginUser,
  logoutUser,
  registerUser
} from './api.js'

export {
  EMPTY_ERRORS,
  EMPTY_FORM,
  getConfirmError,
  getEmailError,
  getPasswordError,
  mapAuthErrorMessage,
  normalizeEmail,
  parseRedirectPath
} from './formLogic.js'

export { AuthProvider, useAuth, useAuthFormController } from './react/index.js'
