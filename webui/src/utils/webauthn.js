import { t } from '../i18n.js'
// WebAuthn / 通行密钥浏览器端辅助（v4.0）

export function b64urlToBytes(value) {
  const text = String(value || '').replace(/-/g, '+').replace(/_/g, '/')
  const padding = '='.repeat((4 - (text.length % 4)) % 4)
  const binary = atob(text + padding)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

export function bytesToB64url(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value)
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function isWebAuthnAvailable() {
  return typeof window !== 'undefined' && !!window.PublicKeyCredential && !!navigator.credentials
}

export function registrationOptionsToPublicKey(options) {
  return {
    challenge: b64urlToBytes(options.challenge),
    rp: options.rp,
    user: {
      ...options.user,
      id: b64urlToBytes(options.user.id),
    },
    pubKeyCredParams: options.pubKeyCredParams,
    timeout: options.timeout,
    attestation: options.attestation || 'none',
    excludeCredentials: (options.excludeCredentials || []).map(c => ({
      ...c, id: b64urlToBytes(c.id),
    })),
    authenticatorSelection: options.authenticatorSelection,
  }
}

export function assertionOptionsToPublicKey(options) {
  return {
    challenge: b64urlToBytes(options.challenge),
    rpId: options.rpId,
    timeout: options.timeout,
    userVerification: options.userVerification || 'preferred',
    allowCredentials: (options.allowCredentials || []).map(c => ({
      ...c, id: b64urlToBytes(c.id),
    })),
  }
}

export async function createPasskeyCredential(options) {
  const credential = await navigator.credentials.create({
    publicKey: registrationOptionsToPublicKey(options),
  })
  if (!credential) throw new Error(t('msg.noPasskeyCreated'))
  const response = credential.response
  let transports = []
  try { if (response.getTransports) transports = response.getTransports() } catch (e) {}
  return {
    id: bytesToB64url(credential.rawId),
    rawId: bytesToB64url(credential.rawId),
    type: credential.type,
    transports,
    response: {
      clientDataJSON: bytesToB64url(response.clientDataJSON),
      attestationObject: bytesToB64url(response.attestationObject),
    },
  }
}

export async function getPasskeyCredential(options) {
  const credential = await navigator.credentials.get({
    publicKey: assertionOptionsToPublicKey(options),
  })
  if (!credential) throw new Error(t('msg.noPasskeySelected'))
  const response = credential.response
  return {
    id: bytesToB64url(credential.rawId),
    rawId: bytesToB64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bytesToB64url(response.clientDataJSON),
      authenticatorData: bytesToB64url(response.authenticatorData),
      signature: bytesToB64url(response.signature),
      userHandle: response.userHandle ? bytesToB64url(response.userHandle) : null,
    },
  }
}
