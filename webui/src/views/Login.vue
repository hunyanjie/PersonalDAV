<template>
  <div class="login-page">
    <div class="login-bg-pattern" :style="{ '--brand-color': currentBrandColor }"></div>
    <div class="login-card glass">
      <div class="login-header">
        <div class="login-logo">P</div>
        <h1>PersonalDAV</h1>
        <p class="subtitle">{{ $t('login.subtitle') }}</p>
      </div>
      
      <div v-if="error" class="error-box">
        <AlertCircle :size="16" />
        <span>{{ error }}</span>
      </div>

      <template v-if="setupMode">
        <div class="setup-intro">
          <h3>{{ $t('login.setupTitle') }}</h3>
          <p>{{ $t('login.setupDesc') }}</p>
        </div>
        <form @submit.prevent="doSetup" class="login-form">
          <div class="input-group">
            <label>{{ $t('login.setupUsername') }}</label>
            <div class="input-wrapper">
              <User :size="18" class="input-icon" />
              <input v-model="setupUsername" type="text" autocomplete="username" :placeholder="$t('login.setupUsernamePlaceholder')" />
            </div>
          </div>
          <div class="input-group">
            <label>{{ $t('login.setupDisplay') }}</label>
            <div class="input-wrapper">
              <User :size="18" class="input-icon" />
              <input v-model="setupDisplay" type="text" :placeholder="$t('login.setupDisplayPlaceholder')" />
            </div>
          </div>
          <div class="input-group">
            <label>{{ $t('login.setupPassword') }}</label>
            <div class="input-wrapper">
              <Lock :size="18" class="input-icon" />
              <input v-model="setupPassword" type="password" autocomplete="new-password" :placeholder="$t('login.setupPasswordPlaceholder')" />
            </div>
          </div>
          <div class="input-group">
            <label>{{ $t('login.setupConfirm') }}</label>
            <div class="input-wrapper">
              <Lock :size="18" class="input-icon" />
              <input v-model="setupConfirm" type="password" autocomplete="new-password" :placeholder="$t('login.setupConfirmPlaceholder')" />
            </div>
          </div>
          <button type="submit" class="login-btn" :disabled="setupLoading">
            <span v-if="!setupLoading">{{ $t('login.setupSubmit') }}</span>
            <span v-else class="loading-spinner"></span>
          </button>
          <button type="button" class="passkey-btn" :disabled="setupLoading" @click="skipSetup">
            {{ $t('login.setupSkip') }}
          </button>
        </form>
      </template>
      <template v-else>
        <form @submit.prevent="doLogin" class="login-form">
          <div class="input-group">
            <label>{{ $t('login.username') }}</label>
            <div class="input-wrapper">
              <User :size="18" class="input-icon" />
              <input v-model="username" type="text" autocomplete="username" :placeholder="$t('login.usernamePlaceholder')" />
            </div>
          </div>
          <div class="input-group">
            <label>{{ $t('login.password') }}</label>
            <div class="input-wrapper">
              <Lock :size="18" class="input-icon" />
              <input v-model="password" type="password" autocomplete="current-password" :placeholder="$t('login.passwordPlaceholder')" />
            </div>
          </div>
          <div class="input-group">
            <label>{{ $t('login.totp') }}</label>
            <div class="input-wrapper">
              <ShieldCheck :size="18" class="input-icon" />
              <input v-model="totp_code" type="text" inputmode="numeric" autocomplete="one-time-code" :placeholder="$t('login.totpPlaceholder')" />
            </div>
          </div>
          <button type="submit" class="login-btn" :disabled="loading">
            <span v-if="!loading">{{ $t('login.submit') }}</span>
            <span v-else class="loading-spinner"></span>
          </button>
          <button v-if="passkeySupported" type="button" class="passkey-btn" :disabled="loading || passkeyLoading || !username.trim()" @click="doPasskeyLogin">
            <Fingerprint :size="16" />
            <span>{{ passkeyLoading ? $t('login.passkeyWaiting') : $t('login.passkey') }}</span>
          </button>
          <p v-if="passkeySupported && !username.trim()" class="passkey-hint">{{ $t('login.passkeyHint') }}</p>
        </form>
      </template>

      <div class="login-footer">
        <p>{{ $t('login.secure') }}</p>
      </div>
    </div>
  </div>
</template>

<script>
import { Lock, User, ShieldCheck, AlertCircle, Fingerprint } from 'lucide-vue-next'
import api from '../api.js'
import { isWebAuthnAvailable, getPasskeyCredential } from '../utils/webauthn.js'

export default {
  components: { Lock, User, ShieldCheck, AlertCircle, Fingerprint },
  data: () => ({
    username: '', password: '', totp_code: '', loading: false, error: '',
    passkeySupported: isWebAuthnAvailable(), passkeyLoading: false,
    setupMode: false, setupChecked: false, setupUsername: 'admin', setupDisplay: '',
    setupPassword: '', setupConfirm: '', setupLoading: false,
  }),
  computed: {
    currentBrandColor() {
      // Access CSS variables or fallback
      return 'var(--brand)'
    }
  },
  async mounted() {
    await this.checkSetup()
  },
  methods: {
    async checkSetup() {
      try {
        const status = await api.setupStatus()
        this.setupMode = !!(status && status.needs_setup)
      } catch (e) { this.setupMode = false }
      this.setupChecked = true
    },
    async doSetup() {
      this.error = ''
      const username = this.setupUsername.trim()
      if (!username) { this.error = this.$t('msg.usernameRequired'); return }
      if (this.setupPassword !== this.setupConfirm) { this.error = this.$t('msg.passwordMismatch'); return }
      this.setupLoading = true
      try {
        await api.setupAdmin({
          username,
          password: this.setupPassword,
          display_name: this.setupDisplay.trim() || this.$t('role.admin'),
        })
        const res = await api.login(this.setupPassword, this.browserFingerprint(), username, '')
        localStorage.setItem('token', res.token)
        localStorage.setItem('role', res.role || 'admin')
        localStorage.setItem('username', res.username || username)
        this.$router.push(this.$route.query.redirect || '/')
      } catch (e) {
        this.error = (e && e.message) || this.$t('msg.adminCreateFailed')
      } finally { this.setupLoading = false }
    },
    async skipSetup() {
      this.error = ''
      try {
        await api.skipSetup()
        this.setupMode = false
      } catch (e) { this.error = (e && e.message) || this.$t('msg.operationFailed') }
    },
    browserFingerprint() {
      const parts = [
        navigator.userAgent || '',
        navigator.language || '',
        screen.width + 'x' + screen.height,
        screen.colorDepth || '',
        navigator.platform || '',
        new Date().getTimezoneOffset(),
      ]
      let s = parts.join('||')
      let h = 0
      for (let i = 0; i < s.length; i++) {
        h = ((h << 5) - h) + s.charCodeAt(i); h |= 0
      }
      return h.toString(16)
    },
    async doLogin() {
      this.loading = true; this.error = ''
      try {
        const res = await api.login(this.password, this.browserFingerprint(), this.username, this.totp_code)
        localStorage.setItem('token', res.token)
        localStorage.setItem('role', res.role || '')
        localStorage.setItem('username', res.username || this.username.trim() || '')
        this.$router.push(this.$route.query.redirect || '/')
      } catch (e) {
        this.error = e.message || this.$t('msg.loginFailed')
      } finally { this.loading = false }
    },
    async doPasskeyLogin() {
      const name = this.username.trim()
      if (!name) { this.error = this.$t('msg.usernameFirst'); return }
      this.passkeyLoading = true; this.error = ''
      try {
        const options = await api.passkeyLoginOptions(name)
        const credential = await getPasskeyCredential(options)
        const res = await api.verifyPasskeyLogin(name, credential)
        localStorage.setItem('token', res.token)
        localStorage.setItem('role', res.role || '')
        localStorage.setItem('username', res.username || name || '')
        this.$router.push(this.$route.query.redirect || '/')
      } catch (e) {
        this.error = (e && e.message) || this.$t('msg.passkeyLoginFailed')
      } finally { this.passkeyLoading = false }
    },
  },
}
</script>

<style scoped>
.login-page { 
  display: flex; 
  align-items: center; 
  justify-content: center; 
  min-height: 100vh; 
  background: #f0f2f5; 
  position: relative;
  overflow: hidden;
}

.login-bg-pattern {
  position: absolute;
  top: -50%;
  left: -50%;
  width: 200%;
  height: 200%;
  background: radial-gradient(circle at center, var(--brand-color) 0%, transparent 70%);
  opacity: 0.08;
  animation: rotate 60s linear infinite;
  z-index: 0;
}

@keyframes rotate {
  from { transform: rotate(0deg); }
  to { transform: rotate(360deg); }
}

.login-card { 
  background: rgba(255, 255, 255, 0.8); 
  padding: 48px; 
  border-radius: var(--radius-xl); 
  box-shadow: var(--shadow-xl);
  text-align: center; 
  z-index: 10;
  border: 1px solid var(--glass-border);
  transition: width 0.4s cubic-bezier(0.4, 0, 0.2, 1);
  width: clamp(200px, 60vw, 400px);
  margin: 0 auto;
}

.login-header { margin-bottom: 32px; }
.login-logo {
  width: 64px;
  height: 64px;
  background: var(--brand);
  color: white;
  border-radius: var(--radius-lg);
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 32px;
  font-weight: bold;
  margin: 0 auto 20px;
  box-shadow: 0 8px 16px hsla(var(--brand-hue) var(--brand-sat) var(--brand-lit) / 0.2);
}
.login-card h1 { margin: 0 0 8px; font-size: 28px; color: var(--text-primary); letter-spacing: -0.5px; }
.subtitle { color: var(--text-secondary); margin: 0; font-size: 15px; }

.error-box { 
  background: var(--bg-danger); 
  border: 1px solid var(--danger-border); 
  color: var(--danger-text); 
  padding: 12px 16px; 
  border-radius: var(--radius-md); 
  margin-bottom: 24px; 
  font-size: 14px; 
  display: flex;
  align-items: center;
  gap: 8px;
  justify-content: center;
}

.login-form { text-align: left; }
.input-group { margin-bottom: 24px; }
.input-group label { display: block; margin-bottom: 8px; font-size: 13px; font-weight: 600; color: var(--text-secondary); }

.input-wrapper { position: relative; }
.input-icon { position: absolute; left: 12px; top: 50%; transform: translateY(-50%); color: var(--text-tertiary); }
.input-wrapper input { 
  width: 100%; 
  padding: 12px 12px 12px 40px; 
  border: 1px solid var(--border-input); 
  border-radius: var(--radius-md); 
  font-size: 16px; 
  box-sizing: border-box; 
  background: white;
  transition: all .2s;
}
.input-wrapper input:focus {
  border-color: var(--brand);
  outline: none;
  box-shadow: 0 0 0 4px var(--brand-ring);
}

.login-btn { 
  width: 100%; 
  padding: 14px; 
  background: var(--brand); 
  color: var(--text-inverse); 
  border: none; 
  border-radius: var(--radius-md); 
  font-size: 16px; 
  font-weight: 600;
  cursor: pointer; 
  transition: all .2s;
  box-shadow: 0 4px 12px hsla(var(--brand-hue) var(--brand-sat) var(--brand-lit) / 0.2);
}
.login-btn:hover { background: var(--brand-hover); transform: translateY(-1px); box-shadow: 0 6px 16px hsla(var(--brand-hue) var(--brand-sat) var(--brand-lit) / 0.3); }
.login-btn:active { transform: translateY(0); }
.login-btn:disabled { opacity: .6; cursor: not-allowed; }

.setup-intro { margin-bottom: 14px; }
.setup-intro h3 { margin: 0 0 6px; font-size: 15px; color: var(--text-primary); }
.setup-intro p { margin: 0; font-size: 12px; color: var(--text-secondary); line-height: 1.6; }

.passkey-btn {
  width: 100%;
  margin-top: 10px;
  padding: 11px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  background: var(--bg-card);
  color: var(--text-secondary);
  border: 1px solid var(--border-base);
  border-radius: var(--radius-md);
  font-size: 14px;
  cursor: pointer;
  transition: all .2s;
}
.passkey-btn:hover:not(:disabled) { border-color: var(--brand); color: var(--brand); }
.passkey-btn:disabled { opacity: .55; cursor: not-allowed; }
.passkey-hint { margin: 6px 0 0; font-size: 12px; color: var(--text-tertiary); text-align: center; }

.login-footer { margin-top: 32px; color: var(--text-quaternary); font-size: 12px; }

.loading-spinner {
  display: inline-block;
  width: 20px;
  height: 20px;
  border: 2px solid rgba(255,255,255,.3);
  border-radius: 50%;
  border-top-color: white;
  animation: spin 1s ease-in-out infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }

</style>
