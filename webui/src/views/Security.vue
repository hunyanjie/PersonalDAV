<template>
  <div class="security-page">
    <div class="security-card glass">
      <div class="head">
        <div>
          <h3><ShieldCheck :size="20" /> {{ $t('security.title') }}</h3>
          <p class="subtitle">{{ $t('security.subtitle') }}</p>
        </div>
        <span class="status" :class="{ on: status.enabled }">{{ status.enabled ? $t('security.enabled') : $t('security.disabled') }}</span>
      </div>

      <div v-if="error" class="error"><AlertCircle :size="15" /> {{ error }}</div>

      <div v-if="!status.enabled" class="section">
        <div class="step">
          <b>{{ $t('security.step1') }}</b>
          <p>{{ $t('security.step1Desc') }}</p>
          <button class="btn-primary" @click="setup" :disabled="loading">
            <KeyRound :size="15" /> {{ setupData ? $t('security.regenerate') : $t('security.generate') }}
          </button>
        </div>
        <div v-if="setupData" class="step">
          <b>{{ $t('security.step2') }}</b>
          <div v-if="setupData.qr_data_url" class="qr-wrap">
            <img :src="setupData.qr_data_url" alt="2FA QR" class="qr-img" />
            <p class="qr-tip">{{ $t('security.qrTip') }}</p>
          </div>
          <div class="secret-box">
            <div><span>{{ $t('security.account') }}</span><code>{{ setupData.account }}</code></div>
            <div><span>{{ $t('security.secret') }}</span><code>{{ setupData.secret }}</code></div>
            <button class="btn-ghost" @click="copySecret"><Copy :size="14" /> {{ $t('security.copySecret') }}</button>
          </div>
          <p class="uri">{{ $t('security.manualHint') }} {{ setupData.uri }}</p>
        </div>
        <div v-if="setupData" class="step">
          <b>{{ $t('security.step3') }}</b>
          <div class="inline">
            <input v-model.trim="code" inputmode="numeric" maxlength="6" :placeholder="$t('security.codePlaceholder')" @keyup.enter="enable" />
            <button class="btn-primary" @click="enable" :disabled="loading || !code">{{ $t('security.enable') }}</button>
          </div>
        </div>
      </div>

      <div v-else class="section">
        <div class="info"><b>{{ $t('security.enabledInfo') }}</b> {{ $t('security.enabledInfo2') }}</div>
        <div v-if="recoveryCodes.length" class="recovery">
          <b>{{ $t('security.recoveryTitle') }}</b>
          <div class="codes"><code v-for="c in recoveryCodes" :key="c">{{ c }}</code></div>
          <button class="btn-ghost" @click="copyRecovery"><Copy :size="14" /> {{ $t('security.copyRecovery') }}</button>
        </div>
        <div class="step">
          <b>{{ $t('security.disableTitle') }}</b>
          <div class="inline">
            <input v-model="password" type="password" :placeholder="$t('security.currentPassword')" autocomplete="current-password" />
            <button class="btn-danger" @click="disable" :disabled="loading || !password">{{ $t('security.disable') }}</button>
          </div>
        </div>
      </div>

      <div v-if="!me.single_user" class="passkey-section">
        <div class="passkey-head">
          <div>
            <h4><KeyRound :size="18" /> {{ $t('security.changePwTitle') }}</h4>
            <p class="subtitle">{{ $t('security.currentAccount') }}{{ me.username }}</p>
          </div>
        </div>
        <div class="pw-form">
          <input v-model="oldPassword" type="password" :placeholder="$t('security.currentPassword')" autocomplete="current-password" />
          <input v-model="newPassword" type="password" :placeholder="$t('security.newPasswordPlaceholder')" autocomplete="new-password" />
          <input v-model="confirmPassword" type="password" :placeholder="$t('security.confirmPasswordPlaceholder')" autocomplete="new-password" />
          <button class="btn-primary" @click="changeOwnPassword" :disabled="passwordBusy || !oldPassword || !newPassword">
            <KeyRound :size="15" /> {{ passwordBusy ? $t('security.save') : $t('security.changePw') }}
          </button>
        </div>
        <p v-if="passwordError" class="error"><AlertCircle :size="14" /> {{ passwordError }}</p>
      </div>

      <div class="passkey-section">
        <div class="passkey-head">
          <div>
            <h4><Fingerprint :size="18" /> {{ $t('security.passkeyTitle') }}</h4>
            <p class="subtitle">{{ $t('security.passkeyDesc') }}</p>
          </div>
        </div>
        <div v-if="!passkeySupported" class="passkey-warn">
          <AlertCircle :size="15" /> {{ $t('security.passkeyUnsupported') }}
        </div>
        <template v-else>
          <div v-if="passkeys.length" class="passkey-list">
            <div v-for="p in passkeys" :key="p.id" class="passkey-row">
              <div>
                <b>{{ p.name || $t('security.passkeyTitle') }}</b>
                <span>{{ formatTime(p.created_at) }}{{ p.last_used_at ? ' · ' + formatTime(p.last_used_at) : '' }}</span>
              </div>
              <button class="btn-sm danger" @click="removePasskey(p)"><Trash2 :size="14" /> {{ $t('security.remove') }}</button>
            </div>
          </div>
          <div v-else class="passkey-empty">{{ $t('security.passkeyEmpty') }}</div>
          <div class="inline passkey-add">
            <input v-model="passkeyName" maxlength="60" :placeholder="$t('security.passkeyNamePlaceholder')" />
            <button class="btn-primary" @click="registerPasskey" :disabled="passkeyBusy">
              <Plus :size="15" /> {{ passkeyBusy ? $t('security.passkeyWaiting') : $t('security.addPasskey') }}
            </button>
          </div>
          <p v-if="passkeyError" class="error"><AlertCircle :size="14" /> {{ passkeyError }}</p>
        </template>
      </div>
    </div>
  </div>
</template>

<script>
import { ShieldCheck, AlertCircle, KeyRound, Copy, Fingerprint, Trash2, Plus } from 'lucide-vue-next'
import api from '../api.js'
import { showToast } from '../utils/toast.js'
import { isWebAuthnAvailable, createPasskeyCredential } from '../utils/webauthn.js'

export default {
  components: { ShieldCheck, AlertCircle, KeyRound, Copy, Fingerprint, Trash2, Plus },
  data: () => ({
    status: { enabled: false, configured: false }, setupData: null, code: '', password: '',
    recoveryCodes: [], loading: false, error: '',
    passkeys: [], passkeySupported: isWebAuthnAvailable(), passkeyName: '', passkeyBusy: false, passkeyError: '',
    me: { username: '', role: '', single_user: false },
    oldPassword: '', newPassword: '', confirmPassword: '', passwordBusy: false, passwordError: '',
  }),
  async mounted() {
    await this.load()
    await this.loadPasskeys()
    try { this.me = await api.me() } catch (e) { /* 保持默认隐藏 */ }
  },
  methods: {
    async load() {
      try {
        this.status = await api.mfaStatus()
      } catch (e) { this.error = (e && e.message) || this.$t('msg.mfaLoadFailed') }
    },
    async setup() {
      this.loading = true; this.error = ''
      try {
        this.setupData = await api.setupMfa()
        this.recoveryCodes = []
        showToast(this.$t('msg.secretGenerated'), 'info')
      } catch (e) { this.error = (e && e.message) || this.$t('msg.secretGenFailed') }
      finally { this.loading = false }
    },
    async enable() {
      this.loading = true; this.error = ''
      try {
        const res = await api.enableMfa(this.code)
        this.recoveryCodes = res.recovery_codes || []
        this.status = { enabled: true, configured: true }
        this.setupData = null; this.code = ''
        showToast(this.$t('msg.mfaEnabled'), 'success')
      } catch (e) { this.error = (e && e.message) || this.$t('msg.codeWrong') }
      finally { this.loading = false }
    },
    async disable() {
      this.loading = true; this.error = ''
      try {
        await api.disableMfa(this.password)
        this.status = { enabled: false, configured: false }
        this.password = ''; this.recoveryCodes = []
        showToast(this.$t('msg.mfaDisabled'), 'success')
      } catch (e) { this.error = (e && e.message) || this.$t('msg.disableFailed') }
      finally { this.loading = false }
    },
    async copySecret() {
      try { await navigator.clipboard.writeText(this.setupData.secret); showToast(this.$t('msg.secretCopied'), 'success') }
      catch { showToast(this.$t('msg.copyFailedSelect'), 'error') }
    },
    async copyRecovery() {
      try { await navigator.clipboard.writeText(this.recoveryCodes.join('\n')); showToast(this.$t('msg.recoveryCopied'), 'success') }
      catch { showToast(this.$t('msg.copyFailedSelect'), 'error') }
    },
    formatTime(value) {
      if (!value) return '-'
      const d = new Date(value)
      return isNaN(d) ? value : d.toLocaleString()
    },
    async loadPasskeys() {
      try {
        const res = await api.listPasskeys()
        this.passkeys = res.credentials || []
      } catch (e) { /* 单用户模式没有用户 ID 时忽略 */ }
    },
    async registerPasskey() {
      if (!this.passkeySupported) return
      this.passkeyBusy = true; this.passkeyError = ''
      try {
        const options = await api.passkeyRegisterOptions()
        const credential = await createPasskeyCredential(options)
        const name = (this.passkeyName || '').trim() || this.$t('msg.passkeyDefaultName')
        await api.verifyPasskeyRegistration(credential, name)
        this.passkeyName = ''
        showToast(this.$t('msg.passkeyAdded'), 'success')
        await this.loadPasskeys()
      } catch (e) {
        this.passkeyError = (e && e.message) || this.$t('msg.passkeyAddFailed')
      } finally { this.passkeyBusy = false }
    },
    async removePasskey(p) {
      try {
        await api.deletePasskey(p.id)
        this.passkeys = this.passkeys.filter(x => x.id !== p.id)
        showToast(this.$t('msg.passkeyDeleted'), 'success')
      } catch (e) { this.passkeyError = (e && e.message) || this.$t('msg.deleteFailed') }
    },
    async changeOwnPassword() {
      this.passwordError = ''
      if (this.newPassword !== this.confirmPassword) { this.passwordError = this.$t('msg.newPasswordMismatch'); return }
      this.passwordBusy = true
      try {
        await api.changePassword(this.oldPassword, this.newPassword)
        this.oldPassword = ''; this.newPassword = ''; this.confirmPassword = ''
        showToast(this.$t('msg.passwordChanged'), 'success')
      } catch (e) { this.passwordError = (e && e.message) || this.$t('msg.passwordChangeFailed') }
      finally { this.passwordBusy = false }
    },
  },
}
</script>

<style scoped>
.security-page { display: flex; justify-content: center; }
.security-card { width: min(760px, 100%); padding: 24px; border-radius: var(--radius-lg); display: flex; flex-direction: column; gap: 18px; }
.head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; }
.head h3 { margin: 0 0 6px; display: flex; align-items: center; gap: 8px; }
.subtitle { margin: 0; color: var(--text-secondary); font-size: 13px; line-height: 1.6; }
.status { padding: 4px 10px; border-radius: 999px; font-size: 12px; background: #edf0f5; color: #4a5568; white-space: nowrap; }
.status.on { background: #e2f5ea; color: #18794e; }
.section { display: flex; flex-direction: column; gap: 18px; }
.step { border: 1px solid var(--border-subtle); border-radius: var(--radius-md); padding: 16px; display: flex; flex-direction: column; gap: 10px; }
.step p { margin: 0; color: var(--text-secondary); font-size: 13px; line-height: 1.6; }
.qr-wrap { display: flex; flex-direction: column; align-items: center; gap: 8px; padding: 14px; border: 1px dashed var(--border-base); border-radius: var(--radius-md); background: var(--bg-card); }
.qr-img { width: 220px; height: 220px; display: block; background: #fff; border-radius: 8px; }
.qr-tip { margin: 0; font-size: 12px; color: var(--text-tertiary); text-align: center; }
.secret-box { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; background: var(--bg-hover); padding: 12px; border-radius: var(--radius-sm); }
.secret-box div { display: flex; flex-direction: column; gap: 2px; }
.secret-box span { font-size: 11px; color: var(--text-tertiary); }
.secret-box code { font-size: 14px; letter-spacing: 1px; word-break: break-all; }
.uri { word-break: break-all; font-size: 11px !important; color: var(--text-tertiary) !important; }
.inline { display: flex; gap: 10px; flex-wrap: wrap; }
.inline input { flex: 1; min-width: 180px; padding: 9px 10px; border: 1px solid var(--border-input); border-radius: var(--radius-sm); background: var(--bg-card); color: var(--text-primary); }
.btn-primary, .btn-ghost, .btn-danger { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 9px 14px; border-radius: var(--radius-sm); font-size: 13px; cursor: pointer; }
.btn-primary { border: 1px solid var(--brand); background: var(--brand); color: var(--text-inverse); }
.btn-ghost { border: 1px solid var(--border-base); background: var(--bg-card); color: var(--text-secondary); }
.btn-danger { border: 1px solid var(--danger); background: var(--danger); color: white; }
button:disabled { opacity: .55; cursor: not-allowed; }
.error { display: flex; align-items: center; gap: 6px; color: var(--danger); font-size: 13px; }
.info { padding: 12px 14px; border-radius: var(--radius-sm); background: var(--bg-info); color: var(--text-secondary); font-size: 13px; line-height: 1.7; }
.recovery { padding: 14px; border-radius: var(--radius-sm); background: #fff8e6; border: 1px solid #f0d58c; }
.codes { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin: 10px 0; }
.codes code { font-size: 14px; letter-spacing: 1px; }
.passkey-section { border-top: 1px solid var(--border-subtle); padding-top: 18px; display: flex; flex-direction: column; gap: 12px; }
.pw-form { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.pw-form input { padding: 9px 10px; border: 1px solid var(--border-input); border-radius: var(--radius-sm); background: var(--bg-card); color: var(--text-primary); font-size: 13px; }
.pw-form button { grid-column: 1 / -1; justify-self: start; }
@media (max-width: 640px) { .pw-form { grid-template-columns: 1fr; } }
.passkey-head h4 { margin: 0 0 6px; display: flex; align-items: center; gap: 8px; font-size: 15px; }
.passkey-warn { display: flex; align-items: center; gap: 6px; padding: 10px 12px; border-radius: var(--radius-sm); background: #fff8e6; color: #8a5a00; font-size: 13px; }
.passkey-list { display: flex; flex-direction: column; gap: 8px; }
.passkey-row { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 10px 12px; border: 1px solid var(--border-subtle); border-radius: var(--radius-sm); }
.passkey-row div { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.passkey-row b { font-size: 13px; }
.passkey-row span { font-size: 12px; color: var(--text-tertiary); }
.passkey-empty { color: var(--text-tertiary); font-size: 13px; padding: 6px 0; }
.passkey-add { margin-top: 2px; }
.btn-sm { display: inline-flex; align-items: center; gap: 4px; padding: 6px 9px; border: 1px solid var(--border-base); border-radius: var(--radius-sm); background: var(--bg-card); color: var(--text-secondary); cursor: pointer; font-size: 12px; }
.btn-sm.danger:hover { border-color: var(--danger); color: var(--danger); }
@media (max-width: 700px) { .codes { grid-template-columns: 1fr; } }
</style>
