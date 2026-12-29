<template>
  <div class="security-page">
    <div class="security-card glass">
      <div class="head">
        <div>
          <h3><ShieldCheck :size="20" /> 账号安全</h3>
          <p class="subtitle">为当前账户开启 TOTP 双重验证；登录时需要输入验证器中的 6 位验证码。</p>
        </div>
        <span class="status" :class="{ on: status.enabled }">{{ status.enabled ? '已开启' : '未开启' }}</span>
      </div>

      <div v-if="error" class="error"><AlertCircle :size="15" /> {{ error }}</div>

      <div v-if="!status.enabled" class="section">
        <div class="step">
          <b>1. 生成密钥</b>
          <p>点击后会生成一个新的 TOTP 密钥。请把密钥添加到 Microsoft Authenticator、Google Authenticator、1Password 等验证器。</p>
          <button class="btn-primary" @click="setup" :disabled="loading">
            <KeyRound :size="15" /> {{ setupData ? '重新生成密钥' : '生成双重验证密钥' }}
          </button>
        </div>
        <div v-if="setupData" class="step">
          <b>2. 添加到验证器</b>
          <div class="secret-box">
            <div><span>账户</span><code>{{ setupData.account }}</code></div>
            <div><span>密钥</span><code>{{ setupData.secret }}</code></div>
            <button class="btn-ghost" @click="copySecret"><Copy :size="14" /> 复制密钥</button>
          </div>
          <p class="uri">{{ setupData.uri }}</p>
        </div>
        <div v-if="setupData" class="step">
          <b>3. 输入验证码并开启</b>
          <div class="inline">
            <input v-model.trim="code" inputmode="numeric" maxlength="6" placeholder="6 位验证码" @keyup.enter="enable" />
            <button class="btn-primary" @click="enable" :disabled="loading || !code">开启双重验证</button>
          </div>
        </div>
      </div>

      <div v-else class="section">
        <div class="info"><b>双重验证已开启。</b> 登录时需要输入验证器中的验证码；恢复码可用于找回登录。</div>
        <div v-if="recoveryCodes.length" class="recovery">
          <b>恢复码（只显示这一次，请立即保存）</b>
          <div class="codes"><code v-for="c in recoveryCodes" :key="c">{{ c }}</code></div>
          <button class="btn-ghost" @click="copyRecovery"><Copy :size="14" /> 复制全部恢复码</button>
        </div>
        <div class="step">
          <b>关闭双重验证</b>
          <div class="inline">
            <input v-model="password" type="password" placeholder="输入当前密码" autocomplete="current-password" />
            <button class="btn-danger" @click="disable" :disabled="loading || !password">关闭</button>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script>
import { ShieldCheck, AlertCircle, KeyRound, Copy } from 'lucide-vue-next'
import api from '../api.js'
import { showToast } from '../utils/toast.js'

export default {
  components: { ShieldCheck, AlertCircle, KeyRound, Copy },
  data: () => ({
    status: { enabled: false, configured: false }, setupData: null, code: '', password: '',
    recoveryCodes: [], loading: false, error: '',
  }),
  async mounted() { await this.load() },
  methods: {
    async load() {
      try {
        this.status = await api.mfaStatus()
      } catch (e) { this.error = (e && e.message) || '无法读取双重验证状态' }
    },
    async setup() {
      this.loading = true; this.error = ''
      try {
        this.setupData = await api.setupMfa()
        this.recoveryCodes = []
        showToast('密钥已生成，请添加到验证器', 'info')
      } catch (e) { this.error = (e && e.message) || '生成密钥失败' }
      finally { this.loading = false }
    },
    async enable() {
      this.loading = true; this.error = ''
      try {
        const res = await api.enableMfa(this.code)
        this.recoveryCodes = res.recovery_codes || []
        this.status = { enabled: true, configured: true }
        this.setupData = null; this.code = ''
        showToast('双重验证已开启', 'success')
      } catch (e) { this.error = (e && e.message) || '验证码错误' }
      finally { this.loading = false }
    },
    async disable() {
      this.loading = true; this.error = ''
      try {
        await api.disableMfa(this.password)
        this.status = { enabled: false, configured: false }
        this.password = ''; this.recoveryCodes = []
        showToast('双重验证已关闭', 'success')
      } catch (e) { this.error = (e && e.message) || '关闭失败' }
      finally { this.loading = false }
    },
    async copySecret() {
      try { await navigator.clipboard.writeText(this.setupData.secret); showToast('已复制密钥', 'success') }
      catch { showToast('复制失败，请手动选择', 'error') }
    },
    async copyRecovery() {
      try { await navigator.clipboard.writeText(this.recoveryCodes.join('\n')); showToast('已复制恢复码', 'success') }
      catch { showToast('复制失败，请手动选择', 'error') }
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
@media (max-width: 700px) { .codes { grid-template-columns: 1fr; } }
</style>
