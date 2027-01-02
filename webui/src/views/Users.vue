<template>
  <div class="users-page">
    <div class="users-toolbar glass">
      <div>
        <h3><UserCog :size="20" /> {{ $t('users.title') }}</h3>
        <p class="subtitle">{{ $t('users.subtitle') }}</p>
      </div>
      <button class="btn-primary" @click="openCreate">
        <UserPlus :size="16" /> {{ $t('users.create') }}
      </button>
    </div>

    <div v-if="error" class="error-banner glass">
      <AlertCircle :size="16" />
      <span>{{ error }}</span>
      <button class="btn-link" @click="load">{{ $t('users.retry') }}</button>
    </div>

    <div class="users-card glass">
      <div class="card-head">
        <span>{{ $t('users.count').replace('{n}', users.length) }}</span>
        <button class="btn-ghost" @click="load" :disabled="loading">
          <RotateCw :size="14" :class="{ spinning: loading }" /> {{ $t('users.refresh') }}
        </button>
      </div>
      <div class="table-wrap">
        <table class="users-table">
          <thead>
            <tr>
              <th>{{ $t('users.username') }}</th>
              <th>{{ $t('users.displayName') }}</th>
              <th>{{ $t('users.role') }}</th>
              <th>{{ $t('users.status') }}</th>
              <th>{{ $t('users.quota') }}</th>
              <th>{{ $t('users.createdAt') }}</th>
              <th>{{ $t('users.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="u in users" :key="u.id">
              <td><strong>{{ u.username }}</strong></td>
              <td>{{ u.display_name || '-' }}</td>
              <td><span class="role-tag" :class="'role-' + u.role">{{ roleLabel(u.role) }}</span></td>
              <td><span class="status-tag" :class="{ off: !u.is_active }">{{ u.is_active ? $t('users.enabled') : $t('users.disabled') }}</span></td>
              <td>{{ u.quota_mb ? u.quota_mb + ' MB' : $t('users.unlimited') }}</td>
              <td class="muted">{{ formatTime(u.created_at) }}</td>
              <td class="actions">
                <button class="btn-icon" :title="$t('users.edit')" @click="openEdit(u)"><Pencil :size="15" /></button>
                <button class="btn-icon" :title="$t('users.resetMfa')" @click="resetMfa(u)"><ShieldCheck :size="15" /></button>
                <button class="btn-icon danger" :title="$t('users.delete')" @click="removeUser(u)"><Trash2 :size="15" /></button>
              </td>
            </tr>
            <tr v-if="!users.length && !loading">
              <td colspan="7" class="empty">{{ $t('users.empty') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-if="showModal" class="modal-overlay" @click.self="closeModal">
      <div class="modal-card glass">
        <div class="modal-head">
          <h4>{{ editing ? $t('users.editTitle') : $t('users.newTitle') }}</h4>
          <button class="btn-icon" @click="closeModal"><X :size="16" /></button>
        </div>
        <div class="modal-body">
          <div class="field">
            <label>{{ $t('users.username') }}</label>
            <input v-model.trim="form.username" :disabled="!!editing" :placeholder="$t('users.usernamePlaceholder')" autocomplete="off" />
            <p v-if="!editing" class="hint">{{ $t('users.usernameHint') }}</p>
          </div>
          <div class="field">
            <label>{{ $t('users.displayName') }}</label>
            <input v-model.trim="form.display_name" :placeholder="$t('users.optional')" />
          </div>
          <div class="field-row">
            <div class="field">
              <label>{{ $t('users.role') }}</label>
              <select v-model="form.role">
                <option value="admin">{{ $t('role.admin') }}</option>
                <option value="editor">{{ $t('role.editor') }}</option>
                <option value="viewer">{{ $t('role.viewer') }}</option>
              </select>
            </div>
            <div class="field">
              <label>{{ $t('users.quota') }} (MB)</label>
              <input v-model="form.quota_mb" type="number" min="0" step="1" :placeholder="$t('users.quotaPlaceholder')" />
            </div>
          </div>
          <div class="field">
            <label>{{ editing ? $t('users.newPassword') : $t('users.password') }}</label>
            <input v-model="form.password" type="password" autocomplete="new-password" :placeholder="$t('users.passwordPlaceholder')" />
          </div>
          <label v-if="editing" class="check-row">
            <input type="checkbox" v-model="form.is_active" /> {{ $t('users.activeUser') }}
          </label>
          <div class="role-help">
            <div><b>{{ $t('role.admin') }}</b>: {{ $t('users.adminHelp') }}</div>
            <div><b>{{ $t('role.editor') }}</b>: {{ $t('users.editorHelp') }}</div>
            <div><b>{{ $t('role.viewer') }}</b>: {{ $t('users.viewerHelp') }}</div>
          </div>
          <p v-if="formError" class="form-error"><AlertCircle :size="14" /> {{ formError }}</p>
        </div>
        <div class="modal-actions">
          <button class="btn-ghost" @click="closeModal">{{ $t('users.cancel') }}</button>
          <button class="btn-primary" :disabled="saving" @click="save">
            <Save :size="15" :class="{ spinning: saving }" /> {{ saving ? $t('users.saving') : $t('users.save') }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<script>
import { UserCog, UserPlus, Pencil, Trash2, RotateCw, X, Save, AlertCircle, ShieldCheck } from 'lucide-vue-next'
import api from '../api.js'
import { showToast } from '../utils/toast.js'
import { showConfirm } from '../utils/confirm.js'

const emptyForm = () => ({
  username: '', display_name: '', role: 'viewer', quota_mb: '', password: '', is_active: true,
})

export default {
  components: { UserCog, UserPlus, Pencil, Trash2, RotateCw, X, Save, AlertCircle, ShieldCheck },
  data: () => ({
    users: [], loading: false, error: '', showModal: false, saving: false, formError: '', editing: null, form: emptyForm(),
  }),
  async mounted() { await this.load() },
  methods: {
    roleLabel(role) {
      return { admin: this.$t('role.admin'), editor: this.$t('role.editor'), viewer: this.$t('role.viewer') }[role] || role
    },
    formatTime(value) {
      if (!value) return '-'
      try {
        const d = new Date(value)
        return isNaN(d) ? value : d.toLocaleString()
      } catch { return value }
    },
    async load() {
      this.loading = true; this.error = ''
      try {
        this.users = await api.listUsers()
      } catch (e) {
        this.error = (e && e.message) || this.$t('msg.usersLoadFailed')
      } finally { this.loading = false }
    },
    openCreate() {
      this.editing = null; this.form = emptyForm(); this.formError = ''; this.showModal = true
    },
    openEdit(u) {
      this.editing = u
      this.form = {
        username: u.username, display_name: u.display_name || '', role: u.role,
        quota_mb: u.quota_mb ?? '', password: '', is_active: !!u.is_active,
      }
      this.formError = ''; this.showModal = true
    },
    closeModal() { if (!this.saving) this.showModal = false },
    async save() {
      this.formError = ''
      const payload = {
        display_name: this.form.display_name || '',
        role: this.form.role,
        quota_mb: this.form.quota_mb === '' || this.form.quota_mb === null ? null : Number(this.form.quota_mb),
      }
      if (this.form.password) payload.password = this.form.password
      if (!this.editing) {
        payload.username = this.form.username
        payload.password = this.form.password
      } else {
        payload.is_active = this.form.is_active
      }
      if (!this.editing && !payload.username) { this.formError = this.$t('msg.usersNameRequired'); return }
      if (!this.editing && !payload.password) { this.formError = this.$t('msg.usersPasswordRequired'); return }
      if (payload.quota_mb !== null && (isNaN(payload.quota_mb) || payload.quota_mb < 0)) {
        this.formError = this.$t('msg.usersQuotaNegative'); return
      }
      this.saving = true
      try {
        if (this.editing) await api.updateUser(this.editing.id, payload)
        else await api.createUser(payload)
        this.showModal = false
        showToast(this.editing ? this.$t('msg.userUpdated') : this.$t('msg.userCreated'), 'success')
        await this.load()
      } catch (e) {
        this.formError = (e && e.message) || this.$t('msg.saveFailedPrefix')
      } finally { this.saving = false }
    },
    async resetMfa(u) {
      const ok = await showConfirm({
        title: this.$t('msg.resetMfaTitle'),
        message: this.$t('msg.resetMfaConfirm', { username: u.username }),
        type: 'danger', confirmText: this.$t('msg.resetMfaConfirmText'),
      })
      if (!ok) return
      try {
        await api.resetUserMfa(u.id)
        showToast(this.$t('msg.resetMfaDone'), 'success')
      } catch (e) { showToast((e && e.message) || this.$t('msg.operationFailed'), 'error') }
    },
    async removeUser(u) {
      const ok = await showConfirm({
        title: this.$t('msg.deleteUserTitle'),
        message: this.$t('msg.deleteUserConfirm', { username: u.username }),
        type: 'danger', confirmText: this.$t('common.delete'),
      })
      if (!ok) return
      try {
        await api.deleteUser(u.id)
        showToast(this.$t('msg.userDeleted'), 'success')
        await this.load()
      } catch (e) { showToast((e && e.message) || this.$t('msg.deleteFailed'), 'error') }
    },
  },
}
</script>

<style scoped>
.users-page { display: flex; flex-direction: column; gap: 16px; }
.users-toolbar { display: flex; justify-content: space-between; align-items: center; gap: 16px; padding: 20px 24px; border-radius: var(--radius-lg); flex-wrap: wrap; }
.users-toolbar h3 { margin: 0 0 6px; display: flex; align-items: center; gap: 8px; font-size: 18px; }
.subtitle { margin: 0; color: var(--text-secondary); font-size: 13px; }
.users-card { border-radius: var(--radius-lg); overflow: hidden; }
.card-head { display: flex; justify-content: space-between; align-items: center; padding: 14px 20px; border-bottom: 1px solid var(--border-subtle); color: var(--text-secondary); font-size: 13px; }
.table-wrap { overflow-x: auto; }
.users-table { width: 100%; border-collapse: collapse; font-size: 14px; }
.users-table th { text-align: left; padding: 12px 16px; color: var(--text-secondary); font-size: 12px; font-weight: 600; background: var(--bg-hover); white-space: nowrap; }
.users-table td { padding: 13px 16px; border-top: 1px solid var(--border-subtle); vertical-align: middle; }
.users-table tr:hover td { background: var(--bg-hover); }
.muted { color: var(--text-tertiary); font-size: 12px; white-space: nowrap; }
.role-tag, .status-tag { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; }
.role-admin { color: #8a4b00; background: #fff1d6; }
.role-editor { color: #0b5cad; background: #e1efff; }
.role-viewer { color: #4a5568; background: #edf0f5; }
.status-tag { color: #18794e; background: #e2f5ea; }
.status-tag.off { color: #8a1c1c; background: #fde5e5; }
.actions { display: flex; gap: 6px; align-items: center; }
.empty { text-align: center; color: var(--text-tertiary); padding: 34px 16px !important; }
.btn-primary, .btn-ghost, .btn-icon, .btn-link { display: inline-flex; align-items: center; justify-content: center; gap: 6px; cursor: pointer; border-radius: var(--radius-sm); font-size: 13px; }
.btn-primary { border: 1px solid var(--brand); background: var(--brand); color: var(--text-inverse); padding: 9px 14px; }
.btn-primary:disabled { opacity: .6; cursor: not-allowed; }
.btn-ghost { border: 1px solid var(--border-base); background: var(--bg-card); color: var(--text-secondary); padding: 7px 11px; }
.btn-icon { width: 30px; height: 30px; border: 1px solid var(--border-base); background: var(--bg-card); color: var(--text-secondary); }
.btn-icon:hover { border-color: var(--brand); color: var(--brand); }
.btn-icon.danger:hover { border-color: var(--danger); color: var(--danger); }
.btn-link { border: 0; background: transparent; color: var(--brand); padding: 0; }
.error-banner { display: flex; align-items: center; gap: 8px; padding: 12px 16px; color: var(--danger); border-radius: var(--radius-md); font-size: 13px; }
.modal-overlay { position: fixed; inset: 0; background: rgba(15, 23, 42, .35); z-index: 3000; display: flex; align-items: center; justify-content: center; padding: 20px; }
.modal-card { width: min(520px, 100%); border-radius: var(--radius-lg); background: var(--bg-card); max-height: 92vh; overflow: auto; box-shadow: var(--shadow-xl); }
.modal-head { display: flex; justify-content: space-between; align-items: center; padding: 18px 22px; border-bottom: 1px solid var(--border-subtle); }
.modal-head h4 { margin: 0; }
.modal-body { padding: 20px 22px; display: flex; flex-direction: column; gap: 14px; }
.field { display: flex; flex-direction: column; gap: 6px; flex: 1; }
.field-row { display: flex; gap: 14px; }
.field label { font-size: 13px; font-weight: 600; color: var(--text-secondary); }
.field input, .field select { padding: 9px 10px; border: 1px solid var(--border-input); border-radius: var(--radius-sm); background: var(--bg-card); color: var(--text-primary); font-size: 14px; box-sizing: border-box; }
.field input:disabled { background: var(--bg-hover); color: var(--text-tertiary); }
.hint { margin: 0; font-size: 12px; color: var(--text-tertiary); }
.check-row { display: flex; align-items: center; gap: 8px; font-size: 13px; color: var(--text-secondary); }
.role-help { background: var(--bg-hover); padding: 10px 12px; border-radius: var(--radius-sm); font-size: 12px; color: var(--text-secondary); line-height: 1.8; }
.form-error { display: flex; align-items: center; gap: 6px; color: var(--danger); font-size: 13px; margin: 0; }
.modal-actions { display: flex; justify-content: flex-end; gap: 10px; padding: 14px 22px; border-top: 1px solid var(--border-subtle); }
.spinning { animation: spin 1s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (max-width: 700px) { .field-row { flex-direction: column; } .users-toolbar { align-items: flex-start; } }
</style>
