<template>
  <div class="users-page">
    <div class="users-toolbar glass">
      <div>
        <h3><UserCog :size="20" /> 用户管理</h3>
        <p class="subtitle">管理账户、角色和每个用户的文件空间配额。首个管理员会自动接收旧数据。</p>
      </div>
      <button class="btn-primary" @click="openCreate">
        <UserPlus :size="16" /> 新建用户
      </button>
    </div>

    <div v-if="error" class="error-banner glass">
      <AlertCircle :size="16" />
      <span>{{ error }}</span>
      <button class="btn-link" @click="load">重试</button>
    </div>

    <div class="users-card glass">
      <div class="card-head">
        <span>共 {{ users.length }} 个用户</span>
        <button class="btn-ghost" @click="load" :disabled="loading">
          <RotateCw :size="14" :class="{ spinning: loading }" /> 刷新
        </button>
      </div>
      <div class="table-wrap">
        <table class="users-table">
          <thead>
            <tr>
              <th>用户名</th>
              <th>显示名</th>
              <th>角色</th>
              <th>状态</th>
              <th>文件配额</th>
              <th>创建时间</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="u in users" :key="u.id">
              <td><strong>{{ u.username }}</strong></td>
              <td>{{ u.display_name || '-' }}</td>
              <td><span class="role-tag" :class="'role-' + u.role">{{ roleLabel(u.role) }}</span></td>
              <td><span class="status-tag" :class="{ off: !u.is_active }">{{ u.is_active ? '启用' : '停用' }}</span></td>
              <td>{{ u.quota_mb ? u.quota_mb + ' MB' : '不限' }}</td>
              <td class="muted">{{ formatTime(u.created_at) }}</td>
              <td class="actions">
                <button class="btn-icon" title="编辑" @click="openEdit(u)"><Pencil :size="15" /></button>
                <button class="btn-icon" title="解除双重验证与通行密钥" @click="resetMfa(u)"><ShieldCheck :size="15" /></button>
                <button class="btn-icon danger" title="删除" @click="removeUser(u)"><Trash2 :size="15" /></button>
              </td>
            </tr>
            <tr v-if="!users.length && !loading">
              <td colspan="7" class="empty">暂无用户</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-if="showModal" class="modal-overlay" @click.self="closeModal">
      <div class="modal-card glass">
        <div class="modal-head">
          <h4>{{ editing ? '编辑用户' : '新建用户' }}</h4>
          <button class="btn-icon" @click="closeModal"><X :size="16" /></button>
        </div>
        <div class="modal-body">
          <div class="field">
            <label>用户名</label>
            <input v-model.trim="form.username" :disabled="!!editing" placeholder="3-32 位小写字母、数字、_ . -" autocomplete="off" />
            <p v-if="!editing" class="hint">创建后用户名不可修改</p>
          </div>
          <div class="field">
            <label>显示名</label>
            <input v-model.trim="form.display_name" placeholder="可选" />
          </div>
          <div class="field-row">
            <div class="field">
              <label>角色</label>
              <select v-model="form.role">
                <option value="admin">管理员</option>
                <option value="editor">编辑者</option>
                <option value="viewer">查看者</option>
              </select>
            </div>
            <div class="field">
              <label>文件配额（MB）</label>
              <input v-model="form.quota_mb" type="number" min="0" step="1" placeholder="留空表示不限" />
            </div>
          </div>
          <div class="field">
            <label>{{ editing ? '新密码（留空则不修改）' : '密码' }}</label>
            <input v-model="form.password" type="password" autocomplete="new-password" placeholder="至少 6 位" />
          </div>
          <label v-if="editing" class="check-row">
            <input type="checkbox" v-model="form.is_active" /> 启用此用户
          </label>
          <div class="role-help">
            <div><b>管理员</b>：全部权限、用户和系统设置</div>
            <div><b>编辑者</b>：联系人和日程读写、文件管理，不能修改设置或用户</div>
            <div><b>查看者</b>：只能查看数据和下载文件</div>
          </div>
          <p v-if="formError" class="form-error"><AlertCircle :size="14" /> {{ formError }}</p>
        </div>
        <div class="modal-actions">
          <button class="btn-ghost" @click="closeModal">取消</button>
          <button class="btn-primary" :disabled="saving" @click="save">
            <Save :size="15" :class="{ spinning: saving }" /> {{ saving ? '保存中...' : '保存' }}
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
      return { admin: '管理员', editor: '编辑者', viewer: '查看者' }[role] || role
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
        this.error = (e && e.message) || '无法加载用户列表'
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
      if (!this.editing && !payload.username) { this.formError = '请填写用户名'; return }
      if (!this.editing && !payload.password) { this.formError = '请填写密码'; return }
      if (payload.quota_mb !== null && (isNaN(payload.quota_mb) || payload.quota_mb < 0)) {
        this.formError = '文件配额必须是非负数字'; return
      }
      this.saving = true
      try {
        if (this.editing) await api.updateUser(this.editing.id, payload)
        else await api.createUser(payload)
        this.showModal = false
        showToast(this.editing ? '用户已更新' : '用户已创建', 'success')
        await this.load()
      } catch (e) {
        this.formError = (e && e.message) || '保存失败'
      } finally { this.saving = false }
    },
    async resetMfa(u) {
      const ok = await showConfirm({
        title: '解除双重验证',
        message: `确定解除用户「${u.username}」的双重验证并删除其所有通行密钥吗？解除后该用户可只用密码登录。`,
        type: 'danger', confirmText: '解除',
      })
      if (!ok) return
      try {
        await api.resetUserMfa(u.id)
        showToast('已解除双重验证和通行密钥', 'success')
      } catch (e) { showToast((e && e.message) || '操作失败', 'error') }
    },
    async removeUser(u) {
      const ok = await showConfirm({
        title: '删除用户',
        message: `确定删除用户「${u.username}」吗？该用户的 API 令牌会失效，已保存的文件不会自动删除。`,
        type: 'danger', confirmText: '删除',
      })
      if (!ok) return
      try {
        await api.deleteUser(u.id)
        showToast('用户已删除', 'success')
        await this.load()
      } catch (e) { showToast((e && e.message) || '删除失败', 'error') }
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
