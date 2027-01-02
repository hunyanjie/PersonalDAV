<template>
  <div class="edit-page">
    <div class="form-card glass">
      <div class="form-header">
        <h3>{{ isNew ? $t('contact.new') : $t('contact.edit') }}</h3>
        <p class="form-subtitle">{{ $t('contact.subtitle') }}</p>
      </div>
      
      <form @submit.prevent="save">
        <div class="form-grid">
          <div class="form-item full" :class="{ focused: focusedField === 'name' }">
            <label>{{ $t('contact.name') }}</label>
            <input v-model="form.full_name" required :placeholder="$t('contact.namePlaceholder')" @focus="focusedField='name'" @blur="focusedField=null" />
            <span v-if="form.full_name && form.full_name.length < 2" class="field-error">{{ $t('contact.nameError') }}</span>
          </div>
          <div class="form-item" :class="{ focused: focusedField === 'email' }">
            <label>{{ $t('contact.email') }}</label>
            <input v-model="form.email" type="email" placeholder="example@mail.com" @focus="focusedField='email'" @blur="focusedField=null" />
            <span v-if="form.email && !isValidEmail" class="field-error">{{ $t('contact.emailError') }}</span>
          </div>
          <div class="form-item" :class="{ focused: focusedField === 'phone' }">
            <label>{{ $t('contact.phone') }}</label>
            <input v-model="form.phone" :placeholder="$t('contact.phonePlaceholder')" @focus="focusedField='phone'" @blur="focusedField=null" />
          </div>
          <div class="form-item" :class="{ focused: focusedField === 'groups' }">
            <label>{{ $t('contact.groups') }}</label>
            <input v-model="form.groups" :placeholder="$t('contact.groupsPlaceholder')" @focus="focusedField='groups'" @blur="focusedField=null" />
          </div>
          <div class="form-item" :class="{ focused: focusedField === 'org' }">
            <label>{{ $t('contact.org') }}</label>
            <input v-model="form.org" :placeholder="$t('contact.orgPlaceholder')" @focus="focusedField='org'" @blur="focusedField=null" />
          </div>
          <div class="form-item full" :class="{ focused: focusedField === 'address' }">
            <label>{{ $t('contact.address') }}</label>
            <input v-model="form.address" :placeholder="$t('contact.addressPlaceholder')" @focus="focusedField='address'" @blur="focusedField=null" />
          </div>
          <div class="form-item full" :class="{ focused: focusedField === 'note' }">
            <label>{{ $t('contact.note') }}</label>
            <textarea v-model="form.note" rows="3" :placeholder="$t('contact.notePlaceholder')" @focus="focusedField='note'" @blur="focusedField=null"></textarea>
          </div>
        </div>

        <!-- Avatar -->
        <div class="section-block">
          <h4 class="section-title">{{ $t('contact.avatar') }}</h4>
          <div class="avatar-row">
            <div class="avatar-preview">
              <img v-if="avatarUrl" :src="avatarUrl" class="avatar-img" />
              <div v-else class="avatar-placeholder">{{ (form.full_name||'?')[0] }}</div>
            </div>
            <div>
              <button type="button" class="btn-sm" @click="uploadAvatar"><Upload :size="16" /> {{ $t('contact.chooseImage') }}</button>
              <button v-if="avatarUrl" type="button" class="btn-sm" @click="removeAvatar" style="margin-left:8px;">{{ $t('contact.remove') }}</button>
            </div>
          </div>
        </div>

        <div class="form-actions">
          <button type="submit" class="btn-primary" :disabled="saving">
            <Save :size="18" v-if="!saving" />
            <span v-else class="spinning-icon">⏳</span>
            {{ saving ? $t('contact.saving') : $t('contact.save') }}
          </button>
          <router-link to="/contacts" class="btn-cancel">{{ $t('contact.cancel') }}</router-link>
        </div>
      </form>
    </div>
  </div>
</template>

<script>
import { Save, Upload } from 'lucide-vue-next'
import api from '../api.js'



export default {
  components: { Save, Upload },
  data: () => ({
    form: { full_name: '', email: '', phone: '', groups: '', address: '', org: '', note: '', photo: '' },
    saving: false, isNew: true,
    avatarUrl: null,
    focusedField: null,
  }),
  computed: {
    isValidEmail() {
      return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(this.form.email)
    },
  },
  async mounted() {
    const uid = this.$route.params.uid
    if (uid) {
      this.isNew = false
      try {
        const res = await api.getContact(uid)
        this.form = {
          full_name: res.full_name || '',
          email: res.email || '',
          phone: res.phone || '',
          groups: res.groups || '',
          address: res.address || '',
          org: res.org || '',
          note: res.note || '',
          photo: res.photo || '',
        }
        if (this.form.photo) {
          this.avatarUrl = `data:image/jpeg;base64,${this.form.photo}`
        }
      } catch(e) {}
    } else {
      const raw = sessionStorage.getItem('pdav-contact-prefill')
      if (raw) {
        try {
          const prefilled = JSON.parse(raw)
          this.form = {
            ...this.form,
            full_name: prefilled.full_name || '',
            email: prefilled.email || '',
            phone: prefilled.phone || '',
            org: prefilled.org || '',
            address: prefilled.address || '',
            note: prefilled.note || '',
          }
          this.$nextTick(() => window.showToast(this.$t('msg.ocrPrefill'), 'success'))
        } catch (e) {}
        sessionStorage.removeItem('pdav-contact-prefill')
      }
    }
  },
  methods: {
    async save() {
      if (!this.form.full_name) return window.showToast(this.$t('msg.nameRequired'), 'warning')
      this.saving = true
      try {
        const data = {
          full_name: this.form.full_name,
          email: this.form.email,
          phone: this.form.phone,
          groups: this.form.groups,
          address: this.form.address,
          org: this.form.org,
          note: this.form.note,
          photo: this.form.photo,
        }
        if (this.isNew) {
          await api.createContact(data)
        } else {
          await api.updateContact(this.$route.params.uid, data)
        }
        this.$router.push('/contacts')
      } catch(e) { window.showToast(this.$t('msg.saveFailedPrefix') + (e.message || e), 'error') } finally { this.saving = false }
    },
    uploadAvatar() {
      const input = document.createElement('input')
      input.type = 'file'
      input.accept = 'image/*'
      input.onchange = () => {
        const file = input.files[0]
        if (!file) return
        const reader = new FileReader()
        reader.onload = (e) => {
          const dataUrl = e.target.result
          this.avatarUrl = dataUrl
          this.form.photo = dataUrl.replace(/^data:image\/\w+;base64,/, '')
        }
        reader.readAsDataURL(file)
      }
      input.click()
    },
    removeAvatar() {
      this.avatarUrl = null
      this.form.photo = ''
    },
  },
}
</script>

<style scoped>
.edit-page { display: flex; justify-content: center; padding-top: 20px; }

.form-card { 
  background: var(--bg-card); 
  border-radius: var(--radius-lg); 
  padding: 40px; 
  width: 100%;
  max-width: 680px; 
  box-shadow: var(--shadow-lg); 
  border: 1px solid var(--border-base);
}

.form-header { margin-bottom: 32px; border-bottom: 1px solid var(--border-base); padding-bottom: 20px; }
.form-header h3 { margin: 0 0 8px; font-size: 22px; color: var(--text-primary); }
.form-subtitle { margin: 0; color: var(--text-secondary); font-size: 14px; }

.form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }
.form-item.full { grid-column: span 2; }

label { display: block; margin-bottom: 8px; font-size: 13px; font-weight: 700; color: var(--text-secondary); transition: color .2s; }
.form-item.focused label { color: var(--brand); }
.field-error { display: block; font-size: 12px; color: var(--danger); margin-top: 4px; }
input, textarea { 
  width: 100%; 
  padding: 12px 16px; 
  border: 1px solid var(--border-input); 
  border-radius: var(--radius-md); 
  font-size: 15px; 
  box-sizing: border-box; 
  background: #fafafa;
  font-family: inherit; 
  transition: all .2s;
}
input:focus, textarea:focus {
  border-color: var(--brand);
  background: white;
  box-shadow: 0 0 0 3px var(--brand-ring);
  outline: none;
}

.form-actions { display: flex; gap: 16px; margin-top: 40px; border-top: 1px solid var(--border-base); padding-top: 32px; }

.btn-primary { 
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 12px 28px; 
  background: var(--brand); 
  color: var(--text-inverse); 
  border: none; 
  border-radius: var(--radius-md); 
  font-size: 15px; 
  font-weight: 600;
  cursor: pointer; 
  transition: all .2s;
  box-shadow: 0 4px 12px hsla(var(--brand-hue) var(--brand-sat) var(--brand-lit) / 0.2);
}
.btn-primary:hover { background: var(--brand-hover); transform: translateY(-1px); box-shadow: 0 6px 16px hsla(var(--brand-hue) var(--brand-sat) var(--brand-lit) / 0.3); }
.btn-primary:disabled { opacity: 0.6; cursor: not-allowed; }

.btn-cancel { 
  padding: 12px 28px; 
  background: white; 
  color: var(--text-secondary); 
  border: 1px solid var(--border-strong); 
  border-radius: var(--radius-md); 
  text-decoration: none; 
  font-size: 15px; 
  font-weight: 600;
  transition: .2s;
}
.btn-cancel:hover { border-color: var(--text-primary); color: var(--text-primary); background: #fafafa; }

@media (max-width: 600px) {
  .form-grid { grid-template-columns: 1fr; }
  .form-card { padding: 24px; }
}

.section-block { margin-top: 28px; border-top: 1px solid var(--border-base); padding-top: 20px; }
.section-title { font-size: 15px; font-weight: 700; margin: 0 0 12px; color: var(--text-primary); }
.avatar-row { display: flex; align-items: center; gap: 16px; }
.avatar-preview { width: 72px; height: 72px; border-radius: 50%; overflow: hidden; flex-shrink: 0; background: var(--bg-hover); display: flex; align-items: center; justify-content: center; }
.avatar-img { width: 100%; height: 100%; object-fit: cover; }
.avatar-placeholder { font-size: 28px; font-weight: 700; color: var(--text-tertiary); }
</style>
