<template>
  <div class="edit-page">
    <div class="form-card glass">
      <div class="form-header">
        <h3>{{ isNew ? $t('event.newTitle') : $t('event.editTitle') }}</h3>
        <p class="form-subtitle">{{ $t('event.subtitle') }}</p>
      </div>

      <form @submit.prevent="save" @dragover.prevent @drop.prevent="onFileDrop">
        <div class="form-grid">
          <div class="form-item full" :class="{ focused: focusedField === 'summary' }">
            <label>{{ $t('event.summary') }}</label>
            <input v-model="form.summary" required :placeholder="$t('event.summaryPlaceholder')" @focus="focusedField='summary'" @blur="focusedField=null" />
            <span v-if="form.summary && form.summary.length < 2" class="field-error">{{ $t('event.summaryError') }}</span>
          </div>

          <div class="form-item" :class="{ focused: focusedField === 'categories' }">
            <label>{{ $t('event.categories') }}</label>
            <input v-model="form.categories" :placeholder="$t('event.categoriesPlaceholder')" @focus="focusedField='categories'" @blur="focusedField=null" />
          </div>

          <div class="form-item" :class="{ focused: focusedField === 'location' }">
            <label>{{ $t('event.location') }}</label>
            <div class="input-with-icon">
              <MapPin :size="16" class="inner-icon" />
              <input v-model="form.location" :placeholder="$t('event.locationPlaceholder')" @focus="focusedField='location'" @blur="focusedField=null" />
            </div>
          </div>

          <div class="form-item full checkbox-row">
            <label class="checkbox-label">
              <input type="checkbox" v-model="form.allDay" />
              <span>{{ $t('event.allDay') }}</span>
            </label>
          </div>

          <div class="form-item" :class="{ focused: focusedField === 'dtstart' }">
            <label>{{ $t('event.start') }}</label>
            <input v-model="form.dtstart" :type="form.allDay ? 'date' : 'datetime-local'" required @focus="focusedField='dtstart'" @blur="focusedField=null" />
          </div>

          <div class="form-item" :class="{ focused: focusedField === 'dtend' }">
            <label>{{ $t('event.end') }}</label>
            <input v-model="form.dtend" :type="form.allDay ? 'date' : 'datetime-local'" required @focus="focusedField='dtend'" @blur="focusedField=null" />
          </div>

          <div v-if="!form.allDay" class="form-item full">
            <div class="suggest-row">
              <button type="button" class="btn-sm" :disabled="suggesting" @click="suggestTimes">
                <Sparkles :size="14" /> {{ suggesting ? $t('event.suggesting') : $t('event.suggest') }}
              </button>
              <span class="suggest-hint">{{ $t('event.suggestHint') }}</span>
            </div>
            <div v-if="suggestions.length" class="suggest-list">
              <button v-for="slot in suggestions" :key="slot.start" type="button" class="suggest-chip" @click="applySuggestion(slot)">
                {{ slot.date }} · {{ slot.label }}
              </button>
            </div>
          </div>

          <div class="form-item full" :class="{ focused: focusedField === 'description' }">
            <label>{{ $t('event.description') }}</label>
            <textarea v-model="form.description" rows="4" :placeholder="$t('event.descriptionPlaceholder')" @focus="focusedField='description'" @blur="focusedField=null"></textarea>
          </div>
        </div>

        <!-- Reminders -->
        <div class="section-block">
          <h4 class="section-title">{{ $t('event.reminders') }}</h4>
          <div v-for="(r, i) in form.reminders" :key="i" class="reminder-chip">
            <span class="reminder-text">{{ r.action }} · {{ r.triggerDesc }}</span>
            <button type="button" class="chip-btn" @click="editReminder(i)"><Pencil :size="14" /></button>
            <button type="button" class="chip-btn" @click="form.reminders.splice(i,1)"><X :size="14" /></button>
          </div>
          <div v-if="reminderForm" class="reminder-form glass">
            <div class="rf-row">
              <label>{{ $t('event.action') }}</label>
              <select v-model="reminderForm.action">
                <option>AUDIO</option><option>DISPLAY</option><option>EMAIL</option>
              </select>
            </div>
            <div class="rf-row">
              <label>{{ $t('event.trigger') }}</label>
              <select v-model="reminderForm.triggerType" style="width:80px;">
                <option value="before">{{ $t('event.before') }}</option><option value="after">{{ $t('event.after') }}</option>
              </select>
              <input v-model.number="reminderForm.triggerValue" type="number" min="1" style="width:60px;" />
              <select v-model="reminderForm.triggerUnit" style="width:80px;">
                <option value="M">{{ $t('event.minutes') }}</option><option value="H">{{ $t('event.hours') }}</option><option value="D">{{ $t('event.days') }}</option>
              </select>
            </div>
            <div class="rf-actions">
              <button type="button" class="btn-sm" @click="reminderForm=null; editingReminderIdx=-1">{{ $t('event.cancel') }}</button>
              <button type="button" class="btn-sm btn-primary" @click="confirmReminder">{{ editingReminderIdx>=0 ? $t('event.edit') : $t('event.add') }}</button>
            </div>
          </div>
          <div style="display:flex; align-items:center; gap:10px; margin-top:8px; flex-wrap:wrap;">
            <button v-if="!reminderForm" type="button" class="btn-sm" @click="addReminder">{{ $t('event.addReminder') }}</button>
            <select v-if="!reminderForm && availablePresets.length" v-model="presetChoice" @change="applyPreset" class="preset-select">
              <option value="">{{ $t('event.fromPreset') }}</option>
              <option v-for="p in availablePresets" :key="p" :value="p">{{ presetLabel(p) }}</option>
            </select>
          </div>
        </div>

        <!-- Repeat -->
        <div class="section-block">
          <h4 class="section-title">{{ $t('event.repeatRule') }}</h4>
          <div class="rf-row">
            <select v-model="form.repeatType" @change="onRepeatChange" style="min-width:100px;">
              <option value="不重复">{{ $t('event.repeatNone') }}</option><option value="每日">{{ $t('event.repeatDaily') }}</option><option value="每周">{{ $t('event.repeatWeekly') }}</option><option value="每月">{{ $t('event.repeatMonthly') }}</option><option value="每年">{{ $t('event.repeatYearly') }}</option>
            </select>
            <template v-if="form.repeatType !== '不重复'">
              <label style="margin:0 8px;">{{ $t('event.every') }}</label>
              <input v-model.number="form.repeatInterval" type="number" min="1" style="width:50px;" />
              <label>{{ form.repeatType === '每日' ? $t('event.day') : form.repeatType === '每周' ? $t('event.week') : form.repeatType === '每月' ? $t('event.month') : $t('event.year') }}</label>
              <select v-if="form.repeatType==='每周'" v-model="form.repeatByDay" style="width:72px; margin-left:8px;">
                <option>MO</option><option>TU</option><option>WE</option><option>TH</option><option>FR</option><option>SA</option><option>SU</option>
              </select>
              <input v-if="form.repeatType==='每月'" v-model.number="form.repeatByMonthDay" type="number" min="1" max="31" style="width:50px; margin-left:8px;" />
            </template>
          </div>
          <div v-if="form.repeatType !== '不重复'" class="rf-row" style="margin-top:8px;">
            <label>{{ $t('event.ends') }}</label>
            <select v-model="form.repeatEnd" style="width:100px;">
              <option>{{ $t('event.never') }}</option><option>{{ $t('event.count') }}</option><option>{{ $t('event.until') }}</option>
            </select>
            <template v-if="form.repeatEnd==='次数'">
              <input v-model.number="form.repeatCount" type="number" min="1" style="width:50px; margin-left:8px;" />
              <label style="margin-left:4px;">{{ $t('event.timesAfter') }}</label>
            </template>
            <input v-if="form.repeatEnd==='日期'" v-model="form.repeatUntil" type="date" style="margin-left:8px; width:140px;" />
          </div>
          <div v-if="form.repeatType !== '不重复'" class="exdate-row" style="margin-top:10px;">
            <label style="font-size:13px; color:var(--text-secondary);">{{ $t('event.exdates') }}</label>
            <div class="exdate-list">
              <span v-for="(d, i) in form.exdates" :key="d" class="reminder-chip">
                {{ d }}
                <button type="button" class="chip-btn" @click="form.exdates.splice(i,1)"><X :size="14" /></button>
              </span>
            </div>
            <div class="exdate-add">
              <input v-model="exdateInput" type="date" />
              <button type="button" class="btn-sm" @click="addExdate">{{ $t('event.addExdate') }}</button>
            </div>
          </div>
        </div>

        <!-- Attachments -->
        <div class="section-block">
          <h4 class="section-title">{{ $t('event.attachments') }}</h4>
          <div v-for="(a, i) in form.attachments" :key="i" class="reminder-chip">
            <span class="reminder-text">{{ a.name || a.url }}</span>
            <button type="button" class="chip-btn" @click="form.attachments.splice(i,1)"><X :size="14" /></button>
          </div>
          <div style="margin-top:8px; display:flex; gap:8px;">
            <button type="button" class="btn-sm" @click="addAttachment('file')">{{ $t('event.addFile') }}</button>
            <button type="button" class="btn-sm" @click="addAttachment('url')">{{ $t('event.addLink') }}</button>
          </div>
        </div>

        <div class="form-actions">
          <button type="submit" class="btn-primary" :disabled="saving">
            <Save :size="18" v-if="!saving" />
            <span v-else class="spinning-icon">⏳</span>
            {{ saving ? $t('event.saving') : $t('event.save') }}
          </button>
          <button v-if="isModal" type="button" class="btn-cancel" @click="$emit('close')">{{ $t('event.cancel') }}</button>
          <router-link v-else to="/calendar" class="btn-cancel">{{ $t('event.cancel') }}</router-link>
        </div>
      </form>
      <div v-if="dragging" class="drop-overlay"><svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="var(--brand)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg><span>{{ $t('event.dropOverlay') }}</span></div>

      <!-- URL 输入弹窗 -->
      <transition name="modal">
        <div v-if="showUrlDialog" class="modal-overlay" @click.self="cancelUrl">
          <div class="modal-card" style="max-width:420px;">
            <div class="modal-header"><h3>{{ $t('event.urlTitle') }}</h3><button type="button" class="btn-close-circle" @click="cancelUrl"><X :size="20" /></button></div>
            <div class="modal-body">
              <div class="form-group">
                <label>{{ $t('event.urlLabel') }}</label>
                <input v-model="urlInput" placeholder="https://example.com/file.pdf" @keyup.enter="confirmUrl" autofocus />
              </div>
            </div>
            <div class="modal-footer">
              <button type="button" class="btn-cancel" @click="cancelUrl" style="padding:8px 24px;">{{ $t('event.cancel') }}</button>
              <button type="button" class="btn-primary" @click="confirmUrl" :disabled="!urlInput.trim()" style="padding:8px 24px;border:none;">{{ $t('event.confirm') }}</button>
            </div>
          </div>
        </div>
      </transition>
    </div>
  </div>
</template>

<script>
import { t as tr } from '../i18n.js'
import { presetLabel } from '../utils/reminderPresets.js'
import { Save, MapPin, Pencil, X, Sparkles } from 'lucide-vue-next'
import api from '../api.js'

export default {
  components: { Save, MapPin, Pencil, X, Sparkles },
  props: ['visible', 'eventId', 'isModal'],
  data: () => ({
    form: { summary: '', description: '', categories: '', location: '', dtstart: '', dtend: '', allDay: false,
      reminders: [], repeatType: '不重复', repeatInterval: 1, repeatByDay: 'MO', repeatByMonthDay: 1,
      repeatEnd: '永不结束', repeatCount: 5, exdates: [], attachments: [] },
    saving: false, isNew: true, loadedUid: '',
    focusedField: null,
    reminderForm: null,
    editingReminderIdx: -1,
    exdateInput: '',
    presetReminders: [],
    presetAlldayReminders: [],
    defaultReminders: [],
    defaultAlldayReminders: [],
    presetChoice: '',
    showUrlDialog: false,
    urlInput: '',
    dragging: false,
    _dragCount: 0,
    suggesting: false,
    suggestions: [],
  }),
  computed: {
    availablePresets() {
      return this.form.allDay ? this.presetAlldayReminders : this.presetReminders
    },
  },
  async created() {
    try {
      const [normal, allday, defaults, alldayDefaults] = await Promise.all([
        api.getSetting('preset_reminders'),
        api.getSetting('preset_allday_reminders'),
        api.getSetting('default_reminders'),
        api.getSetting('default_allday_reminders'),
      ])
      const parse = v => String(v || '').split(';').map(s => s.trim()).filter(Boolean)
      this.presetReminders = parse(normal?.value)
      this.presetAlldayReminders = parse(allday?.value)
      this.defaultReminders = parse(defaults?.value)
      this.defaultAlldayReminders = parse(alldayDefaults?.value)
      if (this.isNew) this.$nextTick(() => this.applyDefaultReminders())
    } catch(e) { /* 使用预设失败不影响手动添加 */ }
  },
  watch: {
    'form.allDay'(newVal) {
      if (newVal) {
        if (this.form.dtstart && this.form.dtstart.includes('T')) this.form.dtstart = this.form.dtstart.split('T')[0]
        if (this.form.dtend && this.form.dtend.includes('T')) this.form.dtend = this.form.dtend.split('T')[0]
      } else {
        if (this.form.dtstart && !this.form.dtstart.includes('T')) this.form.dtstart = this.form.dtstart + 'T08:00'
        if (this.form.dtend && !this.form.dtend.includes('T')) this.form.dtend = this.form.dtend + 'T08:00'
      }
      if (this.isNew && !this.form.reminders.length) this.applyDefaultReminders()
    },
    visible: {
      immediate: true,
      handler(val) {
        if (val) this.init()
      }
    },
    eventId: {
      immediate: true,
      handler(val) {
        if (val) this.init()
      }
    }
  },
  beforeUnmount() {
    document.removeEventListener('dragenter', this._onGlobalDragEnter)
    document.removeEventListener('dragover', this._onGlobalDragOver)
    document.removeEventListener('dragleave', this._onGlobalDragLeave)
    document.removeEventListener('drop', this._onGlobalDrop)
  },
  methods: {
    presetLabel(raw) { return presetLabel(raw) },
    async init() {
      const uid = this.eventId || this.$route.params.uid
      if (uid) {
        this.isNew = false; this.loadedUid = uid
        try {
          const e = await api.getEvent(uid)
          const formatForInput = (raw, isAllDay) => {
            if (!raw) return ''
            if (isAllDay || raw.length <= 8) return `${raw.substring(0,4)}-${raw.substring(4,6)}-${raw.substring(6,8)}`
            return `${raw.substring(0,4)}-${raw.substring(4,6)}-${raw.substring(6,8)}T${raw.substring(9,11)}:${raw.substring(11,13)}`
          }
          const allDay = e.all_day || (e.dtstart && e.dtstart.length <= 8)
          this.form = {
            summary: e.summary || '',
            description: e.description || '',
            categories: e.categories || '',
            location: e.location || '',
            dtstart: formatForInput(e.dtstart, allDay),
            dtend: allDay && e.dtend ? (() => {
              const raw = e.dtend
              if (raw.length <= 8) {
                const d = new Date(parseInt(raw.substring(0,4)), parseInt(raw.substring(4,6))-1, parseInt(raw.substring(6,8)))
                d.setDate(d.getDate() - 1)
                return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`
              }
              return formatForInput(raw, false)
            })() : formatForInput(e.dtend, false),
            allDay,
            reminders: (e.reminders || []).map(r => {
              const trig = r.TRIGGER || ''
              let triggerType = 'before', triggerValue = 15, triggerUnit = 'M'
              if (trig.startsWith('-P')) {
                const m = trig.match(/-P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?/)
                if (m) {
                  const d = parseInt(m[1]||'0'), h = parseInt(m[2]||'0'), min = parseInt(m[3]||'0')
                  triggerValue = d * 1440 + h * 60 + min
                  if (d > 0 && h === 0 && min === 0) triggerUnit = 'D'
                  else if (h > 0 && min === 0) triggerUnit = 'H'
                  else triggerUnit = 'M'
                }
              } else if (trig.startsWith('PT')) {
                triggerType = 'after'
                const m = trig.match(/PT(?:(\d+)H)?(?:(\d+)M)?/)
                if (m) triggerValue = parseInt(m[1]||'0')*60 + parseInt(m[2]||'0')
              }
              return { action: r.ACTION || 'DISPLAY', triggerType, triggerValue, triggerUnit,
                triggerDesc: (triggerType === 'before' ? tr('msg.before') : tr('msg.after')) + triggerValue + tr('msg.minutes') }
            }),
            repeatType: '不重复', repeatInterval: 1, repeatByDay: 'MO', repeatByMonthDay: 1,
            repeatEnd: '永不结束', repeatCount: 5, repeatUntil: '', exdates: e.exdates || [],
            attachments: (e.attachments || []).map(a => ({
              name: a.name || a.filename || tr('common.attachment'), url: a.url || a.raw || '',
              ...(a.filepath ? { filepath: a.filepath, fmttype: a.fmttype } : {})
            })),
          }
          if (e.rrule) {
            const parts = {}
            e.rrule.split(';').forEach(p => { const [k,v] = p.split('='); parts[k.toUpperCase()] = v })
            if (parts.FREQ === 'DAILY') this.form.repeatType = '每日'
            else if (parts.FREQ === 'WEEKLY') { this.form.repeatType = '每周'; this.form.repeatByDay = (parts.BYDAY||'MO').split(',')[0] }
            else if (parts.FREQ === 'MONTHLY') { this.form.repeatType = '每月'; this.form.repeatByMonthDay = parseInt(parts.BYMONTHDAY||'1') }
            else if (parts.FREQ === 'YEARLY') this.form.repeatType = '每年'
            this.form.repeatInterval = parseInt(parts.INTERVAL || '1')
            if (parts.COUNT) { this.form.repeatEnd = '次数'; this.form.repeatCount = parseInt(parts.COUNT) }
            else if (parts.UNTIL) {
              this.form.repeatEnd = '日期'
              this.form.repeatUntil = `${parts.UNTIL.substring(0,4)}-${parts.UNTIL.substring(4,6)}-${parts.UNTIL.substring(6,8)}`
            }
          }
        } catch(e) {}
      } else {
        this.isNew = true; this.loadedUid = '';
        this.form = { summary: '', description: '', categories: '', location: '', dtstart: '', dtend: '', allDay: false,
          reminders: [], repeatType: '不重复', repeatInterval: 1, repeatByDay: 'MO', repeatByMonthDay: 1,
          repeatEnd: '永不结束', repeatCount: 5, repeatUntil: '', exdates: [], attachments: [] }
        this.applyDefaultReminders()
      }
      document.removeEventListener('dragenter', this._onGlobalDragEnter)
      document.removeEventListener('dragover', this._onGlobalDragOver)
      document.removeEventListener('dragleave', this._onGlobalDragLeave)
      document.removeEventListener('drop', this._onGlobalDrop)
      document.addEventListener('dragenter', this._onGlobalDragEnter)
      document.addEventListener('dragover', this._onGlobalDragOver)
      document.addEventListener('dragleave', this._onGlobalDragLeave)
      document.addEventListener('drop', this._onGlobalDrop)
    },

    async suggestTimes() {
      const base = this.form.dtstart ? new Date(this.form.dtstart) : new Date()
      if (isNaN(base.getTime())) return window.showToast(tr('msg.enter_start_time_first'), 'warning')
      const from = `${base.getFullYear()}-${String(base.getMonth()+1).padStart(2,'0')}-${String(base.getDate()).padStart(2,'0')}`
      const endDate = new Date(base)
      endDate.setDate(endDate.getDate() + 6)
      const to = `${endDate.getFullYear()}-${String(endDate.getMonth()+1).padStart(2,'0')}-${String(endDate.getDate()).padStart(2,'0')}`
      const startTime = new Date(this.form.dtstart)
      const endTime = new Date(this.form.dtend)
      let duration = 60
      if (!isNaN(startTime.getTime()) && !isNaN(endTime.getTime()) && endTime > startTime) {
        duration = Math.round((endTime - startTime) / 60000)
      }
      duration = Math.max(15, Math.min(480, duration))
      this.suggesting = true
      try {
        const res = await api.suggestEventTimes({ date_from: from, date_to: to, duration, limit: 6 })
        this.suggestions = res.items || []
        if (!this.suggestions.length) window.showToast(tr('msg.no_sufficient_free_time_found_in_the_next_week'), 'info')
      } catch (e) {
        window.showToast(e.message || tr('msg.failed_to_get_suggested_times'), 'error')
      } finally {
        this.suggesting = false
      }
    },
    applySuggestion(slot) {
      this.form.dtstart = slot.start.replace(' ', 'T')
      this.form.dtend = slot.end.replace(' ', 'T')
      this.suggestions = []
      window.showToast(tr('msg.suggested_time_filled_in'), 'success')
    },

    async save() {
      if (!this.form.summary || !this.form.dtstart || !this.form.dtend) return window.showToast(tr('msg.fill_in_all_required_fields'), 'warning')
      const start = new Date(this.form.dtstart)
      const end = new Date(this.form.dtend)
      if (start > end) return window.showToast(tr('msg.end_time_cannot_be_earlier_than_start_time'), 'warning')
      this.saving = true
      try {
        const freqMap = { '每日':'DAILY','每周':'WEEKLY','每月':'MONTHLY','每年':'YEARLY' }
        let rrule = ''
        if (this.form.repeatType !== '不重复') {
          rrule = `FREQ=${freqMap[this.form.repeatType]};INTERVAL=${this.form.repeatInterval}`
          if (this.form.repeatType === '每周') rrule += `;BYDAY=${this.form.repeatByDay}`
          if (this.form.repeatType === '每月') rrule += `;BYMONTHDAY=${this.form.repeatByMonthDay}`
          if (this.form.repeatEnd === '次数') rrule += `;COUNT=${this.form.repeatCount}`
          else if (this.form.repeatEnd === '日期' && this.form.repeatUntil) rrule += `;UNTIL=${this.form.repeatUntil.replace(/-/g,'')}T235959Z`
        }
        const data = {
          summary: this.form.summary,
          dtstart: this.form.dtstart,
          dtend: this.form.dtend,
          all_day: this.form.allDay,
          description: this.form.description,
          location: this.form.location,
          categories: this.form.categories,
          rrule,
          exdates: this.form.exdates,
          reminders: this.form.reminders.map(r => ({
            action: r.action,
            trigger_type: r.triggerType,
            trigger_value: r.triggerValue,
            trigger_unit: r.triggerUnit,
          })),
          attachments: this.form.attachments.map(a => {
            const o = { name: a.name, url: a.url }
            if (a.filepath) { o.filepath = a.filepath; o.fmttype = a.fmttype }
            return o
          }),
        }
        if (this.isNew) {
          await api.createEvent(data)
          window.showToast(tr('msg.event_created'), 'success')
        } else {
          await api.updateEvent(this.loadedUid, data)
          window.showToast(tr('msg.event_updated'), 'success')
        }
        if (this.isModal) this.$emit('save')
        else this.$router.push('/calendar')
      } catch(e) { window.showToast(tr('msg.saveFailedPrefix') + (e.message || e), 'error') } finally { this.saving = false }
    },

    addReminder() {
      this.reminderForm = { action: 'DISPLAY', triggerType: 'before', triggerValue: 15, triggerUnit: 'M' }
      this.editingReminderIdx = -1
    },
    editReminder(idx) {
      const r = this.form.reminders[idx]
      this.reminderForm = { action: r.action, triggerType: r.triggerType, triggerValue: r.triggerValue, triggerUnit: r.triggerUnit }
      this.editingReminderIdx = idx
    },
    confirmReminder() {
      const rf = this.reminderForm
      const totalMin = rf.triggerUnit === 'D' ? rf.triggerValue * 1440 : rf.triggerUnit === 'H' ? rf.triggerValue * 60 : rf.triggerValue
      const trigDesc = rf.triggerType === 'before' ? tr('msg.before') + totalMin + tr('msg.minutes') : tr('msg.after') + totalMin + tr('msg.minutes')
      const entry = { action: rf.action, triggerDesc: trigDesc, triggerType: rf.triggerType, triggerValue: totalMin, triggerUnit: rf.triggerUnit }
      if (this.editingReminderIdx >= 0) {
        this.form.reminders[this.editingReminderIdx] = entry
      } else {
        this.form.reminders.push(entry)
      }
      this.reminderForm = null
      this.editingReminderIdx = -1
    },
    onRepeatChange() {
      if (this.form.repeatType === '不重复') {
        this.form.repeatInterval = 1
        this.form.exdates = []
      }
    },
    labelToReminder(label) {
      if (label === '日程发生时') return { minutes: 0, after: false }
      const allday = label.match(/^(?:(\d+)天前)?上午9点$/)
      if (allday) {
        const days = parseInt(allday[1] || '0')
        return days === 0 ? { minutes: 540, after: true } : { minutes: days * 1440 - 540, after: false }
      }
      const m = label.match(/(?:(\d+)天)?(?:(\d+)小时)?(?:(\d+)分钟)?/)
      if (!m) return null
      return {
        minutes: parseInt(m[1] || '0') * 1440 + parseInt(m[2] || '0') * 60 + parseInt(m[3] || '0'),
        after: false,
      }
    },
    applyDefaultReminders() {
      if (this.form.reminders.length) return
      const labels = this.form.allDay ? this.defaultAlldayReminders : this.defaultReminders
      labels.forEach(label => {
        const parsed = this.labelToReminder(label)
        if (parsed) {
          this.form.reminders.push({
            action: 'DISPLAY', triggerType: parsed.after ? 'after' : 'before',
            triggerValue: parsed.minutes, triggerUnit: 'M', triggerDesc: presetLabel(label),
          })
        }
      })
    },
    applyPreset() {
      const label = this.presetChoice
      this.presetChoice = ''
      const parsed = this.labelToReminder(label)
      if (!parsed) return
      this.form.reminders.push({
        action: 'DISPLAY', triggerType: parsed.after ? 'after' : 'before',
        triggerValue: parsed.minutes, triggerUnit: 'M', triggerDesc: presetLabel(label),
      })
    },
    addExdate() {
      if (!this.exdateInput) return window.showToast(tr('msg.select_an_exception_date'), 'warning')
      if (!this.form.exdates.includes(this.exdateInput)) this.form.exdates.push(this.exdateInput)
      this.exdateInput = ''
    },
    addAttachment(type) {
      if (type === 'file') {
        this._pickFile()
      } else {
        this.showUrlDialog = true
        this.urlInput = ''
      }
    },
    addFilesAsAttachments(files) {
      for (const file of files) {
        const reader = new FileReader()
        reader.onload = (e) => {
          this.form.attachments.push({ url: e.target.result, name: file.name })
        }
        reader.readAsDataURL(file)
      }
    },
    _pickFile() {
      const input = document.createElement('input')
      input.type = 'file'
      input.onchange = () => {
        if (input.files[0]) {
          const reader = new FileReader()
          reader.onload = (e) => {
            this.form.attachments.push({ url: e.target.result, name: input.files[0].name })
          }
          reader.readAsDataURL(input.files[0])
        }
      }
      input.click()
    },
    onFileDrop(e) {
      this.dragging = false
      this._dragCount = 0
      const files = e.dataTransfer.files
      if (files.length) this.addFilesAsAttachments(files)
    },
    openUrlDialog() {
      this.showUrlDialog = true
      this.urlInput = ''
    },
    confirmUrl() {
      const url = this.urlInput.trim()
      if (url) {
        this.form.attachments.push({ url, name: url.split('/').pop() || tr('common.link') })
        this.showUrlDialog = false
        this.urlInput = ''
      }
    },
    cancelUrl() {
      this.showUrlDialog = false
      this.urlInput = ''
    },
    _onGlobalDragEnter(e) {
      if (e.dataTransfer.types?.includes('Files')) {
        e.preventDefault() // 关键：阻止默认行为
        this._dragCount++
        this.dragging = true
      }
    },
    _onGlobalDragLeave() {
      this._dragCount--
      if (this._dragCount <= 0) { this._dragCount = 0; this.dragging = false }
    },
    _onGlobalDrop(e) {
      this._dragCount = 0
      this.dragging = false
      if (e.dataTransfer.files?.length) {
        e.preventDefault() // 关键：阻止默认行为
        this.addFilesAsAttachments(e.dataTransfer.files)
      }
    },
    _onGlobalDragOver(e) {
      e.preventDefault() // 必须阻止 dragover 才能触发 drop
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

.checkbox-row { margin-top: -12px; }
.checkbox-label { display: flex; align-items: center; gap: 10px; cursor: pointer; color: var(--text-primary) !important; font-weight: 500; }
.checkbox-label input { width: 18px; height: 18px; cursor: pointer; }

.input-with-icon { position: relative; }
.inner-icon { position: absolute; left: 12px; top: 50%; transform: translateY(-50%); color: var(--text-tertiary); }
.input-with-icon input { padding-left: 36px; }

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
.section-title { font-size: 15px; font-weight: 700; margin: 0 0 12px; display: flex; align-items: center; gap: 8px; color: var(--text-primary); }
.reminder-chip { display: inline-flex; align-items: center; gap: 6px; background: var(--bg-hover); border-radius: var(--radius-md); padding: 4px 10px; margin: 4px 6px 4px 0; font-size: 13px; }
.chip-btn { background: none; border: none; cursor: pointer; color: var(--text-tertiary); padding: 2px; display: inline-flex; transition: color .15s; }
.chip-btn:hover { color: var(--text-primary); }
.reminder-form { background: var(--bg-card); border: 1px solid var(--border-base); border-radius: var(--radius-md); padding: 20px; margin-top: 12px; box-shadow: var(--shadow-md); display: flex; flex-direction: column; gap: 16px; }
.rf-row { display: flex; align-items: center; gap: 12px; }
.rf-row label { margin-bottom: 0; white-space: nowrap; min-width: 40px; }
.rf-row select, .rf-row input { 
  padding: 8px 12px; border: 1px solid var(--border-input); border-radius: 6px; 
  background: #fafafa; font-size: 14px; transition: all .2s; outline: none;
}
.rf-row select:focus, .rf-row input:focus { border-color: var(--brand); background: white; box-shadow: 0 0 0 3px var(--brand-ring); }
.rf-actions { display: flex; gap: 12px; justify-content: flex-end; margin-top: 4px; border-top: 1px solid var(--border-base); padding-top: 16px; }

.section-block select { padding: 8px 12px; border: 1px solid var(--border-input); border-radius: 6px; background: #fafafa; font-size: 14px; transition: .2s; }
.section-block select:focus { border-color: var(--brand); background: white; }

.attachment-row { display: flex; align-items: center; gap: 10px; margin-top: 8px; }

.drop-overlay { position:fixed; top:0; left:0; width:100%; height:100%; background:rgba(0,0,0,0.4); display:flex; flex-direction:column; align-items:center; justify-content:center; z-index:9999; gap:16px; backdrop-filter:blur(4px); }
.drop-overlay span { font-size:18px; font-weight:600; color:var(--brand); }

.modal-overlay { position:fixed; top:0; left:0; width:100%; height:100%; background:rgba(0,0,0,0.4); display:flex; align-items:center; justify-content:center; z-index:5000; backdrop-filter:blur(8px); }
.modal-card { background:white; border-radius:var(--radius-xl); width:100%; max-width:500px; max-height:90vh; overflow-y:auto; box-shadow:var(--shadow-xl); border:1px solid var(--glass-border); }
.modal-header { padding:24px 32px; border-bottom:1px solid var(--border-base); display:flex; justify-content:space-between; align-items:center; position:relative; }
.modal-header h3 { margin:0; font-size:18px; font-weight:700; color:var(--text-primary); }
.modal-body { padding:24px 32px; display:flex; flex-direction:column; gap:16px; }
.modal-footer { padding:20px 32px; border-top:1px solid var(--border-base); display:flex; gap:12px; justify-content:flex-end; }
.btn-close-circle { background:transparent; border:none; padding:4px; color:var(--text-tertiary); cursor:pointer; transition:.2s; display:flex; }
.btn-close-circle:hover { color:var(--text-primary); transform:rotate(90deg); }
.form-group { display:flex; flex-direction:column; gap:6px; }
.form-group label { font-size:13px; font-weight:600; color:var(--text-secondary); }
.form-group input { padding:10px 12px; border:1px solid var(--border-input); border-radius:var(--radius-md); font-size:14px; background:#fafafa; transition:all .2s; outline:none; }
.form-group input:focus { border-color:var(--brand); background:white; box-shadow:0 0 0 3px var(--brand-ring); }
.btn-primary { padding:8px 24px; background:var(--brand); color:white; border:none; border-radius:var(--radius-md); font-size:14px; font-weight:600; cursor:pointer; transition:all .2s; }
.btn-primary:hover { filter:brightness(1.1); }
.btn-primary:disabled { opacity:0.5; cursor:not-allowed; }
.exdate-row { display:flex; flex-direction:column; gap:8px; }
.exdate-list { display:flex; flex-wrap:wrap; gap:6px; }
.exdate-add { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
.exdate-add input { padding:8px 10px; border:1px solid var(--border-input); border-radius:var(--radius-sm); font-size:13px; background:#fafafa; }
.preset-select { padding:8px 10px; border:1px solid var(--border-input); border-radius:var(--radius-sm); font-size:13px; background:#fafafa; color:var(--text-primary); max-width:180px; }
.suggest-row { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
.suggest-hint { font-size:12px; color:var(--text-tertiary); }
.suggest-list { display:flex; flex-wrap:wrap; gap:8px; margin-top:10px; }
.suggest-chip { border:1px solid var(--brand-ring); background:var(--bg-info); color:var(--brand); border-radius:20px; padding:7px 12px; font-size:13px; cursor:pointer; transition:all .2s; }
.suggest-chip:hover { background:var(--brand); color:white; }
</style>
