import { createApp } from 'vue'
import App from './App.vue'
import router from './router/index.js'
import { startReminderCheck } from './services/reminder.js'
import { showToast } from './utils/toast.js'
import { showConfirm } from './utils/confirm.js'
import { showPrompt } from './utils/prompt.js'
import './theme.css'
import { applySavedLocale, t, translateText, i18nState, setDevMode } from './i18n.js'

applySavedLocale()

window.showToast = showToast
window.showConfirm = showConfirm
window.showPrompt = showPrompt

function applySavedTheme() {
  try {
    const saved = localStorage.getItem('theme_hsl')
    if (saved) {
      const { h, s, l } = JSON.parse(saved)
      const root = document.documentElement
      root.style.setProperty('--brand-hue', h + 'deg')
      root.style.setProperty('--brand-sat', s + '%')
      root.style.setProperty('--brand-lit', l + '%')
    }
  } catch(e) {}
}
applySavedTheme()

const app = createApp(App)
app.mixin({ methods: { $t: t, $tr: translateText } })
app.use(router).mount('#app')

window.addEventListener('keydown', (e) => {
  if (e.ctrlKey && e.altKey && e.shiftKey && e.key.toLowerCase() === 'd') {
    e.preventDefault()
    setDevMode(!i18nState.devMode)
    window.showToast(i18nState.devMode ? 'Developer mode enabled' : 'Developer mode disabled', 'success')
  }
})

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js', { updateViaCache: 'none' })
  })
}

startReminderCheck()
