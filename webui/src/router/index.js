import { createRouter, createWebHashHistory } from 'vue-router'
import Login from '../views/Login.vue'
import AppLayout from '../components/AppLayout.vue'
import Dashboard from '../views/Dashboard.vue'
import ContactsList from '../views/ContactsList.vue'
import ContactEdit from '../views/ContactEdit.vue'
import Calendar from '../views/Calendar.vue'
import Schedule from '../views/Schedule.vue'
import CalendarEventEdit from '../views/CalendarEventEdit.vue'
import Files from '../views/Files.vue'
import Settings from '../views/Settings.vue'
import UsersView from '../views/Users.vue'
import Security from '../views/Security.vue'

const routes = [
  { path: '/login', component: Login },
  {
    path: '/',
    component: AppLayout,
    children: [
      { path: '', component: Dashboard, meta: { titleKey: 'route.dashboard' } },
      { path: 'contacts', component: ContactsList, meta: { titleKey: 'route.contacts' } },
      { path: 'contacts/new', component: ContactEdit, meta: { titleKey: 'route.contactNew' } },
      { path: 'contacts/:uid/edit', component: ContactEdit, meta: { titleKey: 'route.contactEdit' } },
      { path: 'calendar', component: Calendar, meta: { titleKey: 'route.calendar' } },
      { path: 'calendar/schedule', component: Schedule, meta: { titleKey: 'route.schedule' } },
      { path: 'calendar/new', component: CalendarEventEdit, meta: { titleKey: 'route.eventNew' } },
      { path: 'calendar/:uid/edit', component: CalendarEventEdit, meta: { titleKey: 'route.eventEdit' } },
      { path: 'files', component: Files, meta: { titleKey: 'route.files' } },
      { path: 'settings', component: Settings, meta: { titleKey: 'route.settings' } },
      { path: 'users', component: UsersView, meta: { titleKey: 'route.users' } },
      { path: 'security', component: Security, meta: { titleKey: 'route.security' } },
      { path: '/:pathMatch(.*)*', redirect: '/' },
    ],
  },
]

const router = createRouter({ history: createWebHashHistory(), routes })

router.beforeEach((to, from, next) => {
  const token = localStorage.getItem('token')
  if (to.path === '/login') { next(); return }
  if (!token) {
    next({ path: '/login', query: { redirect: to.fullPath } })
  } else {
    next()
  }
})

export default router
