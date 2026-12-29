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
      { path: '', component: Dashboard, meta: { title: '概览', titleKey: 'route.dashboard' } },
      { path: 'contacts', component: ContactsList, meta: { title: '联系人', titleKey: 'route.contacts' } },
      { path: 'contacts/new', component: ContactEdit, meta: { title: '新建联系人', titleKey: 'route.contactNew' } },
      { path: 'contacts/:uid/edit', component: ContactEdit, meta: { title: '编辑联系人', titleKey: 'route.contactEdit' } },
      { path: 'calendar', component: Calendar, meta: { title: '月视图', titleKey: 'route.calendar' } },
      { path: 'calendar/schedule', component: Schedule, meta: { title: '日程视图', titleKey: 'route.schedule' } },
      { path: 'calendar/new', component: CalendarEventEdit, meta: { title: '新建事件', titleKey: 'route.eventNew' } },
      { path: 'calendar/:uid/edit', component: CalendarEventEdit, meta: { title: '编辑事件', titleKey: 'route.eventEdit' } },
      { path: 'files', component: Files, meta: { title: '文件', titleKey: 'route.files' } },
      { path: 'settings', component: Settings, meta: { title: '设置', titleKey: 'route.settings' } },
      { path: 'users', component: UsersView, meta: { title: '用户管理', titleKey: 'route.users' } },
      { path: 'security', component: Security, meta: { title: '账号安全', titleKey: 'route.security' } },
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
