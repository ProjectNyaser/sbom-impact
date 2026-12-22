import { createRouter, createWebHistory } from 'vue-router'
import ProjectList from './views/ProjectList.vue'
import Report from './views/Report.vue'
import Snapshots from './views/Snapshots.vue'

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes: [
    { path: '/', name: 'projects', component: ProjectList },
    { path: '/report', name: 'report', component: Report },
    { path: '/projects/:id/snapshots', name: 'snapshots', component: Snapshots },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})

export default router
