<script setup>
import { RouterLink, RouterView } from 'vue-router'
</script>

<template>
  <div class="app">
    <header class="topbar">
      <div class="topbar-inner">
        <RouterLink to="/" class="brand">
          <span class="brand-mark" aria-hidden="true"></span>
          <span>sbom-impact</span>
        </RouterLink>
        <nav class="nav" aria-label="主导航">
          <RouterLink to="/" class="nav-link" exact-active-class="active">项目</RouterLink>
          <RouterLink to="/report" class="nav-link" active-class="active">影响面报告</RouterLink>
        </nav>
      </div>
    </header>
    <main class="container">
      <RouterView />
    </main>
  </div>
</template>
