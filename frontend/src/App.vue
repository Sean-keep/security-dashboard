<template>
  <!-- density（表格密度）走 el-config-provider，不能写死在 app.use(ElementPlus, { size }) ——
       那个只在启动时读一次，改了不生效。locale / z-index 原来由全量安装的
       app.use(ElementPlus, { locale: zhCn, zIndex: 3000 }) 提供，组件改按需
       注册后改由这里注入，值保持不变。 -->
  <el-config-provider :size="ui.density" :locale="zhCn" :z-index="3000">
    <router-view />
  </el-config-provider>
</template>

<script setup>
import zhCn from 'element-plus/dist/locale/zh-cn.mjs'
import { useUiStore } from '@/store/ui'

const ui = useUiStore()
</script>
