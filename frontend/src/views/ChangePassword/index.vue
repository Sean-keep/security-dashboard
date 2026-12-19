<template>
  <div class="change-password-container">
    <el-card class="change-password-card" shadow="always">
      <div class="header">
        <h2 class="title">修改密码</h2>
        <p class="subtitle">
          {{ userStore.mustChangePassword
            ? '首次登录 / 密码已被重置，修改密码后才能进入系统'
            : '修改当前账号的登录密码' }}
        </p>
      </div>

      <el-alert
        v-if="userStore.mustChangePassword"
        type="warning"
        :closable="false"
        show-icon
        title="改密完成前，系统其它功能不可用（后端强制，非仅界面限制）"
        class="mb-16"
      />

      <el-form ref="formRef" :model="form" :rules="rules" size="large" label-position="top">
        <el-form-item label="原密码" prop="old_password">
          <el-input v-model="form.old_password" type="password" show-password clearable placeholder="请输入原密码" />
        </el-form-item>
        <el-form-item label="新密码" prop="new_password">
          <el-input v-model="form.new_password" type="password" show-password clearable placeholder="至少 8 位，含字母和数字" />
        </el-form-item>
        <el-form-item label="确认新密码" prop="confirm_password">
          <el-input
            v-model="form.confirm_password"
            type="password"
            show-password
            clearable
            placeholder="再输入一次新密码"
            @keyup.enter="submit"
          />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" class="submit-btn" :loading="loading" @click="submit">
            确认修改
          </el-button>
        </el-form-item>
      </el-form>

      <div class="footer-actions">
        <el-button text @click="logout">退出登录 / 换个账号</el-button>
      </div>
    </el-card>
  </div>
</template>

<script setup>
import { ref, reactive } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus/es/components/message/index'
import { auth } from '@/api'
import { useUserStore } from '@/store/user'

const router = useRouter()
const userStore = useUserStore()
const formRef = ref()
const loading = ref(false)
const form = reactive({ old_password: '', new_password: '', confirm_password: '' })

// 与后端密码策略（app/core/policy.py）对齐的前端预检：至少 8 位、含字母和数字。
// 后端还会拒绝常见弱口令并返回具体原因，拦截器会弹窗，这里不重复实现名单。
const validateStrength = (rule, value, callback) => {
  if (!value) return callback(new Error('请输入新密码'))
  if (value.length < 8) return callback(new Error('密码至少 8 位'))
  if (!/[A-Za-z]/.test(value) || !/\d/.test(value)) {
    return callback(new Error('密码须同时包含字母和数字'))
  }
  if (value === form.old_password) return callback(new Error('新密码不能与原密码相同'))
  callback()
}
const validateConfirm = (rule, value, callback) => {
  if (value !== form.new_password) callback(new Error('两次密码不一致'))
  else callback()
}
const rules = {
  old_password: [{ required: true, message: '请输入原密码', trigger: 'blur' }],
  new_password: [{ validator: validateStrength, trigger: 'blur' }],
  confirm_password: [
    { required: true, message: '请确认新密码', trigger: 'blur' },
    { validator: validateConfirm, trigger: 'blur' },
  ],
}

const submit = async () => {
  if (!formRef.value) return
  try {
    await formRef.value.validate()
  } catch {
    return
  }
  loading.value = true
  try {
    await auth.changePassword({
      old_password: form.old_password,
      new_password: form.new_password,
    })
    // 清掉持久化的强制改密标志，否则路由守卫会把人又拦回本页
    userStore.clearMustChangePassword()
    ElMessage.success('密码修改成功')
    router.push('/dashboard')
  } catch {
    // 拦截器已弹窗（原密码错误 / 弱口令原因等）
  } finally {
    loading.value = false
  }
}

const logout = async () => {
  await userStore.logout()
  router.push('/login')
}
</script>

<style scoped>
.change-password-container {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: linear-gradient(135deg, #0a0a1a 0%, #1a1a3a 100%);
}
.change-password-card {
  width: 400px;
  max-width: 92vw;
  padding: 20px 30px;
  border-radius: 12px;
}
.header { text-align: center; margin-bottom: 20px; }
.title { font-size: 22px; color: var(--el-text-color-primary); margin: 0 0 6px; font-weight: 600; }
.subtitle { font-size: 13px; color: var(--el-text-color-secondary); margin: 0; }
.mb-16 { margin-bottom: 16px; }
.submit-btn { width: 100%; }
.footer-actions { text-align: center; }
</style>
