import { createApp } from 'vue'
import { createPinia } from 'pinia'
// Element Plus 按需引入：只注册模板里实际用到的组件（全量 app.use(ElementPlus)
// 会把 cascader / tree / upload / calendar 等没用到的组件一起打进包）。
// 新增 el-* 组件时必须在这里补一行 import + 注册，否则页面上是未知元素、
// 控制台报 resolveComponent 警告。核对方法：
//   grep -rhoE '<el-[a-z-]+' src --include='*.vue' | sort -u
// ElMessage / ElMessageBox 是服务式 API，各文件自行按名 import，不在此注册。
// 注意走 es/components/<name>/index 子路径而不是包入口 'element-plus'：
// 入口是全量 re-export，具名导入时 tree-shaking 不彻底（实测多 ~150KB）。
import { ElAlert } from 'element-plus/es/components/alert/index'
import { ElAside } from 'element-plus/es/components/container/index'
import { ElAvatar } from 'element-plus/es/components/avatar/index'
import { ElBreadcrumb } from 'element-plus/es/components/breadcrumb/index'
import { ElBreadcrumbItem } from 'element-plus/es/components/breadcrumb/index'
import { ElButton } from 'element-plus/es/components/button/index'
import { ElCard } from 'element-plus/es/components/card/index'
import { ElCheckbox } from 'element-plus/es/components/checkbox/index'
import { ElCheckboxGroup } from 'element-plus/es/components/checkbox/index'
import { ElCol } from 'element-plus/es/components/col/index'
import { ElCollapse } from 'element-plus/es/components/collapse/index'
import { ElCollapseItem } from 'element-plus/es/components/collapse/index'
import { ElColorPicker } from 'element-plus/es/components/color-picker/index'
import { ElConfigProvider } from 'element-plus/es/components/config-provider/index'
import { ElContainer } from 'element-plus/es/components/container/index'
import { ElDatePicker } from 'element-plus/es/components/date-picker/index'
import { ElDescriptions } from 'element-plus/es/components/descriptions/index'
import { ElDescriptionsItem } from 'element-plus/es/components/descriptions/index'
import { ElDialog } from 'element-plus/es/components/dialog/index'
import { ElDivider } from 'element-plus/es/components/divider/index'
import { ElDropdown } from 'element-plus/es/components/dropdown/index'
import { ElDropdownItem } from 'element-plus/es/components/dropdown/index'
import { ElDropdownMenu } from 'element-plus/es/components/dropdown/index'
import { ElEmpty } from 'element-plus/es/components/empty/index'
import { ElForm } from 'element-plus/es/components/form/index'
import { ElFormItem } from 'element-plus/es/components/form/index'
import { ElHeader } from 'element-plus/es/components/container/index'
import { ElIcon } from 'element-plus/es/components/icon/index'
import { ElInput } from 'element-plus/es/components/input/index'
import { ElInputNumber } from 'element-plus/es/components/input-number/index'
import { ElLoading } from 'element-plus/es/components/loading/index'
import { ElMain } from 'element-plus/es/components/container/index'
import { ElMenu } from 'element-plus/es/components/menu/index'
import { ElMenuItem } from 'element-plus/es/components/menu/index'
import { ElOption } from 'element-plus/es/components/select/index'
import { ElPagination } from 'element-plus/es/components/pagination/index'
import { ElPopover } from 'element-plus/es/components/popover/index'
import { ElProgress } from 'element-plus/es/components/progress/index'
import { ElRadio } from 'element-plus/es/components/radio/index'
import { ElRadioButton } from 'element-plus/es/components/radio/index'
import { ElRadioGroup } from 'element-plus/es/components/radio/index'
import { ElResult } from 'element-plus/es/components/result/index'
import { ElRow } from 'element-plus/es/components/row/index'
import { ElSelect } from 'element-plus/es/components/select/index'
import { ElSkeleton } from 'element-plus/es/components/skeleton/index'
import { ElSubMenu } from 'element-plus/es/components/menu/index'
import { ElSwitch } from 'element-plus/es/components/switch/index'
import { ElTabPane } from 'element-plus/es/components/tabs/index'
import { ElTable } from 'element-plus/es/components/table/index'
import { ElTableColumn } from 'element-plus/es/components/table/index'
import { ElTabs } from 'element-plus/es/components/tabs/index'
import { ElTag } from 'element-plus/es/components/tag/index'
import { ElTimePicker } from 'element-plus/es/components/time-picker/index'
import { ElTimeline } from 'element-plus/es/components/timeline/index'
import { ElTimelineItem } from 'element-plus/es/components/timeline/index'
import { ElTooltip } from 'element-plus/es/components/tooltip/index'
// CSS 仍保留全量：逐组件引 theme-chalk/el-*.css 容易漏掉内部子组件
// （popper / overlay / scrollbar / message-box 等）的样式，漏了是视觉
// 事故而不是构建错误。全量 CSS 约 360KB（gzip 后小得多），JS 侧的
// 按需才是这次的主要收益；CSS 按需列为后续项。
import 'element-plus/dist/index.css'
// 深色变量表。界面管理切到 dark 时给 <html> 加 .dark，整套 --el-* 随之翻转。
// 不引入：切换时只剩组件局部样式会变成「半深不浅」的一片。
import 'element-plus/theme-chalk/dark/css-vars.css'
// 全局 token 与 Element Plus 覆盖。必须在 element-plus 样式之后引入，
// 这里的 --el-* 用法与 .el-card / .el-table 覆盖才能压过默认值。
// （此前该文件从未被 import，等于一整份全局样式是死代码。）
import './assets/styles/global.scss'
import router from './router'
import App from './App.vue'

const app = createApp(App)

// 图标不再全量注册（@element-plus/icons-vue 全量约 300 个图标）。
// 用到的图标在各 .vue 里按名 import，tree-shaking 只留用到的。
const components = [
  ElAlert, ElAside, ElAvatar, ElBreadcrumb, ElBreadcrumbItem, ElButton,
  ElCard, ElCheckbox, ElCheckboxGroup, ElCol, ElCollapse, ElCollapseItem,
  ElColorPicker, ElConfigProvider, ElContainer, ElDatePicker, ElDescriptions,
  ElDescriptionsItem, ElDialog, ElDivider, ElDropdown, ElDropdownItem,
  ElDropdownMenu, ElEmpty, ElForm, ElFormItem, ElHeader, ElIcon, ElInput,
  ElInputNumber, ElMain, ElMenu, ElMenuItem, ElOption, ElPagination,
  ElPopover, ElProgress, ElRadio, ElRadioButton, ElRadioGroup, ElResult, ElRow, ElSelect,
  ElSkeleton, ElSubMenu, ElSwitch, ElTabPane, ElTable, ElTableColumn, ElTabs,
  ElTag, ElTimePicker, ElTimeline, ElTimelineItem, ElTooltip,
]
for (const component of components) {
  app.component(component.name, component)
}
// v-loading 指令（全量安装时由 ElementPlus 插件注册，按需时要手动挂）
app.directive('loading', ElLoading.directive)

app.use(createPinia())
app.use(router)
// locale / size / zIndex 以前走 app.use(ElementPlus, {...})，现在由
// App.vue 的 <el-config-provider> 提供（size 本来就在那里动态控制）。
app.mount('#app')
