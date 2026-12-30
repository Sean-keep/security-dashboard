// 防漏注册：模板里用到的每个 <el-*> 必须在 src/main.js 按需注册，
// 漏了页面上就是未知元素、控件直接消失（2026-12-30 定时报告的
// el-time-picker 就这么不见了，构建还不报错）。
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'

const root = new URL('..', import.meta.url).pathname
const main = readFileSync(join(root, 'src/main.js'), 'utf8')
const used = new Set()
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) walk(p)
    else if (name.endsWith('.vue')) {
      for (const m of readFileSync(p, 'utf8').matchAll(/<el-([a-z-]+)/g)) used.add(m[1])
    }
  }
}
walk(join(root, 'src'))
const pascal = (k) => 'El' + k.split('-').map((w) => w[0].toUpperCase() + w.slice(1)).join('')
const missing = [...used].filter((k) => !main.includes(pascal(k)))
if (missing.length) {
  console.error(`main.js 未注册 Element Plus 组件: ${missing.map((k) => 'el-' + k).join(', ')}`)
  process.exit(1)
}
console.log(`el-* 组件注册核对通过（${used.size} 个）`)
