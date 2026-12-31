#!/usr/bin/env node
// 校验 frontend/package.json 与 package-lock.json 是否同步（评审 P0-1）。
//
// 为什么不用 `npm ci --dry-run`：实测 npm 10 对 lock 里多出的
// devDependencies（package.json 已删、lock 还留着）不报错，dry-run
// 照样 exit 0，查不出不同步。这里直接比对 package.json 的
// dependencies/devDependencies/optionalDependencies 与 lock 根条目
// packages[""] 的同名字段，任一多/少/版本范围不一致即非零退出。
//
// 用法：node scripts/check-lock-sync.mjs [frontend目录]
// 默认取脚本所在仓库的 frontend/。
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const frontendDir = resolve(process.argv[2] || join(scriptDir, '..', 'frontend'));

function readJson(name) {
  try {
    return JSON.parse(readFileSync(join(frontendDir, name), 'utf8'));
  } catch (err) {
    console.error(`❌ lock 同步检查：读不到 ${join(frontendDir, name)}（${err.message}）`);
    process.exit(1);
  }
}

const pkg = readJson('package.json');
const lock = readJson('package-lock.json');
const lockRoot = (lock.packages && lock.packages['']) || null;
if (!lockRoot) {
  console.error('❌ lock 同步检查：package-lock.json 缺 packages[""] 根条目（lockfileVersion 太旧？重跑 npm install --package-lock-only）');
  process.exit(1);
}

const FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies'];
const problems = [];
for (const field of FIELDS) {
  const want = pkg[field] || {};
  const have = lockRoot[field] || {};
  for (const [name, range] of Object.entries(want)) {
    if (!(name in have)) {
      problems.push(`${field}.${name} 在 package.json 是 ${range}，lock 根条目缺失`);
    } else if (have[name] !== range) {
      problems.push(`${field}.${name} 版本范围不一致：package.json=${range} lock=${have[name]}`);
    }
  }
  for (const name of Object.keys(have)) {
    if (!(name in want)) {
      problems.push(`${field}.${name} 只在 lock 根条目里（package.json 已删，lock 未重生成）`);
    }
  }
}

if (problems.length > 0) {
  console.error('❌ package.json 与 package-lock.json 不同步：');
  for (const p of problems) console.error(`   - ${p}`);
  console.error('   修复：在 frontend/ 跑 npm install --package-lock-only 后把新 lock 一起提交。');
  process.exit(1);
}
console.log('✅ package.json 与 package-lock.json 同步');
