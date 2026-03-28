<script setup lang="ts">
import { ref, computed, watch } from 'vue';
import {
  parseBigInt,
  formatBigInt,
  DEFAULT_PARAMS,
  computePublicKey,
  computeSharedSecret
} from '../logic/crypto';

// ============ 预设大质数 ============
const PRESET_PRIMES = [
  { label: '演示用 (23)', value: '23', bits: 5 },
  { label: '2048位 - RFC 3526 Group 14', value: '3231700607131100730071487668866995196044410266971548403213034542752465513886789089319720141152291346368871796092189801949411955915049092109508815238644828312063087736730099609175019775038965210679605763838406756827679221864261975616183809433847617047058164585203630504288757589154106580860755239912393038552191433338966834242068497478656456949485617603532632205807780565933102619270846031415025859286417711672594360371846185735759835115230164590440369761323328723122712568471082020972515710172693132346967854258065669793701650022842893065993876682041232626990403305720987152944475878708333169813876528226428092146064641738123823', bits: 2048 },
  { label: '3072位 - RFC 3526 Group 15', value: '0xffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff', bits: 3072 },
  { label: '4096位 - RFC 3526 Group 16', value: '0xffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a92108011a723c12a787e6d788719a10bdba5b2699c327186af4e23c1a946834b6150bda2583e9ca2ad44ce8dbbbc2db04de8ef92e8efc141fbecaa6287c59474e6bc05d99b2964fa090c3a2233ba186515be7ed1f612970cee2d7afb81bdd762170481cd0069127d5b05aa993b4ea988d8fddc186ffb7dc90a6c08f4df435c934063199ffffffffffffffff', bits: 4096 },
];

// ============ 公共参数 ============
const selectedPrime = ref(PRESET_PRIMES[0].value);
const customP = ref('');
const gInput = ref(formatBigInt(DEFAULT_PARAMS.g));
const isCustom = ref(false);

// 当前使用的 p 值
const p = computed(() => {
  if (isCustom.value) {
    return parseBigInt(customP.value) ?? DEFAULT_PARAMS.p;
  }
  return parseBigInt(selectedPrime.value) ?? DEFAULT_PARAMS.p;
});

const g = computed(() => parseBigInt(gInput.value) ?? DEFAULT_PARAMS.g);

// 格式化数字为省略形式（用于公式显示）
const formatEllipsis = (n: bigint | null, headLen: number = 6, tailLen: number = 4): string => {
  if (n === null) return '';
  const str = n.toString();
  if (str.length <= headLen + tailLen + 3) {
    return str;
  }
  return str.slice(0, headLen) + '...' + str.slice(-tailLen);
};

// 当选择预设质数时更新自定义输入
watch(selectedPrime, (newVal) => {
  if (!isCustom.value) {
    customP.value = newVal;
  }
});

// ============ 私钥和计算 ============
const privateKeyInput = ref('');
const privateKey = computed(() => parseBigInt(privateKeyInput.value));

// 公钥 A = g^s mod p
const publicKey = computed(() => {
  if (privateKey.value === null) return null;
  return computePublicKey(g.value, privateKey.value, p.value);
});

// ============ 对方公钥输入 ============
const receivedMessageInput = ref('');

// 解析对方消息中的 p, g, B（对方的公钥，复制的是 A）
const parsedReceived = computed(() => {
  const text = receivedMessageInput.value.trim();
  if (!text) return { p: null, g: null, B: null };

  // 尝试解析格式: "p=xxx, g=xxx, A=xxx" 或 "p=xxx, g=xxx, B=xxx"
  const pMatch = text.match(/p[=:]\s*(\d+)/i);
  const gMatch = text.match(/g[=:]\s*(\d+)/i);
  // A 是对方发送的公钥，解析后作为 B（对方的公钥）使用
  const bMatch = text.match(/[aAbB][=:](\s*[\da-fA-FxX]+)/i);

  // 如果找不到格式化的，尝试解析单个数字作为 B
  if (!pMatch && !gMatch && !bMatch) {
    const singleNum = parseBigInt(text);
    if (singleNum !== null) {
      return { p: null, g: null, B: singleNum };
    }
  }

  return {
    p: pMatch ? parseBigInt(pMatch[1]) : null,
    g: gMatch ? parseBigInt(gMatch[1]) : null,
    B: bMatch ? parseBigInt(bMatch[1]) : null,
  };
});

// ============ 共享密钥计算 ============
const sharedKey = computed(() => {
  const B = parsedReceived.value.B;
  if (B === null || privateKey.value === null) return null;
  return computeSharedSecret(B, privateKey.value, p.value);
});

// ============ 参数变化时重置 ============
watch([p, g], (newValues, oldValues) => {
  const [newP, newG] = newValues;
  const [oldP, oldG] = oldValues;
  
  // 只有当参数真正改变时才重置（防止初始化时触发）
  if (oldP === undefined && oldG === undefined) return;
  
  // 重置私钥
  privateKeyInput.value = '';
  // 保留收到的消息（因为用户可能是应用对方参数后想继续协商）
  // receivedMessageInput.value = '';
});

// ============ 通知状态 ============
const notification = ref<{ message: string; type: 'success' | 'error' } | null>(null);

const showNotification = (message: string, type: 'success' | 'error' = 'success') => {
  notification.value = { message, type };
  setTimeout(() => {
    notification.value = null;
  }, 3000);
};

// ============ 操作方法 ============
const copyToClipboard = async (text: string): Promise<boolean> => {
  // 尝试使用现代 Clipboard API
  if (navigator.clipboard && navigator.clipboard.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // 降级到 execCommand
    }
  }
  
  // 降级方案：使用 execCommand
  try {
    const textArea = document.createElement('textarea');
    textArea.value = text;
    textArea.style.position = 'fixed';
    textArea.style.left = '-999999px';
    textArea.style.top = '-999999px';
    document.body.appendChild(textArea);
    textArea.focus();
    textArea.select();
    
    const successful = document.execCommand('copy');
    document.body.removeChild(textArea);
    
    return successful;
  } catch {
    return false;
  }
};

// 复制完整消息，包含 p, g, A
const copyFullMessage = async () => {
  if (publicKey.value !== null) {
    const message = `p=${formatBigInt(p.value)}, g=${formatBigInt(g.value)}, A=${formatBigInt(publicKey.value)}`;
    const success = await copyToClipboard(message);
    if (success) {
      showNotification('已复制到剪贴板', 'success');
    } else {
      showNotification('复制失败，请手动复制上方内容', 'error');
    }
  }
};

// 解析错误提示
const parseError = ref<string | null>(null);

// 检查是否匹配预设质数
const findMatchingPrime = (pValue: bigint): { label: string; value: string; bits: number } | null => {
  const pStr = pValue.toString();
  // 检查十进制匹配
  for (const prime of PRESET_PRIMES) {
    if (prime.value === pStr || BigInt(prime.value) === pValue) {
      return prime;
    }
  }
  // 检查十六进制匹配（处理0x前缀）
  for (const prime of PRESET_PRIMES) {
    if (prime.value.startsWith('0x')) {
      try {
        if (BigInt(prime.value) === pValue) {
          return prime;
        }
      } catch {
        // 忽略转换错误
      }
    }
  }
  return null;
};

// 监听收到的消息，自动解析参数
watch(receivedMessageInput, (newValue) => {
  // 清空错误提示
  parseError.value = null;

  if (!newValue.trim()) return;

  const parsed = parsedReceived.value;

  // 检查是否成功解析到公钥 B
  if (parsed.B === null) {
    parseError.value = '无法解析，请检查格式';
    // 3秒后清空错误和输入
    setTimeout(() => {
      parseError.value = null;
      receivedMessageInput.value = '';
    }, 3000);
    return;
  }

  // 如果检测到对方使用的 p 和 g，直接应用
  if (parsed.p !== null && parsed.g !== null) {
    const newP = parsed.p;
    const newG = formatBigInt(parsed.g);

    // 查找是否匹配预设质数
    const matchedPrime = findMatchingPrime(newP);

    if (matchedPrime) {
      // 匹配到预设，使用预设
      isCustom.value = false;
      selectedPrime.value = matchedPrime.value;
    } else {
      // 未匹配，使用自定义
      isCustom.value = true;
      customP.value = formatBigInt(newP);
    }

    gInput.value = newG;
  }
});
</script>

<template>
  <div class="dh-lab">
    <!-- Header -->
    <header class="header">
      <h1>Diffie-Hellman 密钥交换实验室</h1>
      <p class="subtitle">
        通过交互式操作，理解 DH 算法中"公开交换"与"私密计算"的分离逻辑
      </p>
    </header>

    <!-- 模块 A: 公共环境配置 -->
    <section class="setup-zone">
      <h2>公共环境配置</h2>
      <div class="param-row">
        <div class="param-field">
          <label for="preset-prime">选择质数 p</label>
          <select
            id="preset-prime"
            v-model="selectedPrime"
            :disabled="isCustom"
            class="preset-select"
          >
            <option v-for="prime in PRESET_PRIMES" :key="prime.value" :value="prime.value">
              {{ prime.label }}
            </option>
          </select>
          <label class="custom-checkbox">
            <input v-model="isCustom" type="checkbox" />
            使用自定义 p
          </label>
          <input
            v-if="isCustom"
            v-model="customP"
            type="text"
            placeholder="输入自定义质数 p"
            class="custom-input"
          />
        </div>
        <div class="param-field">
          <label for="param-g">原根 g</label>
          <input
            id="param-g"
            v-model="gInput"
            type="text"
            placeholder="输入原根 g"
          />
        </div>
      </div>
      <p class="hint">
        <strong>重要提示：</strong>p 和 g 必须告知对方，双方必须使用相同的参数才能正确协商密钥。
        修改 p 或 g 时，下方所有计算结果将自动重置。
      </p>
    </section>

    <!-- Main Lab -->
    <div class="main-lab">
      <!-- 模块 B: 计算控制台 (私密空间) -->
      <section class="control-panel">
        <h2>计算控制台</h2>
        <p class="panel-desc">私密空间 - 此处数据不会传输给对方</p>
        
        <div class="input-group">
          <label for="private-key">你的私钥 s</label>
          <input
            id="private-key"
            v-model="privateKeyInput"
            type="text"
            inputmode="numeric"
            pattern="[0-9]*"
            placeholder="输入一个随机私数（仅数字）"
            @input="(e) => { privateKeyInput = (e.target as HTMLInputElement).value.replace(/[^0-9]/g, '') }"
          />
        </div>

        <div v-if="privateKey !== null" class="calculation-steps">
          <div class="formula">
            <span class="math">g<sup>s</sup> mod p = {{ formatBigInt(g) }}<sup>{{ formatBigInt(privateKey) }}</sup> mod {{ formatEllipsis(p) }}</span>
          </div>
          <div class="result-box">
            <div class="result-label">你的公钥 A</div>
            <div class="result-value">{{ formatBigInt(publicKey) }}</div>
            <div class="copy-section">
              <p class="copy-hint">请复制下方完整消息（包含 p, g, A）发送给对方：</p>
              <code class="full-message">
                p={{ formatBigInt(p) }}, g={{ formatBigInt(g) }}, A={{ formatBigInt(publicKey) }}
              </code>
              <div class="copy-row">
                <button
                  class="btn-copy"
                  :disabled="publicKey === null"
                  @click="copyFullMessage"
                >
                  复制完整消息
                </button>
                <Transition name="fade">
                  <span v-if="notification" class="inline-notification" :class="notification.type">
                    {{ notification.message }}
                  </span>
                </Transition>
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- 模块 C: 公开看板 -->
      <section class="public-board">
        <h2>公开看板</h2>
        <p class="panel-desc">不安全信道 - 此区域内数据对所有人可见</p>
        
        <div class="public-items">
          <div class="public-item">
            <span class="item-label">已公开的 p</span>
            <code class="item-value">{{ formatBigInt(p) }}</code>
          </div>
          <div class="public-item">
            <span class="item-label">已公开的 g</span>
            <code class="item-value">{{ formatBigInt(g) }}</code>
          </div>
          <div class="public-item" :class="{ 'has-value': publicKey !== null }">
            <span class="item-label">你发出的信息 (A)</span>
            <code class="item-value">{{ publicKey !== null ? formatBigInt(publicKey) : '—' }}</code>
          </div>
          <div class="public-item received">
            <span class="item-label">你收到的消息（完整消息）</span>
            <div class="received-input-group">
              <input
                v-model="receivedMessageInput"
                type="text"
                placeholder="粘贴对方的 p,g,A 消息后自动解析"
              />
            </div>
            <p class="paste-hint">支持格式：p=xxx, g=xxx, A=xxx 或直接输入公钥 B</p>
            <p v-if="parseError" class="parse-error">{{ parseError }}</p>
          </div>
        </div>
      </section>
    </div>

    <!-- 模块 D: 结果达成 -->
    <section v-if="sharedKey !== null" class="result-zone">
      <div class="result-content">
        <p class="result-title">协商完成</p>
        <p class="result-label-text">你的共享密钥为：</p>
        <div class="shared-key-wrapper">
          <strong class="shared-key">{{ formatBigInt(sharedKey) }}</strong>
        </div>
        <p class="result-hint">
          你现在可以和对方确认一下是不是得到了完全一样的 <code>{{ formatBigInt(sharedKey) }}</code>
        </p>
      </div>
    </section>
  </div>
</template>

<style scoped>
/* ===== 基础变量 (黑白灰色调) ===== */
.dh-lab {
  --bg-primary: #FFFFFF;
  --bg-secondary: #F9F9F9;
  --text-primary: #262626;
  --text-secondary: #8C8C8C;
  --border-color: #E8E8E8;
  --border-dark: #262626;
  
  max-width: 960px;
  margin: 0 auto;
  padding: 40px 24px;
  font-family: system-ui, -apple-system, 'Segoe UI', sans-serif;
  color: var(--text-primary);
  background: var(--bg-primary);
  line-height: 1.6;
}

/* ===== Header ===== */
.header {
  text-align: center;
  margin-bottom: 48px;
}

.header h1 {
  font-size: 32px;
  font-weight: 500;
  margin: 0 0 12px;
  letter-spacing: -0.5px;
}

.subtitle {
  color: var(--text-secondary);
  font-size: 16px;
  margin: 0;
}

/* ===== 区块标题 ===== */
h2 {
  font-size: 18px;
  font-weight: 600;
  margin: 0 0 8px;
}

.panel-desc {
  font-size: 14px;
  color: var(--text-secondary);
  margin: 0 0 20px;
}

/* ===== 公共环境配置 ===== */
.setup-zone {
  background: var(--bg-secondary);
  border: 1px solid var(--border-color);
  padding: 24px;
  margin-bottom: 32px;
}

.param-row {
  display: flex;
  gap: 24px;
  margin-bottom: 12px;
}

.param-field {
  flex: 1;
}

.param-field label {
  display: block;
  font-size: 14px;
  font-weight: 500;
  margin-bottom: 8px;
}

.param-field input,
.param-field select {
  width: 100%;
  padding: 10px 12px;
  font-size: 16px;
  border: 1px solid var(--border-color);
  background: var(--bg-primary);
  color: var(--text-primary);
  font-family: 'Georgia', 'Times New Roman', serif;
  box-sizing: border-box;
  transition: border-color 0.2s;
  border-radius: 0;
  -webkit-appearance: none;
  -moz-appearance: none;
  appearance: none;
}

.param-field select {
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 12 12'%3E%3Cpath fill='%23262626' d='M6 8L1 3h10z'/%3E%3C/svg%3E");
  background-repeat: no-repeat;
  background-position: right 12px center;
  padding-right: 36px;
  cursor: pointer;
}

.param-field input:focus,
.param-field select:focus {
  outline: none;
  border-color: var(--border-dark);
}

.custom-checkbox {
  display: flex !important;
  align-items: center;
  gap: 8px;
  margin-top: 12px;
  font-size: 13px;
  color: var(--text-secondary);
  cursor: pointer;
}

.custom-checkbox input {
  width: auto;
  margin: 0;
}

.custom-input {
  margin-top: 8px;
}

.preset-select:disabled {
  opacity: 0.5;
  background-color: var(--bg-secondary);
}

.hint {
  font-size: 13px;
  color: var(--text-secondary);
  margin: 0;
}

/* ===== Main Lab ===== */
.main-lab {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 32px;
  margin-bottom: 32px;
}

@media (max-width: 768px) {
  .main-lab {
    grid-template-columns: 1fr;
  }
}

/* ===== 计算控制台 (私密空间) ===== */
.control-panel {
  border: 2px solid var(--border-dark);
  padding: 24px;
  background: var(--bg-primary);
}

.input-group {
  margin-bottom: 24px;
}

.input-group label {
  display: block;
  font-size: 14px;
  font-weight: 500;
  margin-bottom: 8px;
}

.input-group input {
  width: 100%;
  padding: 10px 12px;
  font-size: 16px;
  border: 1px solid var(--border-color);
  background: var(--bg-primary);
  color: var(--text-primary);
  font-family: 'Georgia', 'Times New Roman', serif;
  box-sizing: border-box;
}

.input-group input:focus {
  outline: none;
  border-color: var(--border-dark);
}

.calculation-steps {
  padding-top: 16px;
  border-top: 1px solid var(--border-color);
}

.formula {
  margin-bottom: 20px;
  padding: 16px;
  background: var(--bg-secondary);
  word-break: break-all;
  overflow-wrap: break-word;
}

.formula .math {
  font-family: 'Georgia', 'Times New Roman', serif;
  font-size: 16px;
  word-break: break-all;
  overflow-wrap: break-word;
}

.formula sup {
  font-size: 12px;
}

.result-box {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.result-label {
  font-size: 14px;
  font-weight: 500;
}

.result-value {
  font-family: 'Georgia', 'Times New Roman', serif;
  font-size: 20px;
  font-weight: 600;
  color: var(--text-primary);
  padding: 16px;
  background: var(--bg-secondary);
  border-left: 4px solid var(--border-dark);
  word-break: break-all;
  overflow-wrap: break-word;
  max-height: 120px;
  overflow-y: auto;
}

.btn-copy {
  padding: 10px 20px;
  font-size: 14px;
  font-weight: 500;
  color: var(--text-primary);
  background: var(--bg-primary);
  border: 1px solid var(--border-dark);
  cursor: pointer;
  transition: all 0.2s;
}

.btn-copy:hover:not(:disabled) {
  background: var(--text-primary);
  color: var(--bg-primary);
}

.btn-copy:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

.copy-section {
  margin-top: 16px;
  padding: 16px;
  background: var(--bg-secondary);
  border: 1px solid var(--border-color);
}

.copy-hint {
  font-size: 13px;
  color: var(--text-secondary);
  margin: 0 0 12px;
}

.full-message {
  display: block;
  font-family: 'Georgia', 'Times New Roman', serif;
  font-size: 13px;
  background: var(--bg-primary);
  padding: 12px;
  margin-bottom: 12px;
  word-break: break-all;
  overflow-wrap: break-word;
  border: 1px solid var(--border-dark);
  color: var(--text-primary);
  max-height: 100px;
  overflow-y: auto;
}

.paste-hint {
  font-size: 12px;
  color: var(--text-secondary);
  margin: 6px 0 0;
  font-style: italic;
}

.parse-error {
  font-size: 13px;
  color: #c62828;
  margin: 6px 0 0;
  padding: 6px 10px;
  background: #ffebee;
  border: 1px solid #ef9a9a;
}

/* ===== 内联通知 ===== */
.copy-row {
  display: flex;
  align-items: center;
  gap: 12px;
}

.inline-notification {
  font-size: 13px;
  padding: 6px 12px;
  border-radius: 4px;
  animation: slideIn 0.2s ease-out;
}

.inline-notification.success {
  background: #e8f5e9;
  color: #2e7d32;
  border: 1px solid #a5d6a7;
}

.inline-notification.error {
  background: #ffebee;
  color: #c62828;
  border: 1px solid #ef9a9a;
}



/* ===== 过渡动画 ===== */
.fade-enter-active,
.fade-leave-active {
  transition: opacity 0.3s ease, transform 0.3s ease;
}

.fade-enter-from,
.fade-leave-to {
  opacity: 0;
  transform: translateY(-10px);
}

@keyframes slideIn {
  from {
    opacity: 0;
    transform: translateX(-10px);
  }
  to {
    opacity: 1;
    transform: translateX(0);
  }
}

/* ===== 公开看板 ===== */
.public-board {
  border: 2px dashed var(--border-color);
  padding: 24px;
  background: var(--bg-secondary);
}

.public-items {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.public-item {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.item-label {
  font-size: 13px;
  color: var(--text-secondary);
  text-transform: uppercase;
  letter-spacing: 0.5px;
}

.item-value {
  font-family: 'Georgia', 'Times New Roman', serif;
  font-size: 16px;
  color: var(--text-primary);
  padding: 10px 12px;
  background: var(--bg-primary);
  border: 1px solid var(--border-color);
  border-radius: 0;
  word-break: break-all;
  overflow-wrap: break-word;
  max-height: 120px;
  overflow-y: auto;
}

.public-item.has-value .item-value {
  border-color: var(--border-dark);
  background: var(--bg-primary);
}

.public-item.received {
  margin-top: 8px;
}

.received-input-group input {
  width: 100%;
  padding: 10px 12px;
  font-size: 16px;
  border: 1px solid var(--border-color);
  background: var(--bg-primary);
  color: var(--text-primary);
  font-family: 'Georgia', 'Times New Roman', serif;
  box-sizing: border-box;
}

.received-input-group input:focus {
  outline: none;
  border-color: var(--border-dark);
}

/* ===== 结果达成 ===== */
.result-zone {
  background: var(--text-primary);
  color: var(--bg-primary);
  padding: 32px 24px;
  text-align: center;
}

.result-content {
  max-width: 600px;
  margin: 0 auto;
  text-align: left;
}

.result-title {
  font-size: 14px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 1px;
  margin: 0 0 16px;
  opacity: 0.8;
  text-align: center;
}

.result-label-text {
  font-size: 18px;
  margin: 0 0 12px;
  text-align: left;
}

.shared-key-wrapper {
  text-align: left;
  margin-bottom: 16px;
}

.shared-key {
  font-family: 'Georgia', 'Times New Roman', serif;
  font-size: 22px;
  display: block;
  padding: 12px 16px;
  background: var(--bg-primary);
  color: var(--text-primary);
  word-break: break-all;
  overflow-wrap: break-word;
  text-align: left;
}

.result-hint {
  font-size: 15px;
  margin: 0;
  opacity: 0.8;
}

.result-hint code {
  font-family: 'Georgia', 'Times New Roman', serif;
  background: rgba(255, 255, 255, 0.2);
  padding: 2px 8px;
  word-break: break-all;
  overflow-wrap: break-word;
}
</style>
