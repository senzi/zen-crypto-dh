/**
 * Diffie-Hellman 密钥交换算法 - 纯数学运算逻辑
 */

/**
 * 快速幂取模运算 (g^s mod p)
 * 使用二进制幂算法(快速幂)处理大数
 */
export function powerMod(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (modulus === 1n) return 0n;
  
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  
  while (e > 0n) {
    if (e & 1n) {
      result = (result * b) % modulus;
    }
    b = (b * b) % modulus;
    e >>= 1n;
  }
  
  return result;
}

/**
 * 生成私钥 (随机大数)
 * 建议范围: 2 到 p-2
 */
export function generatePrivateKey(p: bigint): bigint {
  const max = p - 2n;
  const min = 2n;
  const range = max - min + 1n;
  
  // 生成随机字节并转换为 BigInt
  const bytesNeeded = Math.ceil(range.toString(2).length / 8);
  const randomBytes = new Uint8Array(bytesNeeded);
  crypto.getRandomValues(randomBytes);
  
  let randomValue = 0n;
  for (const byte of randomBytes) {
    randomValue = (randomValue << 8n) | BigInt(byte);
  }
  
  return min + (randomValue % range);
}

/**
 * 计算公钥 (g^privateKey mod p)
 */
export function computePublicKey(g: bigint, privateKey: bigint, p: bigint): bigint {
  return powerMod(g, privateKey, p);
}

/**
 * 计算共享密钥 (receivedPublicKey^privateKey mod p)
 */
export function computeSharedSecret(receivedPublicKey: bigint, privateKey: bigint, p: bigint): bigint {
  return powerMod(receivedPublicKey, privateKey, p);
}

/**
 * 验证质数 (简单验证)
 */
export function isProbablePrime(n: bigint, iterations: number = 10): boolean {
  if (n < 2n) return false;
  if (n === 2n || n === 3n) return true;
  if (n % 2n === 0n) return false;
  
  // 费马素性测试
  for (let i = 0; i < iterations; i++) {
    const a = generateRandomBigInt(2n, n - 1n);
    if (powerMod(a, n - 1n, n) !== 1n) {
      return false;
    }
  }
  
  return true;
}

/**
 * 生成指定范围内的随机 BigInt
 */
function generateRandomBigInt(min: bigint, max: bigint): bigint {
  const range = max - min + 1n;
  const bytesNeeded = Math.ceil(range.toString(2).length / 8);
  const randomBytes = new Uint8Array(bytesNeeded);
  crypto.getRandomValues(randomBytes);
  
  let randomValue = 0n;
  for (const byte of randomBytes) {
    randomValue = (randomValue << 8n) | BigInt(byte);
  }
  
  return min + (randomValue % range);
}

/**
 * 推荐的默认参数
 */
export const DEFAULT_PARAMS = {
  p: 23n,    // 质数
  g: 5n      // 原根
};

/**
 * 将字符串解析为 BigInt，处理空字符串和无效输入
 * 支持十进制和十六进制（0x 前缀）格式
 */
export function parseBigInt(value: string): bigint | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  
  try {
    return BigInt(trimmed);
  } catch {
    return null;
  }
}

/**
 * 格式化 BigInt 为字符串
 */
export function formatBigInt(n: bigint | null): string {
  if (n === null) return '';
  return n.toString();
}
