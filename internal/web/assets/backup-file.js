// The server still exchanges its standard SQLite snapshot. Passwords and
// Web Crypto keys are used only in this browser, never included in a request.
export const maxSnapshot = 200 * 1024 * 1024
const chunk = 1024 * 1024
const tag = 16
const headerSize = 36
const encoder = new TextEncoder()
const magic = encoder.encode('MMPSNAP')
const sqlite = encoder.encode('SQLite format 3\0')
const startsWith = (bytes,prefix) => prefix.every((b,i)=>bytes[i]===b)
const sealedSize = size => headerSize + size + Math.ceil(size/chunk)*tag
const tooLarge = '数据库快照上限为 200 MiB'
const damaged = '加密备份不完整或已损坏，请重新选择文件'

export function canProtectBackup() {
  return globalThis.isSecureContext!==false && !!globalThis.crypto?.subtle
}

function requireCrypto() {
  if(!canProtectBackup()) throw Error('加密备份需要支持 Web Crypto 的浏览器，请通过 HTTPS 或本机回环地址访问')
}

// v1 layout: MMPSNAP | 01 | 16-byte salt | 8-byte nonce prefix | u32be length.
// Reject unknown versions and lengths before allocating or deriving a key.
// The number of chunks and the amount of work are bounded independently of
// any metadata provided by an uploaded file.
export async function inspectBackup(file) {
  if(!file?.size) throw Error('请选择非空的备份文件')
  if(file.size>sealedSize(maxSnapshot)) throw Error(tooLarge)
  const header = new Uint8Array(await file.slice(0,headerSize).arrayBuffer())
  if(startsWith(header,magic)) {
    if(header.length!==headerSize) throw Error(damaged)
    if(header[7]!==1) throw Error('不支持此加密备份版本，请核对文件或升级面板')
    const size = new DataView(header.buffer).getUint32(32)
    if(size>maxSnapshot) throw Error(tooLarge)
    if(size<100 || file.size!==sealedSize(size)) throw Error(damaged)
    requireCrypto()
    return {encrypted:true,size,header}
  }
  if(file.size>maxSnapshot) throw Error(tooLarge)
  if(file.size<100 || !startsWith(header,sqlite) || /\.mmpbak$/i.test(file.name||'')) {
    throw Error('无法识别备份，请选择完整的 MMPanel 加密备份或 SQLite 快照')
  }
  return {encrypted:false,size:file.size}
}

export function validateBackupPassword(value) {
  if(typeof value!=='string' || !value.trim() || value.length>256 || Array.from(value).length<12) {
    throw Error('请使用至少 12 个字符的独立备份密码，最多 256 位')
  }
}

async function backupKey(password,header,usage) {
  validateBackupPassword(password)
  const input = encoder.encode(password)
  const crypto = globalThis.crypto.subtle
  try {
    const base = await crypto.importKey('raw',input,'PBKDF2',false,['deriveKey'])
    return crypto.deriveKey({
      name:'PBKDF2',hash:'SHA-256',iterations:600000,salt:header.subarray(8,24),
    },base,{name:'AES-GCM',length:256},false,[usage])
  } finally {
    input.fill(0)
  }
}

// Each 1 MiB chunk authenticates the header and uses a different IV under
// its per-file key. Truncation, reordering and concatenation are rejected.
// Do not release any plaintext for upload before all chunks authenticate.
async function transform(file,password,header,size,encrypt,signal) {
  signal?.throwIfAborted()
  const usage = encrypt?'encrypt':'decrypt'
  const key = await backupKey(password,header,usage)
  const iv = new Uint8Array(12)
  iv.set(header.subarray(24,32))
  const index = new DataView(iv.buffer)
  const parts = encrypt?[header]:[]
  const stride = encrypt?chunk:chunk+tag
  for(let i=0;i*chunk<size;i++) {
    signal?.throwIfAborted()
    const at = (encrypt?0:headerSize) + i*stride
    const bytes = new Uint8Array(await file.slice(at,at+stride).arrayBuffer())
    index.setUint32(8,i)
    try {
      const out = new Uint8Array(await crypto.subtle[usage]({
        name:'AES-GCM',iv,additionalData:header,tagLength:128,
      },key,bytes))
      parts.push(new Blob([out]))
      out.fill(0)
    } catch {
      throw Error(encrypt?'加密失败，请检查浏览器可用内存或更换设备':'备份密码错误或文件已损坏，未上传任何数据')
    } finally {
      bytes.fill(0)
    }
  }
  signal?.throwIfAborted()
  return new Blob(parts,{type:'application/octet-stream'})
}

export async function encryptSnapshot(file,password,signal) {
  requireCrypto()
  const {encrypted,size} = await inspectBackup(file)
  if(encrypted) throw Error('快照已经加密')
  const header = new Uint8Array(headerSize)
  header.set(magic)
  header[7] = 1
  crypto.getRandomValues(header.subarray(8,32))
  new DataView(header.buffer).setUint32(32,size)
  return transform(file,password,header,size,true,signal)
}

export async function restoreSnapshot(file,password,signal) {
  const {encrypted,size,header} = await inspectBackup(file)
  if(!encrypted) return file
  const plain = await transform(file,password,header,size,false,signal)
  const info = await inspectBackup(plain)
  if(info.encrypted || info.size!==size) throw Error(damaged)
  return plain
}
