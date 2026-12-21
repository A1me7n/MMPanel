import assert from 'node:assert/strict'
import test from 'node:test'
import {createDecipheriv, pbkdf2Sync, webcrypto} from 'node:crypto'
import {encryptSnapshot, inspectBackup, maxSnapshot, restoreSnapshot, validateBackupPassword} from '../internal/web/assets/backup-file.js'
import {recoveryCard} from '../internal/web/assets/recovery.js'

if (!globalThis.crypto) globalThis.crypto=webcrypto

const password='仅供本机测试-unnamed-012345'
const chunk=1024*1024
const snapshot=(size=8192)=>new Blob(['SQLite format 3\0',new Uint8Array(size-16).fill(79)])
const bytes=async blob=>Buffer.from(await blob.arrayBuffer())

test('ordinary snapshots are recognized by content and never mistaken for encrypted backups',async()=>{
  const plain=snapshot()
  assert.deepEqual(await inspectBackup(plain),{encrypted:false,size:8192})
  assert.equal(await restoreSnapshot(plain,''),plain)
  await assert.rejects(inspectBackup(new Blob()),/非空/)
  await assert.rejects(inspectBackup(new Blob(['not a database'.repeat(50)])),/无法识别/)
  await assert.rejects(inspectBackup({size:maxSnapshot+65536}),/200 MiB/)
  assert.match(recoveryCard(),/data-backup-download/)
  assert.doesNotMatch(recoveryCard(),/href="\/api\/backup\/download"/)
  for (const bad of ['too-short',' '.repeat(12),'界'.repeat(257)]) {
    assert.throws(()=>validateBackupPassword(bad),/备份密码/)
  }
})

test('backup v1 roundtrips with fresh salt and an interoperable AES-GCM envelope',async()=>{
  const data=snapshot(chunk+8451)
  const first=await encryptSnapshot(data,password)
  const second=await encryptSnapshot(data,password)
  const {encrypted,size,header}=await inspectBackup(first)
  assert.equal(encrypted,true)
  assert.equal(size,data.size)
  assert.equal(first.size,data.size+36+2*16)
  const file=await bytes(first)
  assert.notDeepEqual(header,(await inspectBackup(second)).header)
  assert.equal(file.includes(Buffer.from(password)),false)
  assert.equal(file.includes(Buffer.from('SQLite format 3')),false)
  assert.deepEqual(await bytes(await restoreSnapshot(first,password)),await bytes(data))
  const key=pbkdf2Sync(password,file.subarray(8,24),600000,32,'sha256')
  const pieces=[]
  for(let i=0;i<2;i++) {
    const nonce=Buffer.alloc(12)
    file.copy(nonce,0,24,32)
    nonce.writeUInt32BE(i,8)
    const d=createDecipheriv('aes-256-gcm',key,nonce)
    d.setAAD(file.subarray(0,36))
    const at=36+i*(chunk+16)
    const part=file.subarray(at,at+chunk+16)
    d.setAuthTag(part.subarray(-16))
    pieces.push(d.update(part.subarray(0,-16)),d.final())
  }
  assert.deepEqual(Buffer.concat(pieces),await bytes(data))
})

test('incorrect passwords, changed chunks, truncation, extra data and unrecognized versions are rejected',async()=>{
  const sealed=await encryptSnapshot(snapshot(2*chunk),password)
  const data=await bytes(sealed)
  const edited=(i)=>new Blob([data.subarray(0,i),Uint8Array.of(data[i]^1),data.subarray(i+1)])
  const reordered=new Blob([data.subarray(0,36),data.subarray(36+chunk+16),data.subarray(36,36+chunk+16)])
  await assert.rejects(restoreSnapshot(sealed,password+'!'),/密码错误或文件已损坏/)
  for(const file of [edited(8),edited(data.length-1),reordered]) {
    await assert.rejects(restoreSnapshot(file,password),/密码错误或文件已损坏/)
  }
  await assert.rejects(restoreSnapshot(edited(7),password),/版本/)
  for(const file of [sealed.slice(0,20),sealed.slice(0,-1),new Blob([sealed,'extra'])]) {
    await assert.rejects(restoreSnapshot(file,password),/不完整/)
  }
  const controller=new AbortController()
  controller.abort()
  await assert.rejects(restoreSnapshot(sealed,password,controller.signal),{name:'AbortError'})
})
