#!/bin/sh
# Linux only. A fresh network/PID/mount namespace is mandatory. The test
# binary, database, private key and both proxy processes live only in tmpfs.
set -eu
test "$(id -u)" = 0 || { echo "run this isolated integration test as root"; exit 1; }
test -x "$1"
for tool in unshare setpriv ip openssl xray sing-box curl python3; do command -v "$tool" >/dev/null; done
exec unshare --net --mount --pid --fork --kill-child --mount-proc sh -ec '
  mount --make-rprivate /
  mount -t tmpfs -o size=80m,mode=755 tmpfs /usr/local/etc
  mkdir -p /usr/local/etc/lab /usr/local/etc/xray
  install -m 0755 "$1" /usr/local/etc/mmpanel
  mount -t tmpfs -o size=24m,mode=1777 tmpfs /tmp
  mount -t tmpfs -o size=8m,mode=755 tmpfs /run
  printf "127.0.0.1 localhost\n93.184.216.34 node.test\n" > /usr/local/etc/lab.hosts
  mount --bind /usr/local/etc/lab.hosts /etc/hosts
  chown 65534:65534 /usr/local/etc/lab /usr/local/etc/xray
  ip link set lo up
  # An isolated loopback-only target outside the GeoIP private ranges.
  ip addr add 93.184.216.34/32 dev lo
  cd /usr/local/etc/lab
  umask 077
  exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs env -i HOME="$PWD" PATH="$PWD:/usr/local/bin:/usr/bin:/bin" python3 -u -
' lab "$1" <<'PY'
import http.cookiejar, http.server, json, os, secrets, socket, ssl, subprocess as sp, sys, threading, time
import urllib.request as ur, urllib.error as ue
from pathlib import Path

assert socket.if_nameindex()==[(1,'lo')] and os.getuid()==65534
binary='/usr/local/etc/mmpanel'
private=Path.cwd()
base='http://127.0.0.1:18889'
token=secrets.token_hex(12).encode()
class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(token)
    def log_message(self,*args): pass

echo=http.server.ThreadingHTTPServer(('93.184.216.34',18080),Echo)
threading.Thread(target=echo.serve_forever,daemon=True).start()
# Only two fixed test units can be started here. Do not call host systemd.
ctl=Path('systemctl')
ctl.write_text("""#!/usr/bin/python3
import os,sys,subprocess as sp,time,signal
from pathlib import Path
action,name=sys.argv[1],sys.argv[-1]
bin={'lab-xray':'xray','lab-sb':'sing-box'}[name]
pidfile=Path(bin+'.pid')
def alive():
    if not pidfile.exists(): return False
    p=Path('/proc/'+pidfile.read_text()+'/stat')
    return p.exists() and p.read_text().split()[2]!='Z'
if action=='is-active': sys.exit(0 if alive() else 3)
assert action=='restart'
if alive():
    os.kill(int(pidfile.read_text()),signal.SIGTERM)
    for i in range(80):
        if not alive(): break
        time.sleep(.025)
    assert not alive()
with open(bin+'.log','w') as f:
    child=sp.Popen([bin,'run','-c',bin+'.json'],stdin=sp.DEVNULL,stdout=f,stderr=f,start_new_session=True)
pidfile.write_text(str(child.pid))
time.sleep(.35)
sys.exit(0 if child.poll() is None else 1)
""")
ctl.chmod(0o700)
def openssl(*args):
    sp.run(['openssl',*args],stdout=sp.DEVNULL,stderr=sp.DEVNULL,check=True)
openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout','lab.key','-out','lab.pem','-days','2','-subj','/CN=node.test','-addext','subjectAltName=DNS:node.test,IP:127.0.0.1,IP:93.184.216.34','-addext','basicConstraints=critical,CA:FALSE')
os.environ['SSL_CERT_FILE']=str(private/'lab.pem')
os.environ['MMPANEL_PROBE_ORIGIN']='https://93.184.216.34:19443'
opener=ur.build_opener(ur.HTTPCookieProcessor(http.cookiejar.CookieJar()),ur.HTTPSHandler(context=ssl.create_default_context(cafile='lab.pem')))
def api(path,data=None,method=None,expected=200):
    request=ur.Request(base+path,data=json.dumps(data).encode() if data is not None else None,method=method,headers={'Content-Type':'application/json'})
    try: res=opener.open(request,timeout=45)
    except ue.HTTPError as e: res=e
    obj=json.load(res)
    if res.status!=expected:
        raise RuntimeError((res.status,obj.get('error','unexpected')[:150]))
    return obj
def spawn(*args,**kw): return sp.Popen(args,stdin=sp.DEVNULL,stderr=sp.DEVNULL,**kw)
def waitport(n):
    for _ in range(100):
        try:
            with socket.create_connection(('127.0.0.1',n),.2): return
        except OSError: time.sleep(.035)
    raise RuntimeError('port not available '+str(n))
def master():
    p=spawn(binary,'-port','18889','-bind','127.0.0.1','-data','data',stdout=sp.PIPE)
    waitport(18889)
    return p
p=master()
pw=[p.stdout.readline() for i in range(4)][-1].decode().split()[-1]
def login(): api('/api/login',dict(username='admin',password=pw))
login()
s=api('/api/servers',dict(name='lab',address='127.0.0.1'))['data']
a=spawn(binary,'agent','--master',base,'--xray-config',str(private/'xray.json'),'--xray-service','lab-xray','--singbox-config',str(private/'sing-box.json'),'--singbox-service','lab-sb',env={**os.environ,'MMP_AGENT_TOKEN':s['token']},stdout=sp.DEVNULL)
for _ in range(60):
    server=api('/api/monitor')['data'][0]
    if server['online']: break
    time.sleep(.1)
assert server['online'] and not server['monitor_only']
print('master and full agent connected',server['version'])
cert=dict(name='lab',domain='node.test',cert_pem=Path('lab.pem').read_text(),key_pem=Path('lab.key').read_text())
api('/api/certs',cert)
sub=api('/api/subscriptions',dict(name='daily',deployed_only=True))['data']
suburl='/sub/'+sub['token']+'?format=singbox'
def published(): return [o for o in api(suburl)['outbounds'] if o['type']!='direct']
def deploy():
    plan=api('/api/servers/1/config')['deployment']
    api('/api/servers/1/deploy?version='+plan['draft_version'],{})
def check_client(o):
    cfg=api(suburl)
    assert cfg['route']['final']==o['tag']
    assert not o.get('tls',{}).get('insecure')
    cfg['inbounds']=[{'type':'socks','listen':'127.0.0.1','listen_port':18181}]
    client_request('sing-box',cfg)

def check_xhttp():
    import base64,urllib.parse as up
    data=opener.open(base+suburl.replace('format=singbox','format=v2ray'),timeout=5).read()
    link=up.urlparse(base64.b64decode(data).decode())
    q=dict(up.parse_qsl(link.query))
    assert link.scheme=='vless' and link.hostname=='node.test' and link.port==24321
    assert q['type']=='xhttp' and q['security']=='reality' and q['mode']=='auto' and 'flow' not in q
    assert q['path'].startswith('/') and q['host']==q['sni']=='node.test'
    user={'id':link.username,'encryption':q['encryption']}
    stream={'network':q['type'],'security':q['security'],
        'realitySettings':{'serverName':q['sni'],'fingerprint':q['fp'],'publicKey':q['pbk'],'shortId':q['sid']},
        'xhttpSettings':{'mode':q['mode'],'host':q['host'],'path':q['path']}}
    outbound={'protocol':'vless','settings':{'vnext':[{'address':link.hostname,'port':link.port,'users':[user]}]},'streamSettings':stream}
    client_request('xray',{'inbounds':[{'protocol':'socks','listen':'127.0.0.1','port':18181,'settings':{'auth':'noauth'}}],'outbounds':[outbound]})

def client_request(core,cfg):
    Path('client.json').write_text(json.dumps(cfg))
    with open('client.log','w') as f:
        c=sp.Popen([core,'run','-c','client.json'],stdout=f,stderr=f)
        try:
            waitport(18181)
            t=time.monotonic()
            answer=sp.run(['curl','-fsS','--max-time','20' if core=='xray' else '7','--socks5-hostname','127.0.0.1:18181','http://93.184.216.34:18080/lab'],capture_output=True)
            if core=='xray':print('XHTTP duration',round(time.monotonic()-t,3),'seconds, bytes',len(answer.stdout))
            if answer.returncode or answer.stdout!=token:raise RuntimeError('local response mismatch, curl '+str(answer.returncode))
        finally:
            c.terminate()
            c.wait(timeout=4)
# Stand up a second, isolated HTTPS origin. No external host or DNS needed.
def make_origin():
    import sqlite3
    Path('origin').mkdir()
    with sqlite3.connect('data/mmpanel.db') as src,sqlite3.connect('origin/mmpanel.db') as dst:
        src.backup(dst)
        dst.execute("INSERT OR REPLACE INTO settings (key,value) VALUES ('tls_cert_name','lab')")
    proc=spawn(binary,'-port','19443','-bind','0.0.0.0','-data','origin',stdout=sp.DEVNULL)
    waitport(19443)
    assert opener.open('https://127.0.0.1:19443/',timeout=2).status==200
    return proc
origin=make_origin()
def verify_probe(expected):
    out=api('/api/servers/1/diagnose',{})
    assert len(out['data'])==1
    checks=out['data'][0]['checks']
    assert not any(k in json.dumps(out).lower() for k in ['private_key','password','token','uuid'])
    for label in expected:
        hit=next((c for c in checks if c['label']==label),None)
        if not hit or hit['state']!='pass':
            print([(c['label'],c['state'],c['detail']) for c in checks])
            raise AssertionError('health check did not pass: '+label)
    print('PASS health check',out['data'][0]['protocol'],expected[0])
cases=[('vless','tcp','none'),('vless','tcp','tls'),('vless','tcp','reality'),('vmess','tcp','none'),('vless','ws','tls'),('vmess','ws','tls'),('trojan','tcp','tls'),('socks','tcp','none'),('shadowsocks','tcp','none'),('hysteria2','tcp','tls'),('anytls','tcp','tls'),('tuic','tcp','tls')]
failed=[]
def diagnostics():
    for name in ['client','xray','sing-box']:
        f=Path(name+'.log')
        if f.exists():
            for line in f.read_text(errors='replace').splitlines()[-2:]:
                import re
                clean=re.sub(r'[a-zA-Z0-9_+/=-]{20,}','[redacted]',line)
                print(name,clean[-220:])
for i,(proto,transport,security) in enumerate(cases):
    name=proto+'-'+transport+'-'+security
    params={}
    if i==1:
        api('/api/servers/1/domain',dict(domain='node.test'),'PUT')
        assert api('/api/monitor')['data'][0]['address']=='127.0.0.1'
    if security=='tls':params=dict(cert_name='lab')
    if security=='reality':params=dict(target='127.0.0.1:19443',server_name='node.test',sni='node.test')
    if transport=='ws':params.update(path='/lab',host='node.test')
    inbound=api('/api/inbounds',dict(name=name,server_id=1,protocol=proto,port=20110+i,transport=transport,security=security,params=params))['data']
    assert not published()
    try:
        deploy()
        items=published()
        assert len(items)==1 and items[0]['tag']==name
        if i>0: assert items[0]['server']=='node.test'
        if security=='tls': assert items[0]['tls']['server_name']=='node.test'
        check_client(items[0])
        if i in (2,4,6,9):
            verify_probe(['UDP 监听' if i==9 else 'TCP 监听','实际连接'])
        if i==0:
            old=Path('xray.json').read_bytes()
            bad=api('/api/inbounds',dict(name='invalid',server_id=1,protocol='shadowsocks',port=21500,params=dict(password='bad-key')))['data']
            try:
                deploy()
            except RuntimeError as e:
                if '配置校验失败' not in str(e): raise
            else: raise AssertionError('invalid key did not fail')
            assert old==Path('xray.json').read_bytes() and items==published()
            check_client(items[0])
            api('/api/inbounds/'+str(bad['id']),dict(enabled=False),'PUT')
            print('PASS previous config and client stayed usable on rejected draft')
        print('PASS',name)
    except Exception as err:
        print('FAIL',name,str(err)[:170])
        diagnostics()
        failed.append(name)
        if len(failed)>1:break
        plan=api('/api/servers/1/config')
        for k,bin in [('config','xray'),('singbox_config','sing-box')]:
            if not plan[k]:continue
            Path('verify.json').write_text(json.dumps(plan[k]))
            args=['xray','run','-test'] if bin=='xray' else [bin,'check']
            res=sp.run(args+['-c','verify.json'],capture_output=True)
            if res.returncode:
                import re
                print(bin,re.sub(r'[a-zA-Z0-9_+/=-]{20,}','[redacted]',(res.stdout+res.stderr).decode(errors='replace'))[-360:])
    api('/api/inbounds/'+str(inbound['id']),dict(enabled=False),'PUT')
    assert not published()
deploy()
for i in range(len(cases)):
    with socket.socket() as sock:assert sock.connect_ex(('127.0.0.1',20110+i))!=0
print('PASS deactivation and removal from subscription')
# One saved set crosses two cores. No draft may reach the live subscription.
version=api('/api/servers/1/config')['deployment']['draft_version']
batch=[dict(profile=profile,port=24210+i,name='line-'+profile,cert_name='lab') for i,profile in enumerate(['ws','trojan','hy2'])]
created=api('/api/servers/1/batch-inbounds',dict(version=version,items=batch))['ids']
assert len(created)==3 and not published()
deploy()
assert len(published())==3
report=api('/api/servers/1/diagnose',{})['data']
assert len(report)==3
for row in report:
    steps={check['label']:check['state'] for check in row['checks']}
    assert steps['实际连接']=='pass' and steps['证书库'] in ('pass','warn'),steps
    if row['protocol']=='hysteria2':
        assert steps['UDP 监听']=='pass' and 'TCP 连接' not in steps
    else:
        assert steps['线上证书'] in ('pass','warn') and steps['TCP 连接']=='pass'
for node in created:api('/api/inbounds/'+str(node),dict(enabled=False),'PUT')
deploy()
assert not published()
print('PASS batch draft, two-core deployment, TLS verification, three concurrent health checks and removal')
# The Xray client reads the generated V2Ray link. The target and test HTTP
# site are both local to this network namespace.
xhttp=api('/api/inbounds',dict(name='xhttp-lab',server_id=1,protocol='vless',port=24321,transport='xhttp',security='reality',
    params=dict(target='127.0.0.1:19443',server_name='node.test',sni='node.test')))['data']
deploy()
try:
    check_xhttp()
    verify_probe(['TCP 监听','TCP 连接','实际连接'])
except Exception:
    diagnostics()
    raise
print('PASS VLESS XHTTP REALITY via the Xray client and exported V2Ray URL')
api('/api/inbounds/'+str(xhttp['id']),dict(enabled=False),'PUT')
deploy()
api('/api/servers/1/domain',dict(domain='node.test'),'PUT')
# The kernel WireGuard interface on the host must never be manipulated here.
import base64
wg=api('/api/inbounds',dict(server_id=1,protocol='wireguard',name='wgtest',port=21555))['data']
draft=api('/api/subscriptions',dict(name='wg-draft',deployed_only=False,inbound_ids=[wg['id']]))['data']
wgdoc=api('/sub/'+draft['token']+'?format=singbox')
assert len(wgdoc['endpoints'])==1
endpoint=wgdoc['endpoints'][0]
assert len(base64.b64decode(endpoint['private_key'],validate=True))==32
assert len(base64.b64decode(endpoint['peers'][0]['public_key'],validate=True))==32
Path('wg-client.json').write_text(json.dumps(wgdoc))
sp.run(['sing-box','check','-c','wg-client.json'],check=True)
api('/api/inbounds/'+str(wg['id']),dict(enabled=False),'PUT')
print('PASS WireGuard endpoint subscription accepted by sing-box check')
api('/api/domains/panel',dict(panel_url='https://node.test',tls_cert_name='lab'),'PUT')
openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout','sub.key','-out','sub.pem','-days','2','-subj','/CN=sub.test','-addext','subjectAltName=DNS:sub.test','-addext','basicConstraints=critical,CA:FALSE')
api('/api/certs',dict(name='sub',domain='sub.test',cert_pem=Path('sub.pem').read_text(),key_pem=Path('sub.key').read_text()))
api('/api/subscriptions/base-url',dict(base_url='https://sub.test:18889',subscription_only=True,subscription_tls_cert='sub'),'PUT')
a.terminate()
a.wait(timeout=4)
p.terminate()
p.wait(timeout=4)
base='https://127.0.0.1:18889'
p=master()
login()
assert api('/api/certs')['ok']
print('PASS HTTPS panel restart, CA verified')
for suffix,code in [('/',404),('/api/me',404),(suburl,200)]:
    r=sp.run(['curl','--noproxy','*','--resolve','sub.test:18889:127.0.0.1','--cacert','sub.pem','-so','/dev/null','-w','%{http_code}','https://sub.test:18889'+suffix],capture_output=True,timeout=5)
    assert r.returncode==0 and int(r.stdout)==code, (r.returncode,r.stdout)
print('PASS dedicated subscription TLS via SNI, panel and API hidden')
assert not failed, failed
PY
