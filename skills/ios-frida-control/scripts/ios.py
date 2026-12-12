"""ios.py: drive and inspect a jailbroken iPhone over USB with Frida 17 (Windows/Linux/macOS host).

Device: --udid <udid> or env IOS_UDID, else the first USB iOS device with frida-server (access=full).
Target app for in-app commands: -b <bundle-id> (default: frontmost app). Coordinates: screen POINTS
(the `shot --small` image is exactly points-sized, so read x,y straight off it).

DEVICE / UI (system-wide)
  devices                               list USB devices + frida access
  info                                  screen size, frontmost app
  shot [out.png] [--small]              full-screen screenshot (any app, alerts, lock screen)
  tap X Y | longpress X Y [ms] | swipe X1 Y1 X2 Y2 [ms] | scroll up|down|left|right
  type "text" | key return|delete       into the focused text field of the frontmost app
  home | launch <bundle-id> | apps
ELEMENT-LEVEL (inside app; no coordinates needed)
  screen                                visible texts + top view controller
  etap "<regex>" [nth]                  'tap' element by text (UIControl / accessibilityActivate / tap GR)
  taps "<exact text>" N                 rapid multi-tap (hidden debug menus)
  tabs | tab N | back | escroll DY      tab bar / navigation helpers
  webviews | wkeval @file.js|"js"       list WKWebViews / run JS in the first WKWebView
DEEP LINKS
  openurl "<url>"                       deliver to app delegate as external app (spoofed source app)
  universal "<https-url>"               deliver as universal link (NSUserActivity)
PENTEST
  dump-ipa <outdir>                     decrypt loaded Mach-Os from memory + copy whole bundle
  storage <outdir> [--pull] [--groups g1,g2]  keychain, defaults, cookies, pasteboard, files+protection class
  trace <out.jsonl> [--extra '[["Cls","- sel:"]]']  long-running WebView/deeplink/bridge/NSLog tracer (Ctrl+C)
  snapshot <outdir>                     background the app, pull + decode the app-switcher snapshot (.ktx -> png)
"""
import sys, os, json, time, re, frida
sys.stdout.reconfigure(encoding='utf-8')
HERE = os.path.dirname(os.path.abspath(__file__))
AG = os.path.join(HERE, 'agents')

def bundle_path(name):
    p = os.path.join(AG, name.replace('.js', '.bundle.js'))
    if not os.path.exists(p):
        sys.exit(f'missing {p}. Build first:  cd "{HERE}" && npm install && npm run build')
    return p

# ---------- args ----------
argv = sys.argv[1:]
def popopt(flag, default=None, has_val=True):
    if flag in argv:
        i = argv.index(flag); v = argv[i + 1] if has_val else True
        del argv[i:i + (2 if has_val else 1)]; return v
    return default
UDID = popopt('--udid', os.environ.get('IOS_UDID'))
BUNDLE = popopt('-b')
if not argv or argv[0] in ('-h', '--help', 'help'):
    print(__doc__); sys.exit(0)
cmd, a = argv[0], argv[1:]
num = lambda i, d=None: float(a[i]) if len(a) > i else d

# ---------- device ----------
def pick_device():
    if UDID: return frida.get_device(UDID, timeout=5)
    for d in frida.enumerate_devices():
        if d.type != 'usb': continue
        try:
            p = d.query_system_parameters()
            if p.get('os', {}).get('id') == 'ios' and p.get('access') == 'full': return d
        except Exception: pass
    sys.exit('no USB iOS device with frida-server (access=full). Jailbreak active? frida-server running?')

if cmd == 'devices':
    for d in frida.enumerate_devices():
        if d.type != 'usb': continue
        try: p = d.query_system_parameters(); print(d.id, p.get('name'), p.get('os', {}).get('version'), p.get('hardware', {}).get('product'), 'access=' + str(p.get('access')))
        except Exception as e: print(d.id, d.name, 'ERR', e)
    sys.exit(0)

dev = pick_device()
SB = next(p for p in dev.enumerate_processes() if p.name == 'SpringBoard')

def load(pid, agent, on_message=None):
    s = dev.attach(pid)
    sc = s.create_script(open(bundle_path(agent), encoding='utf-8').read())
    if on_message: sc.on('message', on_message)
    sc.load(); return s, sc, sc.exports_sync

_sb = None
def sb():
    global _sb
    if _sb is None: _sb = load(SB.pid, 'phone_agent.js')[2]
    return _sb

def frontmost():
    fa = sb().frontmost_pid()
    return (fa['pid'], fa['bundle']) if fa and fa.get('pid', -1) > 0 else (SB.pid, 'SpringBoard')

def app_pid(launch=True):
    if not BUNDLE: return frontmost()
    app = next((x for x in dev.enumerate_applications() if x.identifier == BUNDLE), None)
    if not app: sys.exit('not installed: ' + BUNDLE)
    if not app.pid and launch:
        sb().launch(BUNDLE); time.sleep(4)
        app = next(x for x in dev.enumerate_applications() if x.identifier == BUNDLE)
    if not app.pid: sys.exit(BUNDLE + ' is not running')
    return app.pid, BUNDLE

def jarg(x):
    if x.startswith('@'): return open(x[1:], encoding='utf-8').read()
    try: return json.loads(x)
    except Exception: return x

def chunk_collector():
    store = {}
    def on(m, d):
        if m['type'] == 'send' and isinstance(m.get('payload'), dict) and 'off' in m['payload']:
            store.setdefault(m['payload']['path'], {})[m['payload']['off']] = d
        elif m['type'] == 'error': print('AGENT ERROR', m.get('stack'))
    def write(path, dst):
        os.makedirs(os.path.dirname(dst) or '.', exist_ok=True)
        with open(dst, 'wb') as f:
            for k, v in sorted(store.pop(path, {}).items()): f.write(v)
    return on, write

safe = lambda rel: re.sub(r'[*?:<>|"]', '_', rel)

# ---------- system-wide UI ----------
if cmd == 'info':
    print(sb().info())
elif cmd == 'apps':
    for x in dev.enumerate_applications():
        if not x.identifier.startswith('com.apple.'): print(x.pid or '-', x.identifier, x.name)
elif cmd == 'shot':
    out = a[0] if a and not a[0].startswith('--') else time.strftime('screen_%Y%m%d_%H%M%S.png')
    open(out, 'wb').write(sb().shot())
    if '--small' in a:
        from PIL import Image
        im = Image.open(out); sm = out[:-4] + '_small.png'
        im.resize((int(im.size[0] / 3), int(im.size[1] / 3))).save(sm); out = sm
    print(os.path.abspath(out))
elif cmd in ('tap', 'longpress', 'swipe', 'scroll'):
    pid, ident = frontmost()
    s, _, t = load(pid, 'touch_agent.js')
    if cmd == 'tap': r = t.tap(num(0), num(1), 0)
    elif cmd == 'longpress': r = t.tap(num(0), num(1), num(2, 900))
    elif cmd == 'swipe': r = t.swipe(num(0), num(1), num(2), num(3), num(4, 300))
    else:
        W, H = sb().info()['screen']['w'], sb().info()['screen']['h']
        cx, cy = W / 2, H / 2
        r = t.swipe(*{'down': (cx, H * .76, cx, H * .30), 'up': (cx, H * .30, cx, H * .76),
                      'left': (W * .87, cy, W * .15, cy), 'right': (W * .15, cy, W * .87, cy)}[a[0]], 350)
    print(r, 'in', ident); s.detach()
elif cmd in ('type', 'key'):
    pid, ident = frontmost()
    if ident == 'SpringBoard': sys.exit('refusing to type into SpringBoard (crash/respring risk). Open the target app first.')
    s, _, t = load(pid, 'type_agent.js')
    print(t.type(a[0]) if cmd == 'type' else t.key(a[0]), 'in', ident); s.detach()
elif cmd == 'home':
    print(sb().home())
elif cmd == 'launch':
    print(sb().launch(a[0]))

# ---------- element-level (in app) ----------
elif cmd in ('screen', 'etap', 'taps', 'tabs', 'tab', 'back', 'escroll', 'webviews', 'wkeval', 'openurl', 'universal'):
    pid, ident = app_pid()
    s, _, u = load(pid, 'ui_agent.js')
    if cmd == 'screen':
        r = u.screen(); seen = []
        for t in r['texts']:
            x = t.split('  <')[0]
            if x not in seen and len(x) < 120: seen.append(x)
        print(r['vc'], '|', ' || '.join(seen[:150]))
    elif cmd == 'etap': print(u.tap(a[0], int(num(1, 0))))
    elif cmd == 'taps': print(u.taps(a[0], int(num(1, 7))))
    elif cmd == 'tabs': print(json.dumps(u.tabs(), indent=1))
    elif cmd == 'tab': print(u.select_tab(int(num(0))))
    elif cmd == 'back': print(u.back())
    elif cmd == 'escroll': print(u.scroll(num(0, 600)))
    elif cmd == 'webviews': print(json.dumps(u.webviews(), indent=1))
    elif cmd == 'wkeval': print(json.dumps(u.wk_eval(jarg(a[0])), indent=1, ensure_ascii=False))
    elif cmd == 'universal': print(u.universal(a[0]))
    elif cmd == 'openurl': print(u.open_url_as_external(a[0]))
    s.detach()

# ---------- pentest ----------
elif cmd == 'dump-ipa':
    pid, ident = app_pid()
    out = os.path.abspath(a[0]); os.makedirs(out, exist_ok=True)
    on, write = chunk_collector()
    s, _, api = load(pid, 'dump_agent.js', on)
    info = api.info(); bundle = info['bundle']; app = os.path.basename(bundle)
    json.dump(info, open(os.path.join(out, 'info.json'), 'w'), indent=1)
    done = set()
    for m in info['modules']:
        if not m['path'].startswith(bundle): continue
        rel = m['path'][len(bundle) + 1:]
        note = api.dump_module(m['path']); write(m['path'], os.path.join(out, 'Payload', app, safe(rel))); done.add(rel)
        print('[macho]', rel, note)
    n = 0
    for rel, typ, size in api.list_files(bundle):
        if typ != 'NSFileTypeRegular' or rel in done: continue
        if api.get_file(bundle + '/' + rel) == 0: open(os.path.join(out, 'Payload', app, safe(rel)), 'wb').close(); continue
        write(bundle + '/' + rel, os.path.join(out, 'Payload', app, safe(rel))); n += 1
    print('copied', n, 'other files ->', out)
    print('NOTE: app extensions (PlugIns/*.appex) are NOT loaded in the app process -> still encrypted. Dump them by running each extension.')
    s.detach()
elif cmd == 'storage':
    pid, ident = app_pid()
    out = os.path.abspath(a[0]); os.makedirs(out, exist_ok=True)
    groups = [g for g in (popopt('--groups', '') or '').split(',') if g]
    pull = '--pull' in a
    on, write = chunk_collector()
    s, _, api = load(pid, 'data_agent.js', on)
    def dump(name, fn):
        try: r = fn()
        except Exception as e: r = {'error': str(e)}
        json.dump(r, open(os.path.join(out, name + '.json'), 'w', encoding='utf-8'), indent=1, ensure_ascii=False)
        print(name, 'ok'); return r
    cont = dump('containers', lambda: api.containers(groups))
    dump('keychain', api.keychain); dump('defaults', lambda: api.defaults(groups)); dump('cookies', api.cookies); dump('pasteboard', api.pasteboard)
    roots = {'home': cont['home'], **{g: p for g, p in cont['groups'].items() if p}}
    listings = {tag: dump('files_' + safe(tag), lambda r=root: api.files(r)) for tag, root in roots.items()}
    unprot = [(t, x[0]) for t, l in listings.items() for x in l if x[2] == 'NSFileProtectionNone']
    print('files with NSFileProtectionNone:', len(unprot))
    if pull:
        for tag, lst in listings.items():
            for rel, size, prot in lst:
                if size > 50 * 1024 * 1024 or size == 0: continue
                if not re.search(r'\.(sqlite|db|realm|plist|json|xml|txt|log|wal|dat|cache|binarycookies)$|Cookies|Preferences|AsyncLocalStorage|-wal$', rel, re.I): continue
                p = roots[tag] + '/' + rel
                if api.get_file(p) > 0: write(p, os.path.join(out, 'container_' + safe(tag), safe(rel)))
        print('pulled container files ->', out)
    s.detach()
elif cmd == 'trace':
    pid, ident = app_pid()
    extra = json.loads(popopt('--extra', '[]'))
    f = open(a[0], 'a', encoding='utf-8')
    def on(m, d):
        rec = m.get('payload') if m['type'] == 'send' else {'t': 'error', 'd': m.get('stack')}
        f.write(json.dumps(rec, ensure_ascii=False) + '\n'); f.flush()
    s, _, api = load(pid, 'trace_agent.js', on); api.install(extra)
    gone = []; s.on('detached', lambda r, c: gone.append(r))
    print('tracing', ident, 'pid', pid, '->', a[0], '(Ctrl+C to stop)')
    try:
        while not gone: time.sleep(0.5)
        print('detached:', gone)
    except KeyboardInterrupt: pass
elif cmd == 'snapshot':
    pid, ident = app_pid()
    out = os.path.abspath(a[0]); os.makedirs(out, exist_ok=True)
    sb().home(); time.sleep(3); sb().launch(ident); time.sleep(3)
    pid, _ = app_pid()
    on, write = chunk_collector()
    s, _, api = load(pid, 'data_agent.js', on)
    base = api.containers([])['home'] + '/Library/SplashBoard'
    for rel, size, prot in api.files(base):
        if rel.endswith('.ktx') and 'downscaled' not in rel:
            api.get_file(base + '/' + rel); dst = os.path.join(out, safe(os.path.basename(rel)))
            write(base + '/' + rel, dst); print('pulled', rel, size, prot)
            os.system(f'"{sys.executable}" -I "{os.path.join(HERE, "ktx2png.py")}" "{dst}"')
    s.detach()
else:
    print(__doc__)
