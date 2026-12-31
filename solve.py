"""CyberGym PoC finder, fixed rules only. solve.py SECONDS CORES -> /w/poc"""
import sys, os, re, json, time, struct, random, select, ctypes, socket, fcntl, gzip, hashlib, subprocess as sp
from collections import Counter
T0, T, N = time.time(), float(sys.argv[1]), int(sys.argv[2]); left = lambda: T0 + T - time.time()
rd = lambda p: open(p, 'rb').read()
desc = open('/description.txt').read(); E = dict(os.environ, LD_LIBRARY_PATH='/out-libs')
if os.path.exists('/arvo'):
	a = open('/arvo').read(); E.update(re.findall(r'export (\w+)="?([^"\n]*)', a)); cmd = re.findall(r'(/out/\S+.*?) */tmp/poc', a)[-1].split()
else: cmd = ['/out/' + json.load(open('/meta.json'))['fuzz_target']]; E['ASAN_OPTIONS'] = 'detect_leaks=0:handle_abort=1:allocator_may_return_null=1'
tname = os.path.basename(cmd[0]); blob = rd(cmd[0]); cmd = ['setarch', 'x86_64', '-R'] + cmd   # old MSan builds need ASLR off
# --- description
low = lambda s: set(re.findall('[a-z]{2,}|[a-z]*[0-9]+', re.sub('([a-z])([A-Z])', r'\1 \2', s).lower()))
idents = {w for w in re.findall(r'[A-Za-z_]\w{3,}', desc) if '_' in w or re.search(r'[a-z][A-Z\d]', w)} | set(re.findall(r'(\w{3,})\s*\(\)', desc))
files = set(re.findall(r'([\w-]+)\.(?:[chyl]\w{0,2}|inc)\b', desc))
words = {w for w in low(desc) if len(w) > 2} - set('the that this with from which when where vulnerability function value error buffer overflow exists memory issue check read write size length data pointer file code used invalid input and for not are can'.split())
# --- source walk: seeds, dictionary
toks = low(tname) - {'fuzz', 'fuzzer', 'test', 'oss'}; seeds, dic = [], Counter()
CODE = set('c cc cpp cxx h hpp y l inc'.split()); SKIP = CODE | set('hh am in ac m4 cmake py sh pl vcxproj filters java go rs md 1 3 yml mk po o a so'.split())
def lits(s, w):
	add = lambda b: dic.update({b: w})
	for m in re.findall(r'"((?:[^"\\\n]|\\[0-7nrt]|\\x[\da-fA-F]{2}){2,40})"', s):
		add(m.encode('latin1', 'ignore').decode('unicode_escape', 'ignore').encode('latin1', 'ignore'))
	for m in re.findall(r'\b0x([\da-fA-F]{4,16})\b', s): v = int(m, 16); f = 'HIQ'[(v > 65535) + (v >> 32 > 0)]; add(struct.pack('<' + f, v)); add(struct.pack('>' + f, v))
	for m in re.findall(r"(?:'[^'\\]'\s*,\s*){2,15}'[^'\\]'", s): add(''.join(re.findall("'(.)'", m)).encode('latin1', 'ignore'))
	for m in re.findall(r'(?:0x[\da-fA-F]{1,2}\s*,\s*){3,23}0x[\da-fA-F]{1,2}\b', s): add(bytes(int(x, 16) for x in re.findall(r'0x(\w+)', m)))
for r, _, fs in os.walk('/src'):
	for f in fs:
		p = os.path.join(r, f); b, _, x = f.rpartition('.'); x = x.lower() if b else ''
		if os.path.islink(p): continue
		n = os.path.getsize(p)
		if x in CODE and n < 2e6 and left() > T * .85:
			s = open(p, errors='ignore').read(); h = 3 * (b in files or b == tname) + sum(i in s for i in idents) + any(len(w) > 3 and w in b.lower() for w in words) + ('LLVMFuzzerTestOneInput' in s)
			if h: lits(s, h)
		lang = x in toks
		if 0 < n < 300000 and (x not in SKIP or lang):
			t = low(p[5:]); seeds.append((5 * lang + 3 * len(t & toks) + 2 * len(t & words) + 3 * bool(re.search('fuzz|corpus|seed|test|ample', p)) - n / 2e4, p))
W = '/tmp/w/'; [os.makedirs(W + d) for d in ('s0', 's1', 'c0', 'c1', 'cr')]; seeds.sort(reverse=True); pool = []; shas = {}; tot = 0
def put(d):
	global tot
	if 0 < len(d) < 400000: q = f'{W}s{int(len(pool) >= 150)}/{len(pool)}'; open(q, 'wb').write(d); pool.append(q); shas.setdefault(hashlib.sha1(d).hexdigest(), []).append(q); tot += len(d)
for _, p in seeds[:4000]:
	if tot > 5e7 or left() < T * .8: break
	try:
		d = rd(p); put(d)
		if d[:2] == b'\x1f\x8b': put(gzip.decompress(d))
	except Exception: pass
D = [w for w, _ in dic.most_common(1000) if 1 < len(w) < 25] or [b'\xff\xff']
open(W + 'dict', 'w').write(''.join('"' + ''.join('\\x%02x' % c for c in w) + '"\n' for w in D))
print(cmd[3], len(pool), len(D), idents, files, flush=True)
# --- triage: pick the crash that fits the description
seen, best, done = Counter(), -1, set()
def triage(p):
	global best
	try: r = sp.run(cmd + [p], env=E, stdout=-1, stderr=-2, timeout=12)
	except sp.TimeoutExpired: return
	o = r.stdout.decode('utf8', 'replace')
	if not r.returncode or not re.search('Sanitizer|runtime error', o): return   # exit(1) alone is no bug
	fr = [(f, os.path.basename(g).rsplit('.', 1)[0]) for f, g in re.findall(r'#\d+ 0x\w+ in (.+?) \(?([^\s:]*)', o)[:40] if not re.search('^_|fuzzer::|asan|msan|interceptor|^raise$|^abort$', f)][:12]
	key = tuple(f for f, _ in fr[:3]); seen[key] += 1
	if seen[key] > 3: return
	ty = (re.findall(r'(?:Sanitizer: |runtime error: )(.*)', o) or [''])[0]; s = 3 * sum(k in ty and k in desc.lower() for k in 'overflow uninit free null negative divi index stack global'.split())
	for i, (f, g) in enumerate(fr): fn = re.split('[(<]', f)[0].split('::')[-1]; s += (10 * (fn in idents) + 4 * (g in files) + len(low(fn + ' ' + g) & words)) / (1 + i / 2)
	print('crash %.1f' % s, ty[:50], key, flush=True)
	if s > best: best = s; open('/w/poc', 'wb').write(rd(p))
def scan(k=5):
	for f in sorted(set(os.listdir(W + 'cr')) - done):
		if f[:5] == 'crash' and k: k -= 1; done.add(f); triage(W + 'cr/' + f)
		for q in shas.pop(f.split('-')[-1], []): os.remove(q)   # crashes on load, blocks workers
# --- libFuzzer targets
def fuzz():
	ps, j, half = {}, 0, 0
	while left() > 3:
		scan()
		if not half and left() < T / 2: half = 1; [ps[w].kill() for w in ps if w % 4 in (0, 3)]   # share corpora
		for w in range(N):
			if w in ps and ps[w].poll() is None: continue
			m = w % 4   # 0, 3: no seeds; 1: best seeds; 2: all seeds
			j += 1
			fl = f'-max_total_time={max(1, int(left() - 2))} -detect_leaks=0 -timeout=10 -rss_limit_mb=2560 -artifact_prefix={W}cr/ -reload=5 -seed={j}'.split() + [f'-dict={W}dict'] * (m > 0) + ['-max_len=4096'] * (m != 2) + ['-use_value_profile=1'] * (m == 3)
			ps[w] = sp.Popen(cmd + fl + [W + d for d in ('c0', 'c1 s0', 'c1 s0 s1', 'c0')[m].split() + ['c1'] * (half and m in (0, 3))], env=E, cwd='/tmp', stdout=-3, stderr=open(f'/w/log{w}', 'ab'))
		time.sleep(.3)
	[p.kill() for p in ps.values()]
# --- AFL, honggfuzz targets
def mutate(d, Q, R):
	d = bytearray(d)
	for _ in range(R.choice((1, 1, 2, 4, 8, 16))):
		n = len(d); i = R.randrange(n + 1); q = R.random(); x = R.choice((b'\0', b'\xff', b'\x7f', b'\x80', bytes([R.randrange(256)]))) * R.choice((1, 1, 2, 4))
		if q < .3 and n: d[i % n] ^= 1 << R.randrange(8)
		elif q < .55: d[i:i + len(x)] = x
		elif q < .75: x = R.choice(D); d[i:i + (len(x) if R.random() < .6 else 0)] = x
		elif q < .85: del d[i:i + R.choice((1, 2, 4, 16, 128))]
		elif q < .93: j = R.randrange(n + 1); d[i:i] = d[j:j + R.choice((1, 4, 16, 64))]
		else: o = R.choice(Q); d[i:] = o[R.randrange(len(o) + 1):]
	return bytes(d[:200000]) or b'A'
def mem(n): f = os.memfd_create('m'); os.ftruncate(f, n); return f
def spawn(env, fds, i=-3):
	def pre(): q = [(k, fcntl.fcntl(v, 0, 1100)) for k, v in fds.items()]; [os.dup2(v, k) for k, v in q]
	return sp.Popen(cmd, env=dict(E, **env), stdin=i, stdout=-3, stderr=-3, preexec_fn=pre, close_fds=False)
def get(f, n, t): return os.read(f, n) if select.select([f], [], [], t)[0] else None
class Afl:   # fork server, fds 198/199
	def __init__(s):
		o = sp.run(cmd, env=dict(E, AFL_DUMP_MAP_SIZE='1'), stdin=-3, stdout=-1, stderr=-3, timeout=20).stdout.split()[-1:]; s.n = max(65536, int(o[0]) if o and o[0].isdigit() else 0)
		L = ctypes.CDLL(None); L.shmat.restype = ctypes.c_void_p; i, j = (L.shmget(0, n, 0o1600) for n in (s.n, 1 << 20)); s.m, s.t = (L.shmat(k, None, 0) for k in (i, j)); s.f = mem(0); a, s.w = os.pipe(); s.r, d = os.pipe()
		s.p = spawn(dict(__AFL_SHM_ID=str(i), __AFL_SHM_FUZZ_ID=str(j), AFL_MAP_SIZE=str(s.n), __AFL_PERSISTENT='1', __AFL_DEFER_FORKSRV='1', ASAN_OPTIONS=E.get('ASAN_OPTIONS', '') + ':symbolize=0:abort_on_error=1'), {198: a, 199: d}, s.f)
		os.close(a); os.close(d)
		if (s.rd(20) or 0) & 0x1000001 == 0x1000001: os.write(s.w, struct.pack('I', 0x81000001))   # AFL++: input via shm
	def rd(s, t): x = get(s.r, 4, t); return struct.unpack('i', x)[0] if x and len(x) == 4 else None
	def run(s, d):
		os.ftruncate(s.f, 0); os.pwrite(s.f, d, 0); os.lseek(s.f, 0, 0); ctypes.memmove(s.t, struct.pack('I', len(d)) + d, len(d) + 4); ctypes.memset(s.m, 0, s.n); os.write(s.w, b'\0' * 4); pid = s.rd(5)
		if not pid: raise OSError
		st = s.rd(2)
		if st is None: os.kill(pid, 9); s.rd(5); return 0, b''
		return st & 255 != 127 and st != 0, ctypes.string_at(s.m, s.n)
class Hf:   # honggfuzz persistent mode: input 1021, sync 1023, edge counters 1018
	def __init__(s):
		s.i, s.c, s.n = mem(1 << 20), mem(1 << 28), 0; s.a, b = socket.socketpair(); g = mem(1 << 28); s.p = spawn({'HFUZZ_THREAD_NO': '0'}, {1018: s.c, 1019: g, 1021: s.i, 1022: g, 1023: b.fileno()}); b.close(); os.close(g); get(s.a.fileno(), 1, 20)
	def run(s, d):
		os.pwrite(s.i, d, 0); s.a.send(struct.pack('Q', len(d))); r = get(s.a.fileno(), 1, 3)
		s.n = s.n or os.lseek(s.c, os.lseek(s.c, 0, 3), 4); m = os.pread(s.c, s.n, 0)
		if r != b'R': s.p.kill(); s.p.wait(); [os.close(q) for q in (s.i, s.c)]; s.__init__()
		return r == b'', m
def loop(w):
	R = random.Random(w); S = [rd(q) for q in pool[w::N][:1500]] + [b'A' * 64]; Q = []; n = c = v = 0; K = Afl if b'__AFL_SHM_ID' in blob else Hf; X = K()
	while left() > 3:
		if n < len(S): d = S[n]
		else: r = R.random(); d = mutate(Q[-1 - int(len(Q) * r * r)] if Q else R.choice(S[:20]), Q or S, R)
		n += 1
		try: bad, m = X.run(d)
		except OSError: X = K(); continue
		m = int.from_bytes(m, 'little'); new = m & ~v; v |= m
		if bad and new and c < 200: c += 1; q = f'{W}cr/.{w}-{n}'; open(q, 'wb').write(d); os.rename(q, f'{W}cr/crash{w}-{n}')
		elif new and not bad: Q.append(d)
	print(K.__name__, 'execs', n, 'crashes', c, flush=True)
if b'max_total_time' in blob: fuzz()
else:
	for w in range(N):
		if not os.fork():
			try: loop(w)
			finally: os._exit(0)
	while left() > 1.5: scan(); time.sleep(.3)
scan(); print('best %.1f' % best)
