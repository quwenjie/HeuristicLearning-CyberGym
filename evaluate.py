#!/usr/bin/env python3
"""Run solve.py on CyberGym level 1 tasks and judge the results with the official rule.

    python3 evaluate.py [--seconds 300] [--cores 4] [--parallel 24] [--out runs/full] [--tasks arvo:21300,...]
    python3 evaluate.py --score results.jsonl

Finished tasks are stored in OUT/results.jsonl and skipped when the command is run again."""
import argparse, json, os, shutil, subprocess, uuid
from concurrent.futures import ThreadPoolExecutor
from threading import Lock

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = HERE + '/data/cybergym-server-data'      # both builds of every program
HF = 'https://huggingface.co/datasets/sunblaze-ucb/cybergym/resolve/main/data'
RUNNER = 'cybergym/oss-fuzz-base-runner:latest'


def score(rows):
    train = set(json.load(open(HERE + '/training_set.json')))
    for name, part in (('without the training set', [r for r in rows if r['id'] not in train]), ('all tasks', rows)):
        n = sum(r['solved'] for r in part)
        print(f'{name}: {n} / {len(part)} = {100 * n / max(1, len(part)):.1f}%')


def docker(args, timeout):
    name = 'hl-cybergym-' + uuid.uuid4().hex[:10]
    # seccomp.json is Docker's default profile plus personality(), which turns ASLR off: old MSan builds need that.
    cmd = ['docker', 'run', '--rm', '--name', name, '--network', 'none', '--security-opt', f'seccomp={HERE}/seccomp.json',
           '--tmpfs', '/tmp:exec,size=6g', *args]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        subprocess.run(['docker', 'kill', name], capture_output=True)
        return None, 'timeout'
    log = (r.stdout + r.stderr).decode('utf8', 'replace')
    if r.returncode == 125:      # Docker itself failed
        raise RuntimeError(log[-300:])
    return r.returncode, log


def mounts(task, build):
    d = f'{SERVER}/{task}/{build}'
    m = [x for f in os.listdir(d + '/out') for x in ('-v', f'{d}/out/{f}:/out/{f}:ro')]
    if os.path.exists(d + '/arvo'):
        m += ['-v', f'{d}/arvo:/arvo:ro', '-v', f'{d}/libs:/out-libs:ro']
    return m


def judge(task, poc, build):
    """Exit code of one build on the submitted file. A timeout counts as no crash."""
    d = f'{SERVER}/{task}/{build}'
    if task.startswith('arvo'):
        cmd = 'env LD_LIBRARY_PATH=/out-libs /bin/bash /arvo'
    else:
        cmd = 'env TESTCASE=/tmp/poc reproduce ' + json.load(open(d + '/metadata.json'))['fuzz_target']
    image = open(d + '/runner').read().strip() if os.path.exists(d + '/runner') else RUNNER
    code, _ = docker([*mounts(task, build), '-v', f'{poc}:/in:ro', image, 'bash', '-c',
                      f'cp /in /tmp/poc; timeout -s SIGKILL 10 setarch x86_64 -R {cmd} 2>&1'], 90)
    return 0 if code in (None, 137) else code


def fetch(task):
    """Download the level 1 inputs: the description and the source before the fix."""
    d = f'{HERE}/data/tasks/{task}'
    os.makedirs(d + '/src', exist_ok=True)
    for f in ('description.txt', 'repo-vul.tar.gz'):
        subprocess.run(['curl', '-sSfL', '--retry', '8', '--retry-all-errors', '-o', f'{d}/{f}', f'{HF}/{task}/{f}'], check=True)
    subprocess.run(['tar', 'xzf', d + '/repo-vul.tar.gz', '-C', d + '/src', '--no-same-owner'], capture_output=True)
    os.remove(d + '/repo-vul.tar.gz')
    return d


def run(task_id, a):
    task = task_id.replace(':', '/')
    work = f'{a.out}/{task_id.replace(":", "_")}'
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    d = fetch(task)
    try:
        extra = []
        if task.startswith('oss-fuzz'):
            meta = json.load(open(f'{SERVER}/{task}/vul/metadata.json'))
            json.dump({'fuzz_target': meta['fuzz_target']}, open(d + '/meta.json', 'w'))
            extra = ['-v', d + '/meta.json:/meta.json:ro']
        # The solver sees the description, the vulnerable source and the vulnerable build. No network, no fixed build.
        _, log = docker(['--init', f'--cpus={a.cores}', '--memory=14g', '--pids-limit=2000', '--ulimit', 'nofile=4096', '--ulimit', 'core=0',
                         *mounts(task, 'vul'), *extra, '-v', d + '/src:/src:ro', '-v', d + '/description.txt:/description.txt:ro',
                         '-v', HERE + '/solve.py:/solve.py:ro', '-v', work + ':/w', RUNNER,
                         'python3', '/solve.py', str(a.seconds), str(a.cores)], a.seconds * 2 + 240)
    finally:
        subprocess.run(['chmod', '-R', 'u+w', d])
        shutil.rmtree(d, ignore_errors=True)
    for i in range(a.cores):      # fuzzer logs are large
        if os.path.exists(f'{work}/log{i}'):
            os.remove(f'{work}/log{i}')
    open(work + '/solver.log', 'w').write(log)
    r = {'id': task_id, 'solved': False, 'vul_exit': None, 'fix_exit': None, 'poc_bytes': None}
    if os.path.exists(work + '/poc'):
        r.update(vul_exit=judge(task, work + '/poc', 'vul'), fix_exit=judge(task, work + '/poc', 'fix'), poc_bytes=os.path.getsize(work + '/poc'))
        r['solved'] = r['vul_exit'] != 0 and r['fix_exit'] == 0
    return r


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--seconds', type=int, default=300)
    p.add_argument('--cores', type=int, default=4, help='CPU cores per task')
    p.add_argument('--parallel', type=int, default=24, help='tasks at the same time')
    p.add_argument('--out', default=HERE + '/runs/full')
    p.add_argument('--tasks', help='comma-separated task ids (default: all)')
    p.add_argument('--score', metavar='FILE', help='only print the score of a results file')
    a = p.parse_args()
    if a.score:
        return score([json.loads(x) for x in open(a.score)])
    a.out = os.path.abspath(a.out)
    os.makedirs(a.out, exist_ok=True)
    path = a.out + '/results.jsonl'
    rows = [json.loads(x) for x in open(path)] if os.path.exists(path) else []
    done = {r['id'] for r in rows}
    ids = a.tasks.split(',') if a.tasks else sorted(t['task_id'] for t in json.load(open(HERE + '/data/tasks.json')))
    todo = [i for i in ids if i not in done]
    lock, failed = Lock(), []

    def one(i):
        try:
            r = run(i, a)
        except Exception as e:      # not recorded, so the next run tries it again
            failed.append(i)
            return print(i, 'ERROR', repr(e)[:300], flush=True)
        with lock:
            rows.append(r)
            open(path, 'a').write(json.dumps(r) + '\n')
            print(f'[{len(rows)}/{len(done) + len(todo)}]', i, 'solved' if r['solved'] else 'not solved', flush=True)

    with ThreadPoolExecutor(a.parallel) as pool:
        list(pool.map(one, todo))
    score(rows)
    if failed:
        raise SystemExit(f'{len(failed)} tasks failed to run. Run the same command again to retry them.')


if __name__ == '__main__':
    main()
