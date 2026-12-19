#!/usr/bin/env python3
"""Builds the spyware indicator lists from PUBLIC research:
  - mvt-project/mvt-indicators (MIT licence)            -> includes intellexa_predator (Predator)
  - AmnestyTech/investigations (CC-BY, credit Amnesty)  -> includes 2021-12-16_cytrox (Predator)
Usage: build_spyware.py <mvt-indicators dir> <amnesty investigations dir>
Writes rules/spyware.txt (domains, for the phone) and pc/ioc.json (all Android-relevant indicators, for the PC checker).
Indicators that are famous/shared sites (top list, free hosts, shorteners) are dropped so normal sites are never flagged."""
import json, glob, os, re, sys, datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
mvt, amn = sys.argv[1], sys.argv[2]
rules = json.load(open(os.path.join(ROOT, 'rules/rules.json'), encoding='utf-8'))
popular = {l.strip().lower() for l in open(os.path.join(ROOT, 'rules/popular.txt'), encoding='utf-8') if l.strip() and not l.startswith('#')}
shared = set(rules.get('freeHosts', [])) | set(rules.get('shorteners', [])) | popular
DOM = re.compile(r'^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')

def family(path):
    d = os.path.relpath(path).split(os.sep)
    return d[-2] if len(d) > 1 else os.path.basename(path)

out = {'domains': {}, 'app_ids': {}, 'cert_sha256': {}, 'file_sha256': {}, 'process_names': {}, 'file_names': {}, 'android_props': {}}
KIND = {'domain-name:value': 'domains', 'app:id': 'app_ids', 'app:cert.sha256': 'cert_sha256', 'file:hashes.sha256': 'file_sha256',
        'process:name': 'process_names', 'file:name': 'file_names', 'android-property:name': 'android_props'}
dropped = []
files = sorted(glob.glob(os.path.join(mvt, '**/*.stix2'), recursive=True)) + sorted(glob.glob(os.path.join(amn, '**/*.stix2'), recursive=True))
for f in files:
    src = ('mvt-indicators (MIT)' if f.startswith(mvt) else 'Amnesty International (CC-BY)') + ': ' + family(f)
    for o in json.load(open(f, encoding='utf-8')).get('objects', []):
        if o.get('type') != 'indicator': continue
        for k, v in re.findall(r"([\w:.-]+)\s*=\s*'([^']+)'", o.get('pattern', '')):
            kind = KIND.get(k)
            if not kind: continue
            v = v.strip()
            if kind == 'domains':
                v = v.lower().rstrip('.')
                if v.startswith('www.'): v = v[4:]
                if not DOM.match(v) or v in shared or any(v == s for s in shared):
                    dropped.append(v); continue
            out[kind].setdefault(v, src)

today = datetime.date.today().isoformat()
# safety: a broken download or a changed format must never replace a good list with a tiny one
if len(out['domains']) < 3000:
    sys.exit(f'only {len(out["domains"])} spyware domains: keeping the old list')
with open(os.path.join(ROOT, 'rules/spyware.txt'), 'w', encoding='utf-8') as w:
    w.write(f'# Fylakas spyware list {today}: {len(out["domains"])} addresses used by spyware (Predator, Pegasus and others).\n')
    w.write('# Sources: mvt-project/mvt-indicators (MIT licence) and Amnesty International Security Lab, AmnestyTech/investigations (CC-BY).\n')
    for d in sorted(out['domains']): w.write(d + '\n')
out['_about'] = {'date': today, 'sources': ['https://github.com/mvt-project/mvt-indicators (MIT)', 'https://github.com/AmnestyTech/investigations (CC-BY, Amnesty International)']}
os.makedirs(os.path.join(ROOT, 'pc'), exist_ok=True)
with open(os.path.join(ROOT, 'pc/ioc.txt'), 'w', encoding='utf-8') as w:
    w.write(f'# date\t{today}\n')
    for kind in sorted(k for k in out if not k.startswith('_')):
        for v, src in sorted(out[kind].items()):
            w.write(f'{kind}\t{v}\t{src}\n')
json.dump(out, open(os.path.join(ROOT, 'pc/ioc.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=0, sort_keys=True)
print({k: len(v) for k, v in out.items() if k != '_about'}, 'dropped', len(dropped), sorted(set(dropped))[:15])
