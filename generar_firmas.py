"""Genera firmas.txt a partir de listas públicas:
  - ESET malware-ioc (BSD-2-Clause)   https://github.com/eset/malware-ioc
  - Echap stalkerware-indicators (CC-BY 4.0)   https://github.com/AssoEchap/stalkerware-indicators
Uso: python3 generar_firmas.py carpeta_eset carpeta_echap salida.txt"""
import csv, datetime, pathlib, re, sys, yaml
eset, echap, salida = map(pathlib.Path, sys.argv[1:4])
VACIO = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
# llaves públicas de prueba de Android: las usan también apps legítimas
PRUEBA = {'61ed377e85d386a8dfee6b864bd85b0bfaa5af81', '27196e386b875e76adf700e7ea84e4c6eee33dfa',
          '5b368cff2da2686996bc95eac190eaa4f5630fe5', 'b79df4a82e90b57ea76525ab7037ab238a42f5d3'}
datos = {}
def poner(tipo, valor, nombre):
    datos.setdefault((tipo, valor), re.sub(r'[|\r\n]', ' ', str(nombre)).strip())
for f in sorted(echap.glob('samples.csv')):
    for r in csv.DictReader(f.open(encoding='utf-8')):
        h = r['SHA256'].strip().lower()
        if re.fullmatch('[0-9a-f]{64}', h) and h != VACIO: poner('E', h[:24], r['App'])
for archivo, p, c in (('ioc.yaml', 'P', 'C'), ('watchware.yaml', 'Q', 'D')):
    for a in yaml.safe_load((echap / archivo).open(encoding='utf-8')):
        for x in a.get('packages') or []: poner(p, x.strip(), a['name'])
        for x in a.get('certificates') or []:
            x = str(x).replace(':', '').strip().lower()
            # el certificado de una app parental lo comparten las demás apps de su empresa (Microsoft, etc.)
            if c == 'C' and re.fullmatch('[0-9a-f]{40}', x) and x not in PRUEBA: poner(c, x, a['name'])
for f in sorted(eset.rglob('*sha256*')):
    if not f.is_file() or '.git' in f.parts: continue
    fam = f.relative_to(eset).parts[0]
    for h in re.findall(r'\b[0-9a-fA-F]{64}\b', f.read_text(errors='ignore')):
        if h.lower() != VACIO: poner('H', h.lower()[:24], fam)
if len(datos) < 5000: sys.exit('Muy pocas firmas (%d): no se publica' % len(datos))
nombres = sorted(set(datos.values())); idx = {n: i for i, n in enumerate(nombres)}
l = ['V|%s|%d' % (datetime.date.today().strftime('%Y%m%d'), len(datos))] + ['N|' + n for n in nombres]
l += ['%s|%s|%d' % (t, v, idx[n]) for (t, v), n in sorted(datos.items())] + ['FIN']
salida.write_text('\n'.join(l) + '\n', encoding='utf-8')
from collections import Counter
print(l[0], Counter(k[0] for k in datos))
