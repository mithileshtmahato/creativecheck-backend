import sys,os,json
sys.path.insert(0,os.path.dirname(__file__))
from fastapi.testclient import TestClient
import app as A
c=TestClient(A.app)
def up(f,tol=5):
    with open(os.environ.get('VIDEO_DIR','/tmp/vt')+'/'+f,'rb') as fh: return c.post('/api/qc/upload',files={'file':(f,fh,'video/mp4')},data={'tolerance_pct':tol}).json()
def show(f,tol=5):
    r=up(f,tol);print(f'--- {f}: {r["overall"]}', r.get('message',''), r.get('totals',''))
    for k in r.get('checks',[]):
        if k['status']!='PASS' or f=='good.mp4': print('   ',k['status'].ljust(6),k['parameter'].ljust(16),k['detected'],'|',k['message'])
    return r
print(c.get('/api/health').json())
for f in ['good.mp4','wrong_dims.mp4','fps30.mp4','vbr_crf.mp4','abr.mp4','nocolor.mp4','bt601.mp4','fake.mp4','mpeg4.mp4']: show(f)
print('--- tolerance 30% on abr'); show('abr.mp4',25)
