"""Generate entirely synthetic fixtures and a deterministic manifest locally."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path

root=Path(__file__).parent / "generated"
root.mkdir(exist_ok=False)
artifacts=root/"artifacts"
artifacts.mkdir()
now=dt.datetime(2026,1,2,tzinfo=dt.timezone.utc)
created=now-dt.timedelta(minutes=30)
start=now-dt.timedelta(hours=1)
def artifact(name,payload,kind):
    file=artifacts/name
    file.write_bytes(payload)
    os.utime(file,(created.timestamp(),created.timestamp()))
    return dict(path=name,sha256=hashlib.sha256(payload).hexdigest(),bytes=len(payload),
                evidence_type=kind,observed_at=now.isoformat())
a=artifact("build.log",b"SYNTHETIC FIXTURE: 3 checks completed\n","test-log")
b=artifact("render.svg",b'<svg xmlns="http://www.w3.org/2000/svg" width="220" height="100"><rect width="220" height="100" fill="#4466aa"/><circle cx="110" cy="50" r="30" fill="#ffeeaa"/></svg>\n',"render")
c=dict(b,path="missing.svg")
d=dict(a,sha256="0"*64)
def job(ident,title,claim,items):
    return dict(id=ident,title=title,status=claim,started_at=start.isoformat(),artifacts=items)
manifest=dict(version=1,jobs=[job("demo-build","Synthetic build","complete",[a]),
    job("demo-render","Synthetic render; additional evidence missing","complete",[b,c]),
    job("demo-old","Incorrect checksum","complete",[d])])
(root/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n",encoding="utf-8")
print("Synthetic demo generated.")
