import copy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import proof_board as pb

NOW = dt.datetime(2026, 1, 2, tzinfo=pb.UTC)
START = NOW - dt.timedelta(hours=1)

class ProofTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.home = Path(self.tmp.name)
        self.root = self.home / "artifacts"
        self.root.mkdir()
        self.file = self.root / "result.txt"
        self.file.write_bytes(b"synthetic proof\n")
        self.set_mtime(self.file, NOW - dt.timedelta(minutes=15))
        self.art = dict(path="result.txt", sha256=hashlib.sha256(self.file.read_bytes()).hexdigest(),
                        bytes=self.file.stat().st_size, observed_at=NOW.isoformat(), evidence_type="test-log")
        self.job = dict(id="job-001", title="Example", status="complete", started_at=START.isoformat(), artifacts=[self.art])
        self.manifest = dict(version=1, jobs=[self.job])
        self.manifest_path = self.home / "manifest.json"
        self.out = self.home / "report"
    def tearDown(self):
        self.tmp.cleanup()
    def set_mtime(self,path,value):
        os.utime(path,(value.timestamp(),value.timestamp()))
    def load(self):
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        return pb.load_manifest(self.manifest_path)
    def report(self):
        return pb.verify(self.load(), self.root, NOW)
    def artifact(self):
        return self.report()["jobs"][0]["artifacts"][0]
    def test_verified(self):
        self.assertEqual(self.report()["totals"],dict(verified=1,partial=0,unverified=0))
    def test_false_complete_missing(self):
        self.art["path"]="absent.txt"
        self.assertEqual(self.report()["jobs"][0]["state"],"unverified")
        self.assertEqual(self.artifact()["reason"],"artifact missing")
    def test_partial(self):
        self.job["artifacts"].append(dict(self.art,path="missing.txt"))
        self.assertEqual(self.report()["jobs"][0]["state"],"partial")
    def test_running_not_verified(self):
        self.job["status"]="running"
        self.assertEqual(self.report()["jobs"][0]["state"],"partial")
    def test_failed_claim_not_verified(self):
        self.job["status"]="failed"
        self.assertEqual(self.report()["jobs"][0]["state"],"partial")
    def test_stale(self):
        self.job["started_at"]=(NOW-dt.timedelta(days=9)).isoformat()
        self.art["observed_at"]=(NOW-dt.timedelta(days=8)).isoformat()
        self.assertEqual(self.artifact()["reason"],"stale evidence")
    def test_future(self):
        self.art["observed_at"]=(NOW+dt.timedelta(seconds=1)).isoformat()
        self.assertEqual(self.artifact()["reason"],"invalid evidence chronology")
    def test_prestamp(self):
        self.art["observed_at"]=(START-dt.timedelta(seconds=1)).isoformat()
        self.assertEqual(self.artifact()["reason"],"invalid evidence chronology")
    def test_old_file(self):
        self.set_mtime(self.file,START-dt.timedelta(seconds=1))
        self.assertEqual(self.artifact()["reason"],"file timestamp outside job/evidence window")
    def test_post_observation(self):
        self.set_mtime(self.file,NOW+dt.timedelta(seconds=1))
        self.assertEqual(self.artifact()["reason"],"file timestamp outside job/evidence window")
    def test_hash(self):
        self.art["sha256"]="0"*64
        self.assertEqual(self.artifact()["reason"],"SHA-256 mismatch")
    def test_bytes(self):
        self.art["bytes"]+=1
        self.assertEqual(self.artifact()["reason"],"byte count mismatch")
    def test_path_traversal(self):
        for path in ["../escape.txt","a/../b","/absolute","C:/secret","//server/a",
                     "a\\b","data.txt:stream","a//b","a/./b","NUL.txt","dir/a."]:
            with self.subTest(path=path):
                self.art["path"]=path
                with self.assertRaises(pb.ManifestError): self.load()
    def test_hardlink(self):
        alias=self.home / "alias.txt"
        os.link(self.file,alias)
        self.assertIn("unsafe",self.artifact()["reason"])
    def test_symlink(self):
        dest=self.root/"link.txt"
        try: dest.symlink_to(self.file)
        except OSError: self.skipTest("OS disallows symlink creation")
        self.art["path"]="link.txt"
        self.assertIn("unsafe",self.artifact()["reason"])
    def test_duplicate_job(self):
        self.manifest["jobs"].append(copy.deepcopy(self.job))
        self.manifest["jobs"][1]["id"]="JOB-001"
        with self.assertRaises(pb.ManifestError): self.load()
    def test_duplicate_path(self):
        self.job["artifacts"].append(dict(self.art,path="RESULT.TXT"))
        with self.assertRaises(pb.ManifestError): self.load()
    def test_duplicate_json_key(self):
        self.manifest_path.write_text('{"version":1,"version":1,"jobs":[]}',encoding="utf-8")
        with self.assertRaises(pb.ManifestError): pb.load_manifest(self.manifest_path)
    def test_invalid_schema(self):
        for field,value in [("bytes",True),("sha256","bad"),("observed_at","2026-01-01"),("evidence_type",[])]:
            with self.subTest(field=field):
                old=self.art[field];self.art[field]=value
                with self.assertRaises(pb.ManifestError): self.load()
                self.art[field]=old
    def test_empty_jobs(self):
        self.manifest["jobs"]=[]
        with self.assertRaises(pb.ManifestError): self.load()
    def test_xss(self):
        self.job["title"]='<script>alert("x")</script><img src=x onerror=alert(1)>'
        output=pb.render_html(self.report())
        self.assertNotIn("<script>",output)
        self.assertNotIn("<img ",output)
        self.assertIn("&lt;script&gt;",output)
        self.assertIn("Content-Security-Policy",output)
    def run_cli(self,extra=()):
        self.load()
        return subprocess.run([sys.executable,"-B",str(Path(pb.__file__).resolve()),str(self.manifest_path),"--root",
             str(self.root),"--out",str(self.out),"--as-of",NOW.isoformat(),*extra],capture_output=True,text=True)
    def test_cli_success(self):
        run=self.run_cli(["--require-verified"])
        self.assertEqual(run.returncode,0,run.stderr)
        self.assertEqual(json.loads((self.out/"report.json").read_text())["totals"]["verified"],1)
        self.assertTrue((self.out/"index.html").is_file())
    def test_cli_gate(self):
        self.art["sha256"]="0"*64
        run=self.run_cli(["--require-verified"])
        self.assertEqual(run.returncode,2,run.stderr)
        self.assertTrue((self.out/"report.json").is_file())
    def test_cli_refuses_existing_output(self):
        self.out.mkdir()
        marker=self.out/"index.html";marker.write_text("keep")
        run=self.run_cli()
        self.assertEqual(run.returncode,1)
        self.assertEqual(marker.read_text(),"keep")

if __name__=="__main__": unittest.main()
