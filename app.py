from __future__ import annotations
import os, io, re, time, zipfile, logging, datetime as dt
from pathlib import Path
from typing import List, Tuple, Optional
from flask import Flask, request, render_template, send_file, abort, url_for
from flask_httpauth import HTTPBasicAuth
import chardet
from lxml import etree

BASE_DIR = Path(__file__).parent.resolve()
UPLOADS = BASE_DIR / "uploads"
CORRIGIDOS = BASE_DIR / "corrigidos"
LOGFILE = BASE_DIR / "corrigir_xml.log"

MAX_FILE_MB = int(os.getenv("MAX_FILE_MB", "50"))
KEEP_LOCAL_FILES = os.getenv("KEEP_LOCAL_FILES", "false").lower() == "true"
AUTH_ENABLED = os.getenv("AUTH_ENABLED", "true").lower() == "true"
AUTH_USERNAME = os.getenv("AUTH_USERNAME", "admin")
AUTH_PASSWORD = os.getenv("AUTH_PASSWORD", "changeme")

STORAGE_PROVIDER = os.getenv("STORAGE_PROVIDER", "gcs")
GCS_BUCKET = os.getenv("GCS_BUCKET", "")
S3_BUCKET = os.getenv("S3_BUCKET", "")
S3_REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")

for d in (UPLOADS, CORRIGIDOS):
    d.mkdir(parents=True, exist_ok=True)

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s",
                    handlers=[logging.FileHandler(LOGFILE, encoding="utf-8"), logging.StreamHandler()])
log = logging.getLogger("corretor-xml")

app = Flask(__name__)
auth = HTTPBasicAuth()

@auth.verify_password
def verify(username, password):
    if not AUTH_ENABLED:
        return True
    return username == AUTH_USERNAME and password == AUTH_PASSWORD

class Storage:
    def __init__(self):
        self.provider = STORAGE_PROVIDER
        self.keep_local = KEEP_LOCAL_FILES
        self.local_dir = CORRIGIDOS
        self._gcs_client = None
        self._s3_client = None
    def _gcs(self):
        if self._gcs_client is None:
            from google.cloud import storage
            self._gcs_client = storage.Client()
        return self._gcs_client
    def _s3(self):
        if self._s3_client is None:
            import boto3
            self._s3_client = boto3.client("s3", region_name=S3_REGION)
        return self._s3_client
    def put(self, name: str, data: bytes) -> None:
        if self.provider == "gcs" and GCS_BUCKET:
            bucket = self._gcs().bucket(GCS_BUCKET)
            blob = bucket.blob(name)
            blob.upload_from_string(data, content_type=_mime_for(name))
        elif self.provider == "s3" and S3_BUCKET:
            self._s3().put_object(Bucket=S3_BUCKET, Key=name, Body=data, ContentType=_mime_for(name))
        if self.keep_local or self.provider == "local":
            (self.local_dir / name).parent.mkdir(parents=True, exist_ok=True)
            (self.local_dir / name).write_bytes(data)
    def list(self, prefix: str = "") -> List[str]:
        files = []
        if self.provider == "gcs" and GCS_BUCKET:
            bucket = self._gcs().bucket(GCS_BUCKET)
            for blob in bucket.list_blobs(prefix=prefix):
                files.append(blob.name)
        elif self.provider == "s3" and S3_BUCKET:
            resp = self._s3().list_objects_v2(Bucket=S3_BUCKET, Prefix=prefix)
            for it in resp.get("Contents", []):
                files.append(it["Key"])
        if self.keep_local or self.provider == "local":
            for p in (self.local_dir).glob(f"{prefix}*"):
                if p.is_file():
                    files.append(p.name)
        return sorted(set(files))
    def get(self, name: str) -> Optional[bytes]:
        if self.provider == "gcs" and GCS_BUCKET:
            bucket = self._gcs().bucket(GCS_BUCKET)
            blob = bucket.blob(name)
            if blob.exists():
                return blob.download_as_bytes()
        elif self.provider == "s3" and S3_BUCKET:
            try:
                obj = self._s3().get_object(Bucket=S3_BUCKET, Key=name)
                return obj["Body"].read()
            except Exception:
                pass
        p = self.local_dir / name
        if p.exists():
            return p.read_bytes()
        return None

storage = Storage()

CTRL_INVALID = [*(chr(c) for c in range(0x00, 0x09)), *(chr(c) for c in range(0x0B, 0x0C)), *(chr(c) for c in range(0x0E, 0x20)), "\uFFFD"]
CTRL_KEEP = {"\t", "\n", "\r"}
CTRL_INVALID = [c for c in CTRL_INVALID if c not in CTRL_KEEP]

MOJIBAKE_MAP = {"Ã¡":"á","Ã©":"é","Ã­":"í","Ã³":"ó","Ãº":"ú","Ã£":"ã","Ãµ":"õ","Ã‡":"Ç","Ã§":"ç","Ã":"Á","Ã":"É","Ã":"Í","Ã":"Ó","Ã":"Ú","Ã":"Ã","Ã":"Õ"}
REPLACEMENT_PATTERNS = [(re.compile(r"A\?"),"ã"),(re.compile(r"A\?A\?"),"ação"),(re.compile(r"nA\?"),"ção"),(re.compile(r"A\?s"),"ás")]
XML_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, remove_blank_text=False, ns_clean=False)

def detect_encoding(raw: bytes) -> Tuple[str, float]:
    d = chardet.detect(raw)
    enc = (d.get("encoding") or "utf-8").lower()
    conf = float(d.get("confidence") or 0.0)
    return enc, conf

def sanitize_text(s: str) -> str:
    for ch in CTRL_INVALID: s = s.replace(ch, "")
    for bad, good in MOJIBAKE_MAP.items():
        if bad in s: s = s.replace(bad, good)
    for pat, repl in REPLACEMENT_PATTERNS: s = pat.sub(repl, s)
    return s

def correct_xml_bytes(raw: bytes, fname: str) -> Tuple[bytes, str, str]:
    enc, conf = detect_encoding(raw)
    enc_label = f"{enc}:{conf:.2f}"
    try:
        text = raw.decode(enc, errors="strict") if conf >= 0.6 else raw.decode(enc, errors="replace")
    except Exception:
        text = raw.decode("utf-8", errors="replace"); enc_label = f"utf-8:fallback"
    try:
        root = etree.fromstring(text.encode("utf-8"), parser=XML_PARSER)
    except Exception:
        fixed = regex_text_level_fix(text)
        root = etree.fromstring(fixed.encode("utf-8"), parser=XML_PARSER); text = fixed
    changed = 0
    for elem in root.iter():
        if isinstance(elem, etree._Comment): continue
        if elem.text is not None and not isinstance(elem, etree._ElementUnicodeResult):
            new = sanitize_text(elem.text); 
            if new != elem.text: elem.text = new; changed += 1
        if elem.tail is not None:
            newt = sanitize_text(elem.tail);
            if newt != elem.tail: elem.tail = newt; changed += 1
    out_bytes = etree.tostring(root, encoding="utf-8", xml_declaration=True, with_tail=True)
    return out_bytes, enc_label, f"substituicoes={changed}"

def regex_text_level_fix(text: str) -> str:
    for ch in CTRL_INVALID: text = text.replace(ch, "")
    for bad, good in MOJIBAKE_MAP.items(): text = text.replace(bad, good)
    for pat, repl in REPLACEMENT_PATTERNS: text = pat.sub(repl, text)
    return text

def _mime_for(name: str) -> str:
    return "application/xml" if name.lower().endswith(".xml") else "application/zip"

@app.get("/")
@auth.login_required
def index():
    return render_template("index.html")

@app.post("/processar")
@auth.login_required
def processar():
    if "files" not in request.files: abort(400, "Nenhum arquivo enviado.")
    files = request.files.getlist("files")
    ts = dt.datetime.utcnow().strftime("%Y%m%d%H%M%S")
    summary = []; outputs: List[Tuple[str, bytes]] = []
    for f in files:
        fname = Path(f.filename or "").name
        if not fname.lower().endswith(".xml"):
            summary.append({"name": fname, "encoding": "-", "size_in": 0, "size_out": 0, "ok": False, "msg": "extensão não permitida"}); continue
        blob = f.read(); size_in = len(blob)
        if size_in > MAX_FILE_MB * 1024 * 1024:
            summary.append({"name": fname, "encoding": "-", "size_in": size_in, "size_out": 0, "ok": False, "msg": f"> {MAX_FILE_MB} MB"}); continue
        t0 = time.time(); status = "OK"; msg = ""; enc_label = "-"
        try:
            out, enc_label, msg = correct_xml_bytes(blob, fname)
            outname = f"{Path(fname).stem}_corrigido_{ts}.xml"; outputs.append((outname, out)); size_out = len(out)
        except Exception as e:
            status = "ERRO"; size_out = 0; msg = str(e)
        t1 = time.time()
        log.info(f"arquivo=\"{fname}\" | enc=\"{enc_label}\" | size_in={size_in} | size_out={size_out} | dur_ms={int((t1-t0)*1000)} | status={status} | msg=\"{msg}\"")
        summary.append({"name": fname,"encoding": enc_label,"size_in": size_in,"size_out": size_out,"ok": status == "OK","msg": msg})
    if len(outputs) == 0: return render_template("index.html", summary=summary, download_ready=False)
    if len(outputs) == 1:
        oname, obytes = outputs[0]; storage.put(oname, obytes)
        return send_file(io.BytesIO(obytes), mimetype="application/xml", as_attachment=True, download_name=oname)
    zipname = f"xml_corrigidos_{ts}.zip"; zipmem = io.BytesIO()
    with zipfile.ZipFile(zipmem, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for oname, obytes in outputs: zf.writestr(oname, obytes)
    zipmem.seek(0); storage.put(zipname, zipmem.getvalue())
    return send_file(zipmem, mimetype="application/zip", as_attachment=True, download_name=zipname)

@app.get("/download/<path:name>")
@auth.login_required
def baixar(name: str):
    data = storage.get(Path(name).name)
    if data is None: abort(404)
    mt = _mime_for(name)
    return send_file(io.BytesIO(data), mimetype=mt, as_attachment=True, download_name=Path(name).name)

@app.get("/dashboard")
@auth.login_required
def dashboard():
    files = storage.list()
    tail = ""
    try:
        with open(LOGFILE, "r", encoding="utf-8") as fh:
            lines = fh.readlines()[-200:]; tail = "".join(lines)
    except Exception: pass
    html = ["<h1>Dashboard</h1>", "<h3>Arquivos</h3>", "<ul>"]
    for fn in files:
        html.append(f"<li><a href='/download/{fn}'>{fn}</a></li>")
    html.append("</ul><h3>Log (últimas linhas)</h3><pre>"); html.append(tail); html.append("</pre>")
    return "".join(html)

@app.get("/log")
@auth.login_required
def baixar_log():
    if not LOGFILE.exists(): return abort(404)
    return send_file(LOGFILE, mimetype="text/plain", as_attachment=True, download_name="corrigir_xml.log")

@app.get("/health")
def health():
    return {"ok": True, "ts": datetime.utcnow().isoformat()}
