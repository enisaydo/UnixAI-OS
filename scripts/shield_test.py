"""Trinity · eBPF Kalkan uçtan uca testi:  python3 scripts/shield_test.py
  sahte ssh (ön kontrol + zafiyet torbası) + sahte MorpheusAI → server.py üzerinden API
  Kapsam: sınıflandırma, sunucu yeteneğine göre politika (LSM Override / kprobe / Sigkill), audit/enforce, MorpheusAI gönderimi,
          onay sonucu durum, yama sonrası otomatik kaldırma, kernel önlemleri (sysctl / modprobe / kpatch), bilinen CVE önlemi,
          otomatik üretim, GenAI çıktısının katalog/sunucu ile sınırlanması, MCP aracı
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
fails = 0


def check(cond, msg):
    global fails
    print(f"  {'OK ' if cond else 'FAIL'} {msg}", flush=True)
    fails += 0 if cond else 1


seen = {"morpheus": []}


class Mor(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
        seen["morpheus"].append(body)
        b = json.dumps({"id": f"rem-{len(seen['morpheus'])}", "status": "generated", "title": body["finding"]["title"], "compliance": {"score": 90}}).encode()
        self.send_response(201)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self.send_response(404)
        self.end_headers()


tmp = Path(tempfile.mkdtemp(prefix="trinity-shield-"))
mor = ThreadingHTTPServer(("127.0.0.1", 0), Mor)
threading.Thread(target=mor.serve_forever, daemon=True).start()
data = tmp / "data"
data.mkdir()
state = tmp / "fake_state.json"
state.write_text("{}", encoding="utf-8")
now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
(data / "servers.json").write_text(json.dumps([
    {"name": "web01", "host": "web.host", "tags": [], "enabled": True}, {"name": "k01", "host": "kern.host", "tags": [], "enabled": True},
    {"name": "ssh01", "host": "ssh.host", "tags": [], "enabled": True}, {"name": "lib01", "host": "lib.host", "tags": [], "enabled": True},
]), encoding="utf-8")


def e(adv, sev, cves, pkgs):
    return {"errataId": adv, "title": None, "severity": sev, "issued": "2099-01-01", "rebootSuggested": False, "installable": False,
            "cves": cves, "packages": pkgs, "firstSeen": now}


def bag(key, host, errata):
    return {"key": key, "name": key, "inventoryName": key, "satellite": False, "source": "ssh", "checkedAt": now, "fetchedAt": now, "error": None,
            "errata": errata, "closed": [], "summary": {"counts": {}, "errata": len(errata)}}


(data / "vuln_bags.json").write_text(json.dumps({"lastScan": now, "hosts": {
    "web01": bag("web01", "web.host", [e("RHSA-2099:0005", "Critical", ["CVE-2099-1005"], ["nginx"]), e("RHSA-2099:0001", "Important", ["CVE-2099-1001"], ["nginx"])]),
    "k01": bag("k01", "kern.host", [e("RHSA-2099:0002", "Important", ["CVE-2099-2002"], ["kernel"])]),
    "ssh01": bag("ssh01", "ssh.host", [e("RHSA-2024:4312", "Important", ["CVE-2024-6387"], ["openssh"])]),
    "lib01": bag("lib01", "lib.host", [e("RHSA-2099:0004", "Moderate", ["CVE-2099-4004"], ["openssl"])]),
}}), encoding="utf-8")


def er(adv, title, sev, cves, pkgs, desc):
    return {"advisory": adv, "source": "ssh", "title": title, "severity": sev, "type": "security", "summary": "", "description": desc, "solution": "",
            "cves": cves, "bugs": [], "packages": pkgs, "moduleStreams": [], "cachedAt": now}


(data / "errata_cache.json").write_text(json.dumps({
    "RHSA-2099:0001": er("RHSA-2099:0001", "Important: nginx security update", "Important", ["CVE-2099-1001"], ["nginx-1.20.1-14.el9.x86_64", "nginx-core-1.20.1-14.el9.x86_64"],
                         "Security Fix(es):\n* nginx: heap-based buffer overflow in the resolver allows remote code execution (CVE-2099-1001)"),
    "RHSA-2099:0005": er("RHSA-2099:0005", "Critical: nginx security update", "Critical", ["CVE-2099-1005"], ["nginx-1.20.1-15.el9.x86_64"],
                         "* nginx: path traversal allows reading arbitrary files (CVE-2099-1005)"),
    "RHSA-2099:0002": er("RHSA-2099:0002", "Important: kernel security update", "Important", ["CVE-2099-2002"],
                         ["kernel-5.14.0-427.20.1.el9_4.x86_64", "kernel-core-5.14.0-427.20.1.el9_4.x86_64", "bpftool-7.3.0-427.20.1.el9_4.x86_64"],
                         "* kernel: use-after-free in netfilter nf_tables allows local privilege escalation (CVE-2099-2002)\n* kernel: sctp out-of-bounds write"),
    "RHSA-2024:4312": er("RHSA-2024:4312", "Important: openssh security update", "Important", ["CVE-2024-6387"], ["openssh-8.7p1-38.el9_4.1.x86_64", "openssh-server-8.7p1-38.el9_4.1.x86_64"],
                         "* openssh: regreSSHion - race condition in signal handler allows remote code execution (CVE-2024-6387)"),
    "RHSA-2099:0004": er("RHSA-2099:0004", "Moderate: openssl security update", "Moderate", ["CVE-2099-4004"], ["openssl-libs-3.0.7-27.el9.x86_64"],
                         "* openssl: excessive time spent checking DSA keys may lead to denial of service (CVE-2099-4004)"),
}), encoding="utf-8")

port = 3913
env = {**os.environ, "UNIXAI_DATA_DIR": str(data), "LOG_DIR": str(tmp / "logs"), "PORT": str(port), "HOST": "127.0.0.1",
       "ADMIN_PASSWORD": "", "LDAP_SERVER": "", "UNIXAI_SSH_BIN": sys.executable, "SHIELD_FAKE_STATE": str(state),
       "UNIXAI_SSH_PREFIX": json.dumps([str(HERE / "fake_ssh_shield.py")]), "PIXEL_OFFICE": "false", "SATELLITE_URL": "",
       "MORPHEUS_URL": f"http://127.0.0.1:{mor.server_address[1]}", "MORPHEUS_API_TOKEN": "x" * 24, "PYTHONIOENCODING": "utf-8"}
srv_out = open(tmp / "server.out", "wb")
srv = subprocess.Popen([sys.executable, str(ROOT / "server.py")], cwd=str(ROOT), env=env, stdout=srv_out, stderr=subprocess.STDOUT)


def api(method, path, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}/api{path}", method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"content-type": "application/json", "x-unixai-user": "EnisA"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as ex:
        return ex.code, json.loads(ex.read() or b"{}")


def set_rem(rem_id, status):
    p = data / "remediations.json"
    rows = json.loads(p.read_text(encoding="utf-8"))
    for r in rows:
        if r["id"] == rem_id:
            r["status"] = status
    p.write_text(json.dumps(rows), encoding="utf-8")


def mit(sh, mid):
    return next((m for m in sh["mitigations"] if m["id"] == mid), None)


try:
    for _ in range(50):
        try:
            if api("GET", "/health")[0] == 200:
                break
        except Exception:
            time.sleep(0.2)

    print("Servis kalkanı (nginx, BPF LSM + Tetragon 1.2)")
    st, sh = api("POST", "/shields", {"server": "web01", "advisory": "rhsa-2099:0001"})
    check(st == 201, f"üretildi {st} {sh.get('error', '')}")
    check(sh["kind"] == "service" and "rce" in sh["classes"], f"tür servis, sınıf rce ({sh.get('kind')}, {sh.get('classes')})")
    check([b["path"] for b in sh["classification"]["binaries"]] == ["/usr/sbin/nginx"], "hedef yalnızca nginx (sshd değil)")
    check(sh["preflight"]["ok"] and sh["preflight"]["bpfLsm"] and sh["capabilities"]["lsm"], "ön kontrol: BPF LSM + lsmhooks")
    nx = mit(sh, "noexec")
    check(nx and nx["enabled"] and "lsmhooks:" in nx["content"] and 'hook: "bprm_check_security"' in nx["content"], "noexec: LSM bprm_check_security")
    check(sh["mode"] == "audit" and "action: Post" in nx["content"] and "Override" not in nx["content"], "varsayılan audit: yalnızca Post")
    check('"/usr/sbin/nginx"' in nx["content"] and '"/bash"' in nx["content"], "matchBinaries nginx, Postfix /bash")
    check(mit(sh, "nofiles") and not mit(sh, "nofiles")["enabled"] and not mit(sh, "noegress"), "dosya engeli önerilir ama kapalı; dış bağlantı yok (sınıf değil)")
    check(sh["applyScript"].startswith("#!/bin/bash") and "tetra tracingpolicy add /etc/tetragon/tetragon.tp.d/trinity-rhsa-2099-0001-noexec.yaml" in sh["applyScript"],
          "uygulama betiği: tetra tracingpolicy add")
    check("nofiles" not in sh["applyScript"], "kapalı önlem betikte yok")
    first_id = sh["id"]
    st, sh2 = api("POST", "/shields", {"server": "web01", "advisory": "RHSA-2099:0001"})
    check(st == 201 and sh2["id"] == first_id and len(api("GET", "/shields")[1]["items"]) == 1, "taslak yeniden üretilince aynı kayıt güncellenir")
    st, sh = api("POST", f"/shields/{first_id}", {"mode": "enforce", "enabled": ["noexec", "nofiles"]})
    nx, nf = mit(sh, "noexec"), mit(sh, "nofiles")
    check(st == 200 and sh["mode"] == "enforce" and "action: Override" in nx["content"] and "argError: -1" in nx["content"], "enforce: Override -EPERM")
    check(nf["enabled"] and 'hook: "file_open"' in nf["content"] and '"/etc/shadow"' in nf["content"], "dosya engeli açıldı: LSM file_open /etc/shadow")
    try:
        import yaml  # opsiyonel: politikalar geçerli YAML mi
        for m in sh["mitigations"]:
            if m["engine"] == "tetragon":
                y = yaml.safe_load(m["content"])
                assert y["kind"] == "TracingPolicy" and y["metadata"]["name"] == m["path"].rsplit("/", 1)[-1][:-5]
        check(True, "Tetragon politikaları geçerli YAML")
    except ImportError:
        print("  (PyYAML yok: YAML doğrulaması atlandı)")

    print("Uygulama: MorpheusAI → onay → etkin")
    st, sh = api("POST", f"/shields/{first_id}/deploy", {})
    p = seen["morpheus"][-1]
    f = p["finding"]
    check(st == 200 and sh["status"] == "sent" and sh["deploy"]["remId"] == "rem-1", f"gönderildi {st} {sh.get('error', '')}")
    check(f["title"].startswith("eBPF kalkanı (enforce): RHSA-2099:0001") and f["category"] == "security" and f["priority"] == "P1", "bulgu başlığı, P1")
    check(any("tetra tracingpolicy add" in c for c in f["commands"]) and any("<<'TRINITY_EOF'" in c and "kind: TracingPolicy" in c for c in f["commands"]),
          "komutlar: politika dosyası (heredoc) + tetra add")
    check(p["source"] == "trinity (eBPF kalkan)" and len(p["context"]["files"]) == 2 and p["context"]["mode"] == "enforce", "bağlam: 2 politika dosyası, mod")
    check(api("POST", f"/shields/{first_id}", {"mode": "audit"})[0] == 409, "gönderilmiş kalkan düzenlenemez")
    check(api("POST", f"/shields/{first_id}/deploy", {})[0] == 409, "ikinci kez gönderilemez")
    check(api("DELETE", f"/shields/{first_id}")[0] == 409, "sunucudaki kalkan silinemez")
    set_rem("rem-1", "applied")
    st, sh = api("GET", f"/shields/{first_id}")
    check(sh["status"] == "active" and sh["history"][0]["event"] == "Etkinleşti", "AAP'de uygulanınca → Etkin")

    print("Yama sonrası otomatik kaldırma")
    state.write_text(json.dumps({"patched": ["web.host"]}), encoding="utf-8")
    st, b = api("POST", "/vulns/web01/scan", {})
    check(st == 200 and not b.get("errata"), f"web01 yeniden tarandı, errata kapandı {st} {b.get('error', '')}")
    st, sh = api("GET", f"/shields/{first_id}")
    check(sh["patched"] and sh["status"] == "removing" and sh["removal"]["remId"] == "rem-2", f"kaldırma playbook'u otomatik istendi ({sh['status']})")
    f = seen["morpheus"][-1]["finding"]
    check(f["title"].startswith("eBPF kalkanını kaldır") and "tetra tracingpolicy delete trinity-rhsa-2099-0001-noexec >/dev/null 2>&1 || true" in f["commands"]
          and "rm -f /etc/tetragon/tetragon.tp.d/trinity-rhsa-2099-0001-nofiles.yaml" in f["commands"], "kaldırma komutları")
    set_rem("rem-2", "applied")
    check(api("GET", f"/shields/{first_id}")[1]["status"] == "retired", "kaldırma uygulanınca → Kaldırıldı")
    check(api("GET", "/health")[1]["shield"]["counts"]["retired"] == 1, "health → kalkan sayıları")

    print("Kernel kalkanı (BPF LSM yok, kprobe override var, kpatch yayınlanmış)")
    st, k = api("POST", "/shields", {"server": "k01", "advisory": "RHSA-2099:0002"})
    check(st == 201 and k["kind"] == "kernel", f"tür kernel {st} {k.get('error', '')}")
    ids = [m["id"] for m in k["mitigations"]]
    check(ids == ["sysctl", "modprobe", "kpatch"], f"önlemler sysctl + modprobe + kpatch ({ids})")
    check("user.max_user_namespaces = 0" in mit(k, "sysctl")["content"] and "kernel.unprivileged_bpf_disabled" not in mit(k, "sysctl")["content"],
          "nf_tables → user namespace kapatılır; unprivileged_bpf zaten kapalı")
    check("install sctp /bin/false" in mit(k, "modprobe")["content"] and "yeniden başlatmada" in mit(k, "modprobe")["risk"], "sctp modülü (yüklü → yeniden başlatma notu)")
    kp = mit(k, "kpatch")
    check(kp["enabled"] and kp["advisories"] == ["RHSA-2099:0003"] and "dnf -y update --advisory=RHSA-2099:0003" in k["applyScript"], "kpatch: canlı yama errata'sı")
    check(k["mode"] == "enforce" and any("enforce olarak" in n for n in k["notes"]), "audit karşılığı yok → enforce (notlu)")
    check("sysctl -w user.max_user_namespaces=63379" in k["removeScript"] and "rm -f /etc/modprobe.d/trinity-rhsa-2099-0002.conf" in k["removeScript"],
          "kaldırma: eski sysctl değeri geri yüklenir")
    check("tetra" not in k["applyScript"], "Tetragon gerekmiyorsa betikte tetra yok")

    print("Bilinen CVE ve uygun önlem olmayan durum")
    st, s = api("POST", "/shields", {"server": "ssh01", "advisory": "RHSA-2024:4312"})
    check(st == 201 and [m["id"] for m in s["mitigations"]] == ["sshd-grace"], f"regreSSHion: yalnızca LoginGraceTime 0 (sshd shell kısıtlanmaz) {[m['id'] for m in s.get('mitigations', [])]}")
    check("LoginGraceTime 0" in s["applyScript"] and "sshd -t && systemctl reload sshd" in s["applyScript"], "sshd drop-in + reload")
    st, s = api("POST", "/shields", {"server": "lib01", "advisory": "RHSA-2099:0004"})
    check(st == 201 and not s["mitigations"] and any("yamayı önceliklendirin" in n for n in s["notes"]), "yalnızca DoS → önlem yok, açıklama")
    check(s["classification"]["kind"] == "library" and s["classes"] == ["dos"], "openssl kütüphanesi nginx'te yüklü, sınıf dos")
    st, x = api("POST", f"/shields/{s['id']}/deploy", {})
    check(st == 400, "önlemsiz kalkan gönderilemez")

    print("Doğrulama ve otomatik üretim")
    check(api("POST", "/shields", {"server": "web01", "advisory": "rm -rf"})[0] == 400, "geçersiz errata reddedilir")
    check(api("POST", "/shields", {"server": "k01", "advisory": "RHSA-2099:9999"})[0] == 404, "torbada olmayan errata 404")
    check(api("POST", "/shields", {"server": "yok", "advisory": "RHSA-2099:0001"})[0] == 404, "bilinmeyen sunucu 404")
    check(api("POST", "/integrations/shield", {"allowCidrs": "10.0.0.0/33"})[0] == 400, "geçersiz CIDR reddedilir")
    st, c = api("POST", "/integrations/shield", {"auto": "draft", "severities": ["Critical", "Important", "Moderate"], "defaultMode": "audit", "allowCidrs": "100.64.0.0/10"})
    check(st == 200 and c["auto"] == "draft" and c["allowCidrs"] == ["100.64.0.0/10"], "ayarlar kaydedildi")
    state.write_text("{}", encoding="utf-8")
    api("POST", "/vulns/web01/scan", {})  # web01 errata'ları geri geldi (yama geri alındı)
    st, r = api("POST", "/shields/auto", {})
    check(st == 200 and len(r["created"]) == 1 and not r["sent"], f"otomatik: yalnızca kalkanı olmayan RHSA-2099:0005 üretildi ({r})")
    items = api("GET", "/shields")[1]["items"]
    a = next(x for x in items if x["advisory"] == "RHSA-2099:0005")
    check(a["auto"] and a["status"] == "draft" and "fileread" in a["classes"], "otomatik kalkan: taslak, dosya okuma sınıfı")
    ad = api("GET", f"/shields/{a['id']}")[1]
    check(mit(ad, "nofiles")["enabled"] and mit(ad, "noexec") is None, "dizin aşımı → dosya engeli açık, exec engeli yok")
    check(api("POST", "/shields/auto", {})[1]["created"] == [], "ikinci tur aynı errata için tekrar üretmez")

    print("GenAI çıktısı sınırlandırılır ve MCP aracı")
    sys.path.insert(0, str(ROOT))
    os.environ["UNIXAI_DATA_DIR"] = str(data)
    import unixai.genai as G
    import unixai.shield as S
    import unixai.tools as T

    G.chat = lambda *a, **k: {"content": 'cevap: {"classes": ["rce", "uydurma"], "kernelSubsystems": ["io_uring", "x"], "modules": ["sctp", "rm -rf"], '
                                         '"binaries": ["/usr/sbin/nginx", "/tmp/evil"], "rationale": "test"}', "model": "gpt-test"}
    pre = {"running": ["/usr/sbin/nginx"], "listening": {}}
    ai = S._ai_refine({"kind": "service", "classes": []}, {"advisory": "RHSA-1"}, ["nginx"], pre)
    check(ai["classes"] == ["rce"] and ai["kernelSubsystems"] == ["io_uring"] and ai["modules"] == ["sctp"] and ai["binaries"] == ["/usr/sbin/nginx"],
          f"model yalnızca katalog / sunucuda olan süreçleri seçebilir {ai}")
    check(T.BY_NAME.get("unixai_ebpf_shield", {}).get("readonly"), "MCP aracı unixai_ebpf_shield (salt-okunur)")
    tl = T.ebpf_shield({}, {})
    check(tl["counts"]["retired"] == 1 and len(tl["items"]) == 5, "araç kalkan listesini döndürür")
    logs = "".join(x.read_text(encoding="utf-8") for x in (tmp / "logs").rglob("*.jsonl"))
    check((tmp / "logs" / "kalkan").exists() and "eBPF kalkanı üretildi" in logs, "logs/kalkan/ işlem kayıtları")
finally:
    srv.terminate()
    try:
        srv.wait(timeout=5)
        srv_out.close()
        out = (tmp / "server.out").read_bytes().decode("utf-8", "replace")
    except Exception:
        out = ""
    if fails or sys.exc_info()[0]:
        print(out[-3000:])
    mor.shutdown()
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{'TÜMÜ GEÇTİ' if not fails else f'{fails} HATA'}")
sys.exit(1 if fails else 0)
