"""eBPF Kalkan: yama gelene kadar zafiyeti kernel seviyesinde kesen geçici koruma (virtual patching)

  Zafiyet torbasındaki bir errata (RHSA) için, uygulama güncellenmeden açığın sömürülme yolunu kesen politikalar üretir;
  yama uygulanıp errata torbadan düşünce kalkanı kaldırmayı önerir (veya otomatik kaldırma isteği gönderir).

  1) Ön kontrol (SSH, salt-okunur): kernel, BTF, LSM listesi (bpf), CONFIG_BPF_KPROBE_OVERRIDE, Tetragon durumu,
     etkilenen paketlerin çalışan / dinleyen süreçleri, paket kütüphanesini kullanan süreçler, setuid dosyalar,
     ilgili sysctl değerleri, CVE için yayınlanmış kpatch (canlı kernel yaması).
  2) Sınıflandırma: paket türü (kernel / servis / kütüphane / setuid) + zafiyet sınıfı (Red Hat açıklamasından kural ile;
     GenAI bağlıysa model sınıfı ve korunacak süreçleri iyileştirir — model yalnızca katalogdaki şablonları seçebilir,
     yalnızca sunucuda bulunan binary'leri hedefleyebilir).
  3) Politikalar (sunucunun yeteneğine göre):
       Tetragon TracingPolicy  — exec engeli (servis → shell), dosya erişim engeli, dış bağlantı engeli,
                                 setuid binary engeli, tehlikeli syscall / socket ailesi engeli
                                 BPF LSM varsa lsmhooks + Override (çağrı -EPERM ile reddedilir),
                                 yoksa kprobe + Override (CONFIG_BPF_KPROBE_OVERRIDE) veya Sigkill
       sysctl                  — user namespace, io_uring, unprivileged bpf / userfaultfd
       modprobe                — saldırı yüzeyindeki kernel modülünün yüklenmesini engelleme
       kpatch                  — Red Hat'in canlı kernel yaması (yeniden başlatmasız)
       yapılandırma            — bilinen CVE'ler için Red Hat'in geçici önlemi (ör. regreSSHion: LoginGraceTime 0)
  4) Uygulama: MorpheusAI → playbook → İNSAN ONAYI → AAP (audit modunda önce yalnızca olay üretir, sonra enforce).
     MorpheusAI yoksa betik indirilip elle uygulanır ve "uygulandı" işaretlenir.
  5) Yaşam döngüsü: zafiyet taraması errata'yı kapalı görünce kalkan "kaldırılmalı" olur; autoRemove açıksa kaldırma
     playbook'u otomatik istenir.

  Kayıtlar: data/shields.json   Ayarlar: data/integrations.json → "shield"
"""
from __future__ import annotations

import json
import re
import threading
import time
from urllib.parse import urlsplit

from .errors import ApiError
from .store import iso_now, read_json, write_json

FILE = "integrations.json"
STORE = "shields.json"
_lock = threading.RLock()

STATUS = {
    "draft": "Taslak",
    "sent": "Onay bekliyor",
    "active": "Etkin",
    "retire_pending": "Yama geldi · kaldırılmalı",
    "removing": "Kaldırma onayı bekliyor",
    "retired": "Kaldırıldı",
}
OPEN = ("draft", "sent", "active", "retire_pending", "removing")
SEVERITIES = ("Critical", "Important", "Moderate", "Low")
PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._+/-]{1,200}$")
CIDR_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
PRIVATE_CIDRS = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

# Servis → shell kesimi için tipik "sömürü sonrası" binary'ler (sonek eşleşmesi)
SHELLS = ["/sh", "/bash", "/dash", "/zsh", "/ksh", "/csh", "/tcsh", "/busybox", "/python", "/python2", "/python3", "/python3.6",
          "/python3.9", "/python3.11", "/python3.12", "/perl", "/ruby", "/php", "/lua", "/nc", "/ncat", "/netcat", "/socat",
          "/curl", "/wget", "/telnet"]
# Bu süreçler meşru olarak shell başlatır; exec engeli bunlara uygulanmaz
SPAWNERS = re.compile(r"/(sshd|sudo|su|crond?|atd|systemd[\w-]*|init|login|agetty|bash|sh|zsh|dash|ksh|python[\d.]*|perl|ruby|node|"
                      r"conmon|runc|crun|podman|containerd[\w-]*|dockerd|rpm|dnf|yum|ansible[\w-]*|cockpit[\w-]*|pkexec|tmux|screen|"
                      r"gdm[\w-]*|Xorg|tetragon|java)$")
# Hassas dosyalar (servis süreci okuyamaz)
SENSITIVE = ["/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/root/.ssh/", "/etc/ssh/ssh_host_", "/root/.bash_history"]
# Preflight yapılamazsa bilinen paket → servis binary'si
KNOWN_BINS = {
    "httpd": ["/usr/sbin/httpd"], "nginx": ["/usr/sbin/nginx"], "php-fpm": ["/usr/sbin/php-fpm"], "postgresql-server": ["/usr/bin/postgres"],
    "mariadb-server": ["/usr/libexec/mariadbd"], "mysql-server": ["/usr/libexec/mysqld"], "bind": ["/usr/sbin/named"], "squid": ["/usr/sbin/squid"],
    "haproxy": ["/usr/sbin/haproxy"], "dovecot": ["/usr/sbin/dovecot"], "postfix": ["/usr/libexec/postfix/smtpd"], "samba": ["/usr/sbin/smbd"],
    "vsftpd": ["/usr/sbin/vsftpd"], "cups": ["/usr/sbin/cupsd"], "tomcat": ["/usr/lib/jvm/jre/bin/java"], "redis": ["/usr/bin/redis-server"],
    "memcached": ["/usr/bin/memcached"], "openldap-servers": ["/usr/sbin/slapd"], "rsync": ["/usr/bin/rsync"], "nfs-utils": ["/usr/sbin/rpc.mountd"],
}
SETUID_PKGS = {"sudo", "polkit", "shadow-utils", "util-linux", "passwd", "pam", "glibc", "cronie", "at", "screen", "fuse", "fuse3", "iputils"}

# Zafiyet sınıfı → Red Hat açıklamasındaki ifadeler
CLASSES = {
    "rce": r"remote code execution|execut(e|ion of) arbitrary (code|commands)|arbitrary code|command injection|code injection|deseriali[sz]|"
           r"jndi|template injection|(heap|stack)[- ]?(based )?(buffer )?overflow|buffer overflow|use[- ]after[- ]free|out[- ]of[- ]bounds write|"
           r"memory corruption|double free|integer overflow|type confusion|signal handler race",
    "outbound": r"ssrf|server[- ]side request forgery|jndi|ldap lookup|remote class|log4j|outbound|external entit(y|ies)|\bxxe\b",
    "fileread": r"path traversal|directory traversal|arbitrary file (read|access|disclosure|overwrite)|read arbitrary files|local file inclusion|"
                r"symlink (attack|following)|\.\./",
    "privesc": r"privilege escalation|escalate (their )?privileges|gain (root|elevated)|elevated privileges|local (user|attacker).{0,60}root",
    "dos": r"denial of service|crash|infinite loop|resource exhaustion|null pointer dereference",
    "info": r"information (disclosure|leak|exposure)|memory leak|sensitive information",
}
CLASS_LABEL = {"rce": "Uzaktan kod çalıştırma / bellek bozulması", "outbound": "Dışarıya bağlantı (SSRF / JNDI)", "fileread": "Dosya okuma / dizin aşımı",
               "privesc": "Yetki yükseltme", "dos": "Hizmet dışı bırakma", "info": "Bilgi sızıntısı", "kernel": "Kernel"}

# Kernel alt sistemleri → geçici önlem
KERNEL_RULES = [
    ("io_uring", r"io_uring", {"sysctl": {"kernel.io_uring_disabled": "2"}, "syscalls": ["io_uring_setup"]}),
    ("userns", r"netfilter|nf_tables|nft_|nftables|ipset|\bxt_|user namespace|unprivileged user|cap_net_admin|overlayfs|fuse", {"sysctl": {"user.max_user_namespaces": "0"}}),
    ("bpf", r"\bbpf\b|ebpf|verifier", {"sysctl": {"kernel.unprivileged_bpf_disabled": "1"}}),
    ("userfaultfd", r"userfaultfd", {"sysctl": {"vm.unprivileged_userfaultfd": "0"}, "syscalls": ["userfaultfd"]}),
    ("af_packet", r"af_packet|packet socket|packet_set_ring|tpacket", {"sockets": {"17": ("AF_PACKET", "CAP_NET_RAW")}}),
    ("af_alg", r"af_alg|algif|crypto user api", {"sockets": {"38": ("AF_ALG", "CAP_SYS_ADMIN")}}),
]
MODULES = {"sctp": "sctp", "dccp": "dccp", "tipc": "tipc", "rds": "rds", "n_hdlc": "n_hdlc", "appletalk": "appletalk", "ax25": "ax25", "netrom": "netrom",
           "x25": "x25", "ieee802154": "ieee802154", "bluetooth": "bluetooth", "nfc": "nfc", "ksmbd": "ksmbd", "l2tp": "l2tp_core", "af_key": "af_key",
           "atm": "atm", "can-bcm": "can_bcm", "can_bcm": "can_bcm", "hfs": "hfs", "hfsplus": "hfsplus", "udf": "udf", "cramfs": "cramfs", "squashfs": "squashfs"}
# Red Hat'in yayınladığı bilinen geçici önlemler (yapılandırma)
KNOWN = {
    "CVE-2024-6387": {"config": "sshd", "title": "sshd: LoginGraceTime 0 (Red Hat geçici önlemi, regreSSHion)",
                      "why": "Açık, giriş süresi dolduğunda çalışan sinyal işleyicisindeki yarış durumunda. LoginGraceTime 0 süre aşımını kapatır; "
                             "bedeli: yarım kalan bağlantılar MaxStartups sınırını doldurabilir."},
    "CVE-2021-4034": {"setuid": ["/usr/bin/pkexec"]},
    "CVE-2021-44228": {"classes": ["rce", "outbound"], "note": "Java sürecine -Dlog4j2.formatMsgNoLookups=true eklemek de JNDI aramasını kapatır."},
    "CVE-2021-45046": {"classes": ["rce", "outbound"]},
}


# ------------------------------------------------------------------
#  Ayarlar
# ------------------------------------------------------------------
def _defaults() -> dict:
    return {"auto": "off", "severities": ["Critical", "Important"], "defaultMode": "audit", "autoRemove": True, "useAi": True,
            "allowCidrs": [], "tetragonUrl": "", "policyDir": "/etc/tetragon/tetragon.tp.d", "maxPerRun": 20}


def get_cfg() -> dict:
    return {**_defaults(), **((read_json(FILE, {}) or {}).get("shield") or {})}


def save_cfg(data: dict, user=None) -> dict:
    cur = get_cfg()
    auto = data.get("auto", cur["auto"])
    if auto not in ("off", "draft", "deploy"):
        raise ApiError("Otomatik mod off, draft veya deploy olmalı")
    sev = [s for s in (data.get("severities") if isinstance(data.get("severities"), list) else cur["severities"]) if s in SEVERITIES]
    if not sev:
        raise ApiError("En az bir önem derecesi seçin")
    cidrs = data.get("allowCidrs", cur["allowCidrs"])
    cidrs = [c.strip() for c in (cidrs if isinstance(cidrs, list) else str(cidrs).replace(",", "\n").splitlines()) if str(c).strip()]
    for c in cidrs:
        m = CIDR_RE.match(c)
        if not m or any(int(x) > 255 for x in m.groups()[:4]) or int(m.group(5)) > 32:
            raise ApiError(f"Geçersiz IPv4 CIDR: {c} (ör. 10.20.0.0/16)")
    url = str(data.get("tetragonUrl", cur["tetragonUrl"]) or "").strip()
    if url and urlsplit(url).scheme not in ("http", "https"):
        raise ApiError("Tetragon paket adresi http(s):// ile başlamalı (kurum içi ayna)")
    pdir = str(data.get("policyDir", cur["policyDir"]) or "/etc/tetragon/tetragon.tp.d").strip().rstrip("/")
    if not PATH_RE.match(pdir):
        raise ApiError("Politika dizini mutlak bir yol olmalı")
    try:
        mx = max(1, min(100, int(data.get("maxPerRun", cur["maxPerRun"]))))
    except (TypeError, ValueError):
        raise ApiError("Tur başına en fazla kalkan sayısı bir sayı olmalı")
    nxt = {"auto": auto, "severities": sev, "defaultMode": "enforce" if data.get("defaultMode", cur["defaultMode"]) == "enforce" else "audit",
           "autoRemove": bool(data.get("autoRemove", cur["autoRemove"])), "useAi": bool(data.get("useAi", cur["useAi"])), "allowCidrs": cidrs[:50],
           "tetragonUrl": url, "policyDir": pdir, "maxPerRun": mx, "updatedAt": iso_now(), "updatedBy": user}
    all_ = read_json(FILE, {}) or {}
    all_["shield"] = nxt
    write_json(FILE, all_)
    return nxt


# ------------------------------------------------------------------
#  Ön kontrol (SSH, salt-okunur)
# ------------------------------------------------------------------
def _preflight_cmd(pkgs: list, cves: list, kernel: bool) -> str:
    p = " ".join(x for x in pkgs if PKG_RE.match(x)) or "__none__"
    c = " ".join(x for x in cves if re.fullmatch(r"CVE-\d{4}-\d{4,7}", x))
    parts = [
        "export LC_ALL=C",
        "echo __kernel; uname -r",
        "echo __lsm; cat /sys/kernel/security/lsm 2>/dev/null; echo",
        "echo __btf; test -r /sys/kernel/btf/vmlinux && echo yes",
        "echo __config; grep -hE '^CONFIG_(BPF_LSM|BPF_KPROBE_OVERRIDE|FUNCTION_ERROR_INJECTION|DEBUG_INFO_BTF)=' /boot/config-$(uname -r) 2>/dev/null",
        "echo __tetragon; systemctl is-active tetragon 2>/dev/null; (tetra version 2>/dev/null || tetragon --version 2>/dev/null) | head -3",
        "echo __sysctl; for k in user.max_user_namespaces kernel.io_uring_disabled kernel.unprivileged_bpf_disabled vm.unprivileged_userfaultfd; do "
        "printf '%s=%s\\n' $k \"$(sysctl -n $k 2>/dev/null)\"; done",
        "echo __modules; cut -d' ' -f1 /proc/modules 2>/dev/null | tr '\\n' ' '; echo",
        f"echo __pkgfiles; for p in {p}; do rpm -ql $p 2>/dev/null | grep -E '^/usr/(s?bin|libexec)/|\\.so' | sed \"s|^|$p |\"; done | head -600",
        f"echo __setuid; rpm -q --qf '[%{{FILEMODES:perms}} %{{FILENAMES}}\\n]' {p} 2>/dev/null | grep -E '^...s' | awk '{{print $2}}' | head -50",
        "echo __procs; for d in /proc/[0-9]*; do e=$(readlink $d/exe 2>/dev/null) && echo \"${d#/proc/} $e\"; done | sort -k2 -u | head -800",
        "echo __listen; ss -H -ltnup 2>/dev/null | head -300",
        f"echo __maps; L=$(for p in {p}; do rpm -ql $p 2>/dev/null; done | grep '\\.so'); "
        "[ -n \"$L\" ] && grep -lF -- \"$L\" /proc/[0-9]*/maps 2>/dev/null | cut -d/ -f3 | while read i; do readlink /proc/$i/exe; done | sort -u | head -100",
    ]
    if kernel and c:
        parts.append(f"echo __kpatch; kpatch list 2>/dev/null | head -20; echo __kpatchavail; for c in {c}; do "
                     "dnf -q updateinfo list --available --cve $c 2>/dev/null | grep kpatch-patch; done | sort -u | head -20")
    parts.append("echo __end")
    return "; ".join(parts)


def _sections(out: str) -> dict:
    sec, cur = {}, None
    for line in out.splitlines():
        m = re.match(r"^__([a-z]+)$", line.strip())
        if m:
            cur = m.group(1)
            sec.setdefault(cur, [])
        elif cur:
            sec[cur].append(line.rstrip())
    return sec


def _ver(text: str):
    m = re.search(r"v?(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None


def parse_preflight(out: str) -> dict:
    s = _sections(out)
    one = lambda k: next((x.strip() for x in s.get(k, []) if x.strip()), "")
    lsm = [x for x in one("lsm").split(",") if x]
    cfg = {m.group(1): m.group(2) for m in (re.match(r"^CONFIG_(\w+)=(\w+)", x) for x in s.get("config", [])) if m}
    tet = [x.strip() for x in s.get("tetragon", []) if x.strip()]
    tver = _ver(" ".join(tet[1:])) if len(tet) > 1 else None
    sysctl = {}
    for x in s.get("sysctl", []):
        k, _, v = x.partition("=")
        if k.strip():
            sysctl[k.strip()] = v.strip() or None
    pkgfiles = {}
    for x in s.get("pkgfiles", []):
        pkg, _, path = x.partition(" ")
        if PATH_RE.match(path):
            pkgfiles.setdefault(pkg, []).append(path)
    procs = {}
    for x in s.get("procs", []):
        pid, _, exe = x.partition(" ")
        if pid.isdigit() and PATH_RE.match(exe.replace(" (deleted)", "")):
            procs[pid] = exe.replace(" (deleted)", "")
    listen = {}
    for x in s.get("listen", []):
        f = x.split()
        local = f[4] if len(f) > 4 else ""
        for pid in re.findall(r"pid=(\d+)", x):
            if pid in procs:
                listen.setdefault(procs[pid], set()).add(f"{f[0]}/{local.rsplit(':', 1)[-1]}" if local else f[0])
    kav = [x.split() for x in s.get("kpatchavail", []) if x.strip()]
    return {
        "ok": "end" in s, "kernel": one("kernel"), "lsm": lsm, "btf": one("btf") == "yes", "config": cfg,
        "bpfLsm": "bpf" in lsm, "override": cfg.get("BPF_KPROBE_OVERRIDE") == "y",
        "tetragon": {"active": bool(tet) and tet[0] == "active", "installed": len(tet) > 1 or (bool(tet) and tet[0] in ("active", "inactive", "failed")),
                     "version": ".".join(map(str, tver)) if tver else None, "lsmhooks": bool(tver and tver >= (1, 2, 0))},
        "sysctl": sysctl, "modules": one("modules").split(), "pkgfiles": pkgfiles, "setuid": [x.strip() for x in s.get("setuid", []) if PATH_RE.match(x.strip())],
        "running": sorted(set(procs.values())), "listening": {k: sorted(v) for k, v in listen.items()},
        "libUsers": sorted({x.strip() for x in s.get("maps", []) if PATH_RE.match(x.strip())}),
        "kpatch": {"loaded": [x.strip() for x in s.get("kpatch", []) if x.strip()][:20],
                   "available": [{"advisory": p[0], "package": p[-1]} for p in kav if len(p) >= 3 and re.match(r"^[A-Z]{4}-\d{4}:\d+$", p[0])]},
        "at": iso_now(),
    }


def preflight(server: dict, pkgs: list, cves: list, kernel: bool) -> dict:
    from . import collector, settings

    ssh = settings.get()["ssh"]
    r = collector.run_ssh(server, {**ssh, "commandTimeout": min(ssh["commandTimeout"], 180)}, _preflight_cmd(pkgs, cves, kernel),
                          purpose="eBPF kalkan ön kontrolü (salt-okunur)")
    if r["timedOut"] or (r["code"] == 255 and "__end" not in r["stdout"]):
        return {"ok": False, "error": "zaman aşımı" if r["timedOut"] else collector.explain(r["stderr"], server, ssh), "at": iso_now()}
    return parse_preflight(r["stdout"])


# ------------------------------------------------------------------
#  Sınıflandırma
# ------------------------------------------------------------------
def _pkg_names(packages) -> list:
    out = set()
    for p in packages or []:
        p = str(p)
        n = re.sub(r"-[^-]+-[^-]+$", "", p) if re.search(r"-\d[^-]*-[^-]+$", p) else p
        if PKG_RE.match(n) and not re.search(r"-(devel|debuginfo|debugsource|doc|docs|headers|static|tests?)$", n):
            out.add(n)
    return sorted(out)[:25]


def classify(detail: dict, pkgs: list, pre: dict) -> dict:
    text = " ".join(str(detail.get(k) or "") for k in ("title", "summary", "description")).lower()
    cves = detail.get("cves") or []
    classes = [c for c, rx in CLASSES.items() if re.search(rx, text)]
    for cv in cves:
        classes += [c for c in (KNOWN.get(cv) or {}).get("classes", []) if c not in classes]
    is_kernel = any(p == "kernel" or p.startswith(("kernel-", "kernel_")) or p.startswith("kpatch-patch") for p in pkgs)
    pre = pre or {}
    running, listening = set(pre.get("running") or []), pre.get("listening") or {}
    exes = {p: [f for f in files if re.match(r"^/usr/(s?bin|libexec)/", f) and ".so" not in f] for p, files in (pre.get("pkgfiles") or {}).items()}
    bins, why = [], {}

    def add(path, reason):
        if path not in why and PATH_RE.match(path):
            bins.append(path)
            why[path] = reason

    if not is_kernel:
        for p in pkgs:
            for e in exes.get(p, []):
                if e in running:
                    add(e, f"{p} paketinden, çalışıyor" + (f", dinliyor ({', '.join(listening[e][:4])})" if e in listening else ""))
        for e in pre.get("libUsers") or []:
            if e in listening:
                add(e, f"zafiyetli kütüphaneyi yüklemiş ve ağdan erişilebilir ({', '.join(listening[e][:4])})")
        if not bins and not pre.get("ok"):
            for p in pkgs:
                for e in KNOWN_BINS.get(p, []):
                    add(e, f"{p} için bilinen servis binary'si (ön kontrol yapılamadı)")
    lib_only = not is_kernel and not any(exes.get(p) for p in pkgs) and bool(pre.get("pkgfiles"))
    setuid = [f for f in pre.get("setuid") or [] if not is_kernel]
    for cv in cves:
        setuid += [f for f in (KNOWN.get(cv) or {}).get("setuid", []) if f not in setuid]
    if is_kernel:
        kind = "kernel"
    elif setuid and ("privesc" in classes or any(p in SETUID_PKGS for p in pkgs)) and not [b for b in bins if b in listening]:
        kind = "setuid"
    elif bins:
        kind = "library" if lib_only else "service"
    else:
        kind = "library-idle" if lib_only else "unknown"
    # Ağdan erişilen servis + sınıf bilinmiyorsa: sömürü sonrası davranışı kes (shell açma)
    if kind in ("service", "library") and not classes and any(b in listening for b in bins):
        classes.append("rce")
    return {"kind": kind, "classes": classes or (["kernel"] if is_kernel else []), "binaries": [{"path": b, "why": why[b], "listening": listening.get(b, [])} for b in bins][:12],
            "setuid": setuid[:20], "text": text[:6000], "source": "rules"}


def _ai_refine(cls: dict, detail: dict, pkgs: list, pre: dict) -> dict:
    """GenAI'den sınıf ve hedef süreç önerisi; çıktı yalnızca katalogla / sunucuda bulunanlarla sınırlıdır"""
    from . import genai

    known = sorted(set(pre.get("running") or []) | set((pre.get("listening") or {}).keys()))
    sysmsg = ("You are a Linux kernel security engineer producing TEMPORARY eBPF virtual-patch guidance until a package update is applied. "
              "Answer ONLY with a JSON object: {\"classes\": [subset of rce,outbound,fileread,privesc,dos,info], "
              "\"kernelSubsystems\": [subset of io_uring,userns,bpf,userfaultfd,af_packet,af_alg], \"modules\": [kernel module names attack surface, e.g. sctp], "
              "\"binaries\": [absolute paths of processes on THIS host that must be confined, chosen ONLY from the given list], "
              "\"rationale\": \"2-3 sentences in Turkish: how the vulnerability is exploited and what the policy cuts\"}. "
              "Prefer confining network-facing daemons. Never invent paths.")
    user = json.dumps({"advisory": detail.get("advisory"), "title": detail.get("title"), "severity": detail.get("severity"), "cves": (detail.get("cves") or [])[:20],
                       "packages": pkgs, "description": (detail.get("description") or "")[:4000], "hostProcesses": known[:300],
                       "listening": {k: v for k, v in list((pre.get("listening") or {}).items())[:60]}, "ruleGuess": {"kind": cls["kind"], "classes": cls["classes"]}},
                      ensure_ascii=False)
    r = genai.chat([{"role": "system", "content": sysmsg}, {"role": "user", "content": user}], kind="shield")
    m = re.search(r"\{.*\}", r["content"], re.S)
    j = json.loads(m.group(0)) if m else {}
    out = {"used": True, "model": r.get("model"), "rationale": str(j.get("rationale") or "")[:1200]}
    out["classes"] = [c for c in (j.get("classes") or []) if c in CLASSES]
    out["kernelSubsystems"] = [k for k in (j.get("kernelSubsystems") or []) if k in {x[0] for x in KERNEL_RULES}]
    out["modules"] = [MODULES[m_] for m_ in (j.get("modules") or []) if m_ in MODULES]
    out["binaries"] = [b for b in (j.get("binaries") or []) if isinstance(b, str) and b in known]
    return out


# ------------------------------------------------------------------
#  Politika şablonları
# ------------------------------------------------------------------
def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")[:60]


def _q(vals) -> str:
    return json.dumps(list(vals), ensure_ascii=False)


def _actions(mode: str, enforce: str, pad: str) -> str:
    if mode != "enforce":
        return f"{pad}matchActions:\n{pad}- action: Post"
    if enforce == "override":
        return f"{pad}matchActions:\n{pad}- action: Override\n{pad}  argError: -1"
    return f"{pad}matchActions:\n{pad}- action: Sigkill"


def _selector(sel: dict, mode: str) -> str:
    pad = "      "
    lines = []
    if sel.get("binaries"):
        lines.append(f"{pad}matchBinaries:\n{pad}- operator: \"In\"\n{pad}  values: {_q(sel['binaries'])}")
    if sel.get("notCaps"):
        lines.append(f"{pad}matchCapabilities:\n{pad}- type: Effective\n{pad}  operator: NotIn\n{pad}  values: {_q(sel['notCaps'])}")
    if sel.get("args"):
        lines.append(f"{pad}matchArgs:" + "".join(f"\n{pad}- index: {i}\n{pad}  operator: \"{op}\"\n{pad}  values: {_q(v)}" for i, op, v in sel["args"]))
    lines.append(_actions(mode, sel["enforce"], pad))
    body = "\n".join(lines)
    return "    - " + body[len(pad):]


def _hook(h: dict, mode: str) -> str:
    head = f"  - hook: \"{h['call']}\"" if h["kind"] == "lsm" else f"  - call: \"{h['call']}\"\n    syscall: {'true' if h['kind'] == 'syscall' else 'false'}"
    args = "".join(f"\n    - index: {i}\n      type: \"{t}\"" for i, t in h["args"])
    return f"{head}\n    args:{args}\n    selectors:\n" + "\n".join(_selector(s, mode) for s in h["selectors"])


def render_tetragon(name: str, hooks: list, mode: str, comment: str) -> str:
    groups = {"lsmhooks": [h for h in hooks if h["kind"] == "lsm"], "kprobes": [h for h in hooks if h["kind"] != "lsm"]}
    spec = "\n".join(f"  {k}:\n" + "\n".join(_hook(h, mode) for h in v) for k, v in groups.items() if v)
    head = "".join(f"# {line}\n" for line in comment.splitlines())
    return (f"{head}# mod: {'enforce — çağrı engellenir' if mode == 'enforce' else 'audit — yalnızca olay üretir (tetra getevents)'}\n"
            f"apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: \"{name}\"\nspec:\n{spec}\n")


def _caps(pre: dict) -> dict:
    t = pre.get("tetragon") or {}
    lsm = bool(pre.get("bpfLsm") and t.get("lsmhooks"))
    return {"lsm": lsm, "override": bool(pre.get("override")), "enforce": "override" if (lsm or pre.get("override")) else "sigkill"}


def _exec_hooks(caps: dict, sel_base: dict, arg_op: str, values: list) -> list:
    """Belirli binary'lerin başlatılmasını engeller: LSM bprm_check (yol çözülmüş) / execve kprobe"""
    if caps["lsm"]:
        return [{"kind": "lsm", "call": "bprm_check_security", "args": [(0, "linux_binprm")],
                 "selectors": [{**sel_base, "args": [(0, arg_op, values)], "enforce": "override"}]}]
    e = "override" if caps["override"] else "sigkill"
    return [{"kind": "syscall", "call": "sys_execve", "args": [(0, "string")], "selectors": [{**sel_base, "args": [(0, arg_op, values)], "enforce": e}]},
            {"kind": "syscall", "call": "sys_execveat", "args": [(1, "string")], "selectors": [{**sel_base, "args": [(1, arg_op, values)], "enforce": e}]}]


def build_mitigations(sh: dict, pre: dict, cfg: dict) -> list:
    cls, adv = sh["classification"], sh["advisory"]
    caps, base = _caps(pre or {}), f"trinity-{_slug(adv)}"
    bins = [b["path"] for b in cls["binaries"]]
    conf = [b for b in bins if not SPAWNERS.search(b)]
    out = []

    def tet(tid, title, why, hooks, risk, enabled=True):
        out.append({"id": tid, "engine": "tetragon", "title": title, "why": why, "risk": risk, "enabled": enabled, "auditable": True,
                    "name": f"{base}-{tid}", "hooks": hooks, "action": "Override (-EPERM)" if all(s["enforce"] == "override" for h in hooks for s in h["selectors"]) else "Sigkill"})

    k = cls["kind"]
    if k in ("service", "library", "unknown") and conf:
        if "rce" in cls["classes"] or "privesc" in cls["classes"]:
            tet("noexec", f"{', '.join(c.rsplit('/', 1)[-1] for c in conf)} → shell / yorumlayıcı / indirici başlatamaz",
                "Kod çalıştırma açıklarında saldırgan servisi ele geçirince ilk iş shell, python veya curl/wget çalıştırır. Bu kesim açığın kendisini değil "
                "sömürü sonrası adımı engeller; CVE'nin ayrıntısından bağımsız çalışır.", _exec_hooks(caps, {"binaries": conf}, "Postfix", SHELLS),
                "Servis meşru olarak shell çalıştırıyorsa (CGI, piped log, archive_command) o işlem de engellenir; önce audit modunda olayları izleyin.")
        if "outbound" in cls["classes"]:
            allow = PRIVATE_CIDRS + [c for c in cfg.get("allowCidrs") or [] if c not in PRIVATE_CIDRS]
            tet("noegress", f"{', '.join(c.rsplit('/', 1)[-1] for c in conf)} → kurum dışına TCP bağlantısı açamaz",
                "JNDI/SSRF türü açıklar, servisi saldırganın sunucusuna bağlanıp kod veya veri çekmeye zorlar. İzinli ağlar dışındaki hedefe bağlantı kesilir.",
                [{"kind": "kprobe", "call": "tcp_connect", "args": [(0, "sock")],
                  "selectors": [{"binaries": conf, "args": [(0, "NotDAddr", allow)], "enforce": "sigkill"}]}],
                f"tcp_connect çağrısı reddedilemez; enforce modunda bağlantıyı deneyen süreç sonlandırılır (servis kesintisi). İzinli: {', '.join(allow)}")
        if "fileread" in cls["classes"] or "rce" in cls["classes"]:
            hooks = ([{"kind": "lsm", "call": "file_open", "args": [(0, "file")], "selectors": [{"binaries": conf, "args": [(0, "Prefix", SENSITIVE)], "enforce": "override"}]}]
                     if caps["lsm"] else
                     [{"kind": "kprobe", "call": "security_file_open", "args": [(0, "file")],
                       "selectors": [{"binaries": conf, "args": [(0, "Prefix", SENSITIVE)], "enforce": "sigkill"}]}])
            tet("nofiles", f"{', '.join(c.rsplit('/', 1)[-1] for c in conf)} → parola, sudoers ve SSH anahtar dosyalarını açamaz",
                "Dizin aşımı / dosya okuma açıklarında ve ele geçirilmiş serviste en değerli hedefler: /etc/shadow, sudoers, SSH host ve root anahtarları.",
                hooks, "Bu dosyalar bir web/uygulama servisi için gerekmez; " + ("çağrı -EPERM ile reddedilir." if caps["lsm"] else "enforce modunda deneyen süreç sonlandırılır."),
                enabled="fileread" in cls["classes"])
    if cls.get("setuid") and (k == "setuid" or "privesc" in cls["classes"]):
        su = cls["setuid"][:10]
        tet("nosetuid", f"Yetkisiz kullanıcı {', '.join(s.rsplit('/', 1)[-1] for s in su)} çalıştıramaz",
            "Yerel yetki yükseltme açıkları setuid binary üzerinden sömürülür. root (CAP_SYS_ADMIN) dışındaki kullanıcıların bu binary'leri başlatması engellenir.",
            _exec_hooks(caps, {"notCaps": ["CAP_SYS_ADMIN"]}, "Equal", su),
            "Normal kullanıcılar bu komutları kullanamaz (ör. sudo engellenirse yöneticiler doğrudan root ile girmeli). Önce audit modunda kimlerin kullandığını görün.",
            enabled=not any(s.endswith("/sudo") for s in su))
        out.append({"id": "chmod", "engine": "shell", "title": f"setuid bitini geçici kaldır: {', '.join(su)}", "auditable": False, "enabled": False,
                    "why": "Red Hat'in pkexec gibi binary'ler için önerdiği klasik geçici önlem; paket güncellemesi izinleri geri yükler.",
                    "risk": "Komutu kullanan herkes için bozulur.", "apply": [f"chmod u-s {s}" for s in su], "remove": [f"chmod u+s {s}" for s in su]})
    if k == "kernel":
        text, ai = cls.get("text", ""), cls.get("ai") or {}
        subs = {name for name, rx, _ in KERNEL_RULES if re.search(rx, text)} | set(ai.get("kernelSubsystems") or [])
        sysctl, orig = {}, {}
        for name, _, act in KERNEL_RULES:
            if name not in subs:
                continue
            for key, val in (act.get("sysctl") or {}).items():
                cur = (pre.get("sysctl") or {}).get(key)
                if pre.get("ok") and cur is None:
                    continue  # bu kernel'de yok (ör. RHEL 8'de io_uring_disabled)
                if cur is not None and key == "kernel.unprivileged_bpf_disabled" and cur in ("1", "2"):
                    continue  # zaten kapalı
                if cur == val:
                    continue
                sysctl[key], orig[key] = val, cur
            for sc in act.get("syscalls") or []:
                if not any(key in sysctl for key in (act.get("sysctl") or {})):
                    tet(f"no-{sc.replace('_', '')}", f"Yetkisiz süreçler {sc}() çağıramaz",
                        f"Açık {name} alt sistemindedir; root olmayan süreçlerin bu alt sisteme girişi kapatılır.",
                        [{"kind": "syscall", "call": f"sys_{sc}", "args": [(0, "int")], "selectors": [{"notCaps": ["CAP_SYS_ADMIN"], "enforce": "override" if caps["override"] else "sigkill"}]}],
                        "Bu çağrıyı kullanan yetkisiz uygulamalar çalışmaz.")
            for fam, (label, cap) in (act.get("sockets") or {}).items():
                tet(f"no-{label.lower().replace('_', '')}", f"{cap} yetkisi olmayan süreçler {label} soketi açamaz",
                    f"Açık {label} soket ailesinde; yetkisiz kullanıcıların bu soketi açması kesilir.",
                    [{"kind": "syscall", "call": "sys_socket", "args": [(0, "int")],
                      "selectors": [{"notCaps": [cap], "args": [(0, "Equal", [fam])], "enforce": "override" if caps["override"] else "sigkill"}]}],
                    f"{label} kullanan yetkisiz uygulamalar etkilenir (nadir).")
        if sysctl:
            out.append({"id": "sysctl", "engine": "sysctl", "title": "Kernel saldırı yüzeyini daralt: " + ", ".join(f"{k_}={v}" for k_, v in sysctl.items()),
                        "why": "Bu tür kernel açıkları genellikle yetkisiz kullanıcının erişebildiği bir alt sistemden sömürülür; giriş kapısı kapatılır.",
                        "risk": ("user namespace kapanınca rootless Podman/flatpak/tarayıcı sandbox çalışmaz. " if "user.max_user_namespaces" in sysctl else "")
                                + "Değer yeniden başlatmada da korunur (/etc/sysctl.d).", "enabled": True, "auditable": False, "values": sysctl, "orig": orig,
                        "file": f"/etc/sysctl.d/90-{base}.conf"})
        mods = sorted({MODULES[m_] for m_ in MODULES if re.search(rf"\b{re.escape(m_)}\b", text)} | set(ai.get("modules") or []))
        if mods:
            loaded = [m_ for m_ in mods if m_ in (pre.get("modules") or [])]
            out.append({"id": "modprobe", "engine": "modprobe", "title": f"Kernel modülünü yükletme: {', '.join(mods)}", "enabled": True, "auditable": False,
                        "why": "Açık bu modülde; modül yüklenemezse (otomatik yükleme dahil) zafiyetli kod çalışmaz.",
                        "risk": f"Yüklü ve kullanımda olan modül ({', '.join(loaded)}) ancak yeniden başlatmada devre dışı kalır." if loaded else "Bu protokolü/dosya sistemini kullanan yoksa etkisi yok.",
                        "modules": mods, "file": f"/etc/modprobe.d/{base}.conf"})
        kav = (pre.get("kpatch") or {}).get("available") or []
        out.append({"id": "kpatch", "engine": "kpatch", "auditable": False, "enabled": bool(kav),
                    "title": "Red Hat canlı kernel yaması (kpatch): " + (", ".join(sorted({x['advisory'] for x in kav})) if kav else "bu CVE için bulunamadı"),
                    "why": "kpatch, çalışan kernel'in zafiyetli fonksiyonunu yeniden başlatmadan değiştirir; Red Hat Critical/Important kernel CVE'leri için yayınlar.",
                    "risk": "Yeniden başlatma gerektirmez; kalıcı çözüm için kernel güncellemesi yine planlanmalı." if kav else
                            "kpatch-patch paketi yok: CVE için yayınlanmamış olabilir veya depo etkin değil (BaseOS). Aşağıdaki diğer önlemleri kullanın.",
                    "advisories": sorted({x["advisory"] for x in kav})})
    for cv in sh.get("cves") or []:
        kn = KNOWN.get(cv) or {}
        if kn.get("config") == "sshd":
            out.append({"id": "sshd-grace", "engine": "config", "title": kn["title"], "why": kn["why"], "enabled": True, "auditable": False,
                        "risk": "sshd yeniden yüklenir (açık oturumlar etkilenmez).", "file": f"/etc/ssh/sshd_config.d/00-{base}.conf"})
    return out


def _tetragon_prelude(pre: dict, cfg: dict) -> list:
    t = (pre or {}).get("tetragon") or {}
    if t.get("active"):
        return []
    if cfg.get("tetragonUrl"):
        return [f"command -v tetra >/dev/null 2>&1 || (set -e; cd /tmp; curl -fsSL '{cfg['tetragonUrl']}' -o tetragon.tgz; tar -xzf tetragon.tgz; "
                "cd tetragon-*/ && ./install.sh)", "systemctl enable --now tetragon", "for i in $(seq 1 30); do tetra status >/dev/null 2>&1 && break; sleep 1; done"]
    return ["command -v tetra >/dev/null 2>&1 || { echo 'Tetragon kurulu değil (Trinity → eBPF Kalkan → Ayarlar: kurum içi paket adresi)'; exit 1; }",
            "systemctl enable --now tetragon"]


def render_content(m: dict, mode: str, sh: dict) -> str:
    if m["engine"] == "tetragon":
        return render_tetragon(m["name"], m["hooks"], mode, f"Trinity eBPF kalkanı · {sh['advisory']} ({', '.join(sh.get('cves') or [])[:200]})\n"
                                                           f"sunucu: {sh['name']} · {m['title']}\nyama uygulanınca Trinity kaldırmayı önerir")
    if m["engine"] == "sysctl":
        return f"# Trinity eBPF kalkanı · {sh['advisory']} — yama sonrası kaldırılacak\n" + "".join(f"{k} = {v}\n" for k, v in m["values"].items())
    if m["engine"] == "modprobe":
        return f"# Trinity eBPF kalkanı · {sh['advisory']} — yama sonrası kaldırılacak\n" + "".join(f"install {x} /bin/false\nblacklist {x}\n" for x in m["modules"])
    if m["engine"] == "config":
        return f"# Trinity · {', '.join(sh.get('cves') or [])} geçici önlemi — yama sonrası kaldırılacak\nLoginGraceTime 0\n"
    return ""


def _heredoc(path: str, content: str) -> str:
    return f"cat > {path} <<'TRINITY_EOF'\n{content.rstrip()}\nTRINITY_EOF"


def commands(sh: dict, what: str = "apply", mode=None) -> list:
    """Kalkanı uygulayan / kaldıran komutlar (MorpheusAI bulgusu ve indirilebilir betik için)"""
    cfg, mode = get_cfg(), mode or sh.get("mode") or "audit"
    ms = [m for m in sh["mitigations"] if m.get("enabled") and (mode == "enforce" or m["auditable"] or what == "remove")]
    pdir = cfg["policyDir"]
    out = []
    if what == "apply" and any(m["engine"] == "tetragon" for m in ms):
        out += _tetragon_prelude(sh.get("preflight"), cfg) + [f"install -d -m 0700 {pdir}"]
    for m in ms:
        e, content = m["engine"], render_content(m, mode, sh)
        if e == "tetragon":
            path = f"{pdir}/{m['name']}.yaml"
            out += ([_heredoc(path, content), f"tetra tracingpolicy delete {m['name']} >/dev/null 2>&1 || true", f"tetra tracingpolicy add {path}"]
                    if what == "apply" else [f"tetra tracingpolicy delete {m['name']} >/dev/null 2>&1 || true", f"rm -f {path}"])
        elif e == "sysctl":
            out += ([_heredoc(m["file"], content), f"sysctl -p {m['file']}"] if what == "apply" else
                    [f"rm -f {m['file']}"] + [f"sysctl -w {k}={v}" for k, v in (m.get("orig") or {}).items() if v is not None] + ["sysctl --system >/dev/null"])
        elif e == "modprobe":
            out += ([_heredoc(m["file"], content)] + [f"modprobe -r {x} 2>/dev/null || echo '{x} kullanımda; yeniden başlatmada devre dışı kalır'" for x in m["modules"]]
                    if what == "apply" else [f"rm -f {m['file']}"])
        elif e == "kpatch" and what == "apply" and m.get("advisories"):
            out += ["dnf -y update " + " ".join(f"--advisory={a}" for a in m["advisories"]), "kpatch list"]
        elif e == "config":
            if what == "apply":
                out += [f"if grep -qiE '^\\s*Include\\s+/etc/ssh/sshd_config\\.d/' /etc/ssh/sshd_config; then printf 'LoginGraceTime 0\\n' > {m['file']}; "
                        "else cp -an /etc/ssh/sshd_config /etc/ssh/sshd_config.trinity-bak && sed -i '1i LoginGraceTime 0' /etc/ssh/sshd_config; fi",
                        "sshd -t && systemctl reload sshd"]
            else:
                out += [f"rm -f {m['file']}", "[ -f /etc/ssh/sshd_config.trinity-bak ] && mv -f /etc/ssh/sshd_config.trinity-bak /etc/ssh/sshd_config || true",
                        "sshd -t && systemctl reload sshd"]
        elif e == "shell":
            out += m["apply"] if what == "apply" else m["remove"]
    if what == "apply" and any(m["engine"] == "tetragon" for m in ms):
        out.append("tetra tracingpolicy list")
    return out


def script(sh: dict, what: str = "apply", mode=None) -> str:
    mode = mode or sh.get("mode") or "audit"
    head = (f"#!/bin/bash\n# Trinity eBPF kalkanı — {'uygulama' if what == 'apply' else 'kaldırma'} ({mode})\n# {sh['advisory']} · {', '.join(sh.get('cves') or [])}\n"
            f"# sunucu: {sh['name']} · üretildi: {sh['createdAt']}\nset -u\n")
    return head + "\n".join(commands(sh, what, mode)) + "\n"


# ------------------------------------------------------------------
#  Kayıtlar
# ------------------------------------------------------------------
def _load() -> list:
    return (read_json(STORE, {}) or {}).get("items") or []


def _save(items: list) -> None:
    write_json(STORE, {"items": items[-1000:]})


def _hist(sh: dict, event: str, by=None, **kw) -> None:
    sh.setdefault("history", []).insert(0, {"at": iso_now(), "event": event, "by": by, **kw})
    sh["history"] = sh["history"][:50]
    sh["updatedAt"] = iso_now()


def _refresh_states(items: list) -> bool:
    """MorpheusAI kayıtlarından (yerel) uygulama / kaldırma sonucunu kalkana işler"""
    from . import morpheus

    recs = {r["id"]: r for r in morpheus._records()}
    changed = False
    for sh in items:
        for key, ok_status, back, waiting in (("deploy", "active", "draft", "sent"), ("removal", "retired", "retire_pending", "removing")):
            d = sh.get(key)
            if not d or not d.get("remId") or d.get("final"):
                continue
            r = recs.get(d["remId"])
            if not r or r.get("status") == d.get("status"):
                continue
            d["status"] = r.get("status")
            changed = True
            if r.get("status") == "applied" and sh["status"] == waiting:
                d["final"] = True
                sh["status"] = ok_status if not (key == "deploy" and sh.get("patched")) else "retire_pending"
                _hist(sh, "Etkinleşti" if key == "deploy" else "Kaldırıldı", by="MorpheusAI/AAP", remId=d["remId"])
            elif r.get("status") == "rejected" and sh["status"] == waiting:
                d["final"] = True
                sh["status"] = back
                _hist(sh, "Playbook reddedildi", by="MorpheusAI", remId=d["remId"])
    return changed


def _view(sh: dict, full: bool = False) -> dict:
    v = {k: sh.get(k) for k in ("id", "key", "name", "inventoryName", "advisory", "title", "severity", "cves", "mode", "status", "createdAt", "by",
                                "updatedAt", "deploy", "removal", "patched", "auto")}
    v["statusLabel"] = STATUS.get(sh["status"], sh["status"])
    v["kind"] = sh["classification"]["kind"]
    v["classes"] = sh["classification"]["classes"]
    v["mitigations"] = [{k: m.get(k) for k in ("id", "engine", "title", "enabled", "auditable", "action")} for m in sh["mitigations"]]
    if full:
        cfg = get_cfg()
        v.update({k: sh.get(k) for k in ("packages", "preflight", "notes", "history")})
        v["classification"] = {k: val for k, val in sh["classification"].items() if k != "text"}
        v["classLabels"] = CLASS_LABEL
        v["mitigations"] = [{**{k: val for k, val in m.items() if k not in ("hooks",)},
                             "content": render_content(m, sh["mode"], sh),
                             "path": f"{cfg['policyDir']}/{m['name']}.yaml" if m["engine"] == "tetragon" else m.get("file")} for m in sh["mitigations"]]
        v["applyScript"] = script(sh, "apply")
        v["removeScript"] = script(sh, "remove")
        v["capabilities"] = _caps(sh.get("preflight") or {}) if (sh.get("preflight") or {}).get("ok") else None
    return v


def list_shields(status=None, key=None) -> dict:
    with _lock:
        items = _load()
        if _refresh_states(items):
            _save(items)
    rows = [s for s in items if (not status or s["status"] == status) and (not key or key in (s["key"], s.get("inventoryName")))]
    rows.sort(key=lambda s: s.get("updatedAt") or "", reverse=True)
    rows.sort(key=lambda s: ("retire_pending", "sent", "removing", "draft", "active", "retired").index(s["status"]) if s["status"] in STATUS else 9)
    counts = {k: sum(1 for s in items if s["status"] == k) for k in STATUS}
    return {"items": [_view(s) for s in rows], "counts": counts, "statusLabels": STATUS, "config": get_cfg()}


def get(sid: str):
    with _lock:
        items = _load()
        if _refresh_states(items):
            _save(items)
    sh = next((s for s in items if s["id"] == sid), None)
    return _view(sh, full=True) if sh else None


def _mutate(sid: str, fn):
    with _lock:
        items = _load()
        sh = next((s for s in items if s["id"] == sid), None)
        if not sh:
            raise ApiError("Kalkan bulunamadı", 404)
        res = fn(sh, items)
        _save(items)
    return res


# ------------------------------------------------------------------
#  Üretim
# ------------------------------------------------------------------
def generate(key: str, advisory: str, user=None, mode=None, use_ai=None, auto=False) -> dict:
    from . import inventory, oplog, satellite

    advisory = str(advisory or "").strip().upper()
    if not satellite.ADVISORY_RE.match(advisory):
        raise ApiError("Geçersiz errata numarası (ör. RHSA-2024:1234)")
    b = satellite.bag(key)
    if not b:
        raise ApiError("Bu sunucu için zafiyet torbası yok; önce Zafiyet Torbası'ndan tarayın", 404)
    e = next((x for x in b.get("errata", []) if x["errataId"] == advisory), None)
    if not e:
        raise ApiError(f"{advisory} bu sunucunun açık errata'ları arasında yok (zaten yamalı olabilir)", 404)
    with _lock:
        cur = next((s for s in _load() if s["key"] == b["key"] and s["advisory"] == advisory and s["status"] in OPEN), None)
    if cur and cur["status"] != "draft":
        raise ApiError(f"Bu errata için kalkan zaten var ({STATUS[cur['status']]}); yeniden üretmek için önce kaldırın", 409)
    t0, cfg = time.monotonic(), get_cfg()
    notes = []
    try:
        detail = satellite.erratum(advisory, b["key"])
    except ApiError as ex:
        detail = {"advisory": advisory, "title": e.get("title"), "severity": e.get("severity"), "cves": e.get("cves", []), "packages": e.get("packages", [])}
        notes.append(f"Errata içeriği okunamadı ({ex}); sınıflandırma başlık ve paket adlarıyla yapıldı.")
    pkgs = _pkg_names((detail.get("packages") or []) + (e.get("packages") or []))
    cves = sorted(set(detail.get("cves") or []) | set(e.get("cves") or []))
    is_kernel = any(p == "kernel" or p.startswith("kernel-") for p in pkgs)
    srv = inventory.get(b.get("inventoryName") or "") if b.get("inventoryName") else None
    if srv:
        pre = preflight(srv, pkgs, cves, is_kernel)
        if not pre.get("ok"):
            notes.append(f"Ön kontrol başarısız: {pre.get('error') or 'eksik çıktı'} — sunucu yetenekleri bilinmiyor, en uyumlu (Sigkill) eylem seçildi.")
    else:
        pre = {"ok": False, "error": "Sunucu Trinity envanterinde değil (yalnızca Satellite); SSH ön kontrolü yapılamadı", "at": iso_now()}
        notes.append(pre["error"] + ".")
    cls = classify({**detail, "cves": cves}, pkgs, pre)
    use_ai = cfg["useAi"] if use_ai is None else use_ai
    from . import genai

    if use_ai and genai.is_configured():
        try:
            ai = _ai_refine(cls, {**detail, "cves": cves}, pkgs, pre)
            cls["ai"] = ai
            cls["classes"] = list(dict.fromkeys(cls["classes"] + ai["classes"]))
            for p in ai["binaries"]:
                if p not in [x["path"] for x in cls["binaries"]]:
                    cls["binaries"].append({"path": p, "why": "GenAI önerisi (sunucuda çalışıyor)", "listening": (pre.get("listening") or {}).get(p, [])})
            if cls["kind"] == "unknown" and cls["binaries"]:
                cls["kind"] = "service"
            cls["source"] = "rules+genai"
        except Exception as ex:
            cls["ai"] = {"used": False, "error": str(ex)[:300]}
            notes.append(f"GenAI iyileştirmesi yapılamadı: {str(ex)[:200]} — yalnızca kurallar kullanıldı.")
    for cv in cves:
        if (KNOWN.get(cv) or {}).get("note"):
            notes.append(KNOWN[cv]["note"])
    sh = {"id": cur["id"] if cur else f"{int(time.time() * 1000):x}", "key": b["key"], "name": b.get("name") or b["key"], "inventoryName": b.get("inventoryName"),
          "advisory": advisory, "title": detail.get("title") or e.get("title"), "severity": e.get("severity") or detail.get("severity"), "cves": cves,
          "packages": pkgs, "preflight": pre, "classification": cls, "mode": mode if mode in ("audit", "enforce") else cfg["defaultMode"],
          "status": "draft", "createdAt": iso_now(), "by": user, "auto": auto, "notes": notes, "history": (cur or {}).get("history", [])}
    sh["mitigations"] = build_mitigations(sh, pre, cfg)
    if not sh["mitigations"]:
        hint = {"library-idle": "Zafiyetli kütüphaneyi kullanan çalışan süreç yok; şu an sömürülebilir bir yüzey görünmüyor.",
                "unknown": "Paket bir servis veya kütüphane olarak bu sunucuda çalışmıyor ya da açık türü eBPF ile güvenli kesilemiyor."}.get(cls["kind"])
        notes.append((hint or "Bu açık türü (ör. yalnızca DoS / bilgi sızıntısı) için güvenli bir eBPF kesimi yok.") + " Öneri: yamayı önceliklendirin.")
    elif sh["mode"] == "audit" and not any(m["auditable"] and m["enabled"] for m in sh["mitigations"]):
        sh["mode"] = "enforce"
        notes.append("Bu kalkandaki önlemlerin audit (yalnızca izleme) karşılığı yok; mod enforce olarak ayarlandı.")
    _hist(sh, "Yeniden üretildi" if cur else "Üretildi", by=user, source=cls["source"], durationMs=int((time.monotonic() - t0) * 1000))
    with _lock:
        items = [s for s in _load() if s["id"] != sh["id"]]
        items.append(sh)
        _save(items)
    oplog.log("kalkan", f"eBPF kalkanı üretildi: {b['key']} / {advisory}", user=user, server=b["key"], advisory=advisory, kind=cls["kind"],
              classes=cls["classes"], mitigations=[m["id"] for m in sh["mitigations"]], ai=cls["source"], durationMs=int((time.monotonic() - t0) * 1000))
    return _view(sh, full=True)


def update(sid: str, data: dict, user=None) -> dict:
    def fn(sh, _items):
        if sh["status"] != "draft":
            raise ApiError("Yalnızca taslak kalkan düzenlenebilir; uygulanmış kalkanı değiştirmek için kaldırıp yeniden üretin", 409)
        if data.get("mode") in ("audit", "enforce"):
            sh["mode"] = data["mode"]
        if isinstance(data.get("enabled"), list):
            on = set(data["enabled"])
            for m in sh["mitigations"]:
                m["enabled"] = m["id"] in on
        _hist(sh, "Düzenlendi", by=user, mode=sh["mode"], enabled=[m["id"] for m in sh["mitigations"] if m["enabled"]])
        return _view(sh, full=True)

    return _mutate(sid, fn)


def _finding(sh: dict, what: str, mode: str) -> dict:
    cmds = commands(sh, what, mode)
    ms = [m for m in sh["mitigations"] if m.get("enabled") and (mode == "enforce" or m["auditable"] or what == "remove")]
    cv = ", ".join(sh.get("cves") or [])[:300]
    if what == "apply":
        return {"title": f"eBPF kalkanı ({mode}): {sh['advisory']} — yama gelene kadar geçici koruma",
                "priority": "P1" if sh.get("severity") in ("Critical", "Important") else "P2", "severity": "high", "category": "security",
                "evidence": f"{sh['advisory']} ({sh.get('severity')}) {cv} sunucuda açık; paket güncellemesi henüz uygulanmadı.",
                "probable_cause": "Zafiyetli paket sürümü çalışıyor",
                "rationale": "Uygulama güncellenmeden açığın sömürü yolu kernel seviyesinde kesilir: " + "; ".join(m["title"] for m in ms),
                "commands": cmds, "verification": ("tetra tracingpolicy list çıktısında politikalar 'enabled' olmalı; audit modunda olaylar: tetra getevents -o compact"
                                                    if any(m["engine"] == "tetragon" for m in ms) else "Komutlar hatasız tamamlanmalı"),
                "risk": " ".join(m.get("risk") or "" for m in ms)[:1500], "anomalies": []}
    return {"title": f"eBPF kalkanını kaldır: {sh['advisory']} (yama uygulandı)", "priority": "P3", "severity": "low", "category": "security",
            "evidence": f"{sh['advisory']} artık sunucunun zafiyet torbasında değil; geçici koruma gereksiz.", "probable_cause": "Yama uygulandı",
            "rationale": "Geçici kalkanlar yama sonrası kaldırılmalı (performans ve beklenmeyen engellemeler).", "commands": cmds,
            "verification": "tetra tracingpolicy list çıktısında trinity-… politikaları kalmamalı", "risk": "Düşük", "anomalies": []}


def _send(sh: dict, what: str, mode: str, user) -> dict:
    from . import inventory, morpheus

    if not morpheus.is_configured():
        raise ApiError("MorpheusAI yapılandırılmamış: betiği indirip sunucuda uygulayın, sonra 'Elle uygulandı' ile işaretleyin", 400)
    inv = inventory.get(sh.get("inventoryName") or "") or {}
    name = sh.get("inventoryName") or sh["name"].split(".")[0]
    server = {"name": name, "target": (inv.get("host") or sh["name"]) if morpheus.get()["targetField"] == "host" else name,
              "host": inv.get("host") or sh["name"], "os_release": None, "tags": inv.get("tags", [])}
    files = [{"path": (f"{get_cfg()['policyDir']}/{m['name']}.yaml" if m["engine"] == "tetragon" else m.get("file")), "content": render_content(m, mode, sh), "mode": "0600"}
             for m in sh["mitigations"] if m.get("enabled") and what == "apply" and m["engine"] in ("tetragon", "sysctl", "modprobe") and (mode == "enforce" or m["auditable"])]
    return morpheus.send_finding(server, _finding(sh, what, mode), user, source="trinity (eBPF kalkan)",
                                 context={"shieldId": sh["id"], "advisory": sh["advisory"], "cve": (sh.get("cves") or [None])[0], "files": files, "mode": mode})


def deploy(sid: str, user=None, mode=None) -> dict:
    def fn(sh, _items):
        if sh["status"] not in ("draft",):
            raise ApiError(f"Kalkan {STATUS[sh['status']]} durumunda; yalnızca taslak uygulanabilir", 409)
        m = mode if mode in ("audit", "enforce") else sh["mode"]
        if not commands(sh, "apply", m):
            raise ApiError("Uygulanacak etkin önlem yok" + (" (audit modunda yalnızca Tetragon politikaları uygulanır; enforce seçin)" if m == "audit" else ""))
        rec = _send(sh, "apply", m, user)
        sh["mode"], sh["status"] = m, "sent"
        sh["deploy"] = {"remId": rec["id"], "status": rec.get("status"), "url": rec.get("url"), "sentAt": iso_now(), "sentBy": user, "mode": m}
        _hist(sh, f"Uygulama için MorpheusAI'ye gönderildi ({m})", by=user, remId=rec["id"])
        return _view(sh, full=True)

    out = _mutate(sid, fn)
    from . import oplog

    oplog.log("kalkan", f"eBPF kalkanı gönderildi: {out['key']} / {out['advisory']}", user=user, mode=out["mode"], remId=(out.get("deploy") or {}).get("remId"))
    return out


def remove(sid: str, user=None) -> dict:
    def fn(sh, _items):
        if sh["status"] == "draft":
            sh["status"] = "retired"
            _hist(sh, "Taslak kapatıldı", by=user)
            return _view(sh, full=True)
        if sh["status"] not in ("active", "retire_pending", "sent"):
            raise ApiError(f"Kalkan {STATUS[sh['status']]} durumunda", 409)
        rec = _send(sh, "remove", sh["mode"], user)
        sh["status"] = "removing"
        sh["removal"] = {"remId": rec["id"], "status": rec.get("status"), "url": rec.get("url"), "sentAt": iso_now(), "sentBy": user}
        _hist(sh, "Kaldırma için MorpheusAI'ye gönderildi", by=user, remId=rec["id"])
        return _view(sh, full=True)

    return _mutate(sid, fn)


def mark(sid: str, status: str, user=None) -> dict:
    """Betik elle uygulandığında / kaldırıldığında durumu işaretle"""
    if status not in ("active", "retired"):
        raise ApiError("Durum active veya retired olmalı")

    def fn(sh, _items):
        if status == "active" and sh["status"] not in ("draft", "sent"):
            raise ApiError(f"Kalkan {STATUS[sh['status']]} durumunda", 409)
        sh["status"] = "retire_pending" if status == "active" and sh.get("patched") else status
        _hist(sh, "Elle uygulandı" if status == "active" else "Elle kaldırıldı", by=user, mode=sh["mode"])
        return _view(sh, full=True)

    return _mutate(sid, fn)


def delete(sid: str) -> None:
    with _lock:
        items = _load()
        sh = next((s for s in items if s["id"] == sid), None)
        if not sh:
            raise ApiError("Kalkan bulunamadı", 404)
        if sh["status"] not in ("draft", "retired"):
            raise ApiError("Sunucuda olabilecek bir kalkan silinemez; önce kaldırın", 409)
        _save([s for s in items if s["id"] != sid])


# ------------------------------------------------------------------
#  Yaşam döngüsü: tarama sonrası kapanan errata → kalkanı kaldır; yeni errata → otomatik kalkan
# ------------------------------------------------------------------
def sync(hosts: dict, user="zafiyet taraması") -> list:
    """satellite.scan_bags sonrasında çağrılır: yaması uygulanan errata'ların kalkanlarını emekliye ayırır"""
    from . import morpheus, oplog

    cfg, changed, to_remove = get_cfg(), [], []
    with _lock:
        items = _load()
        for sh in items:
            if sh["status"] not in OPEN or sh.get("patched"):
                continue
            h = hosts.get(sh["key"])
            if not h or h.get("error") or h.get("fetchedAt") is None:
                continue
            if sh["advisory"] in {e["errataId"] for e in h.get("errata", [])}:
                continue
            sh["patched"] = {"at": iso_now(), "source": h.get("source")}
            if sh["status"] == "draft":
                sh["status"] = "retired"
                _hist(sh, "Yama uygulandı; taslak kapatıldı", by=user)
            elif sh["status"] in ("active", "sent"):
                was = sh["status"]
                sh["status"] = "retire_pending"
                _hist(sh, "Yama uygulandı; kalkan kaldırılmalı" + ("" if was == "active" else " (uygulama onayı hâlâ bekliyorsa MorpheusAI'de reddedin)"), by=user)
                if cfg["autoRemove"] and was == "active" and morpheus.is_configured():
                    to_remove.append(sh["id"])
            changed.append(sh["id"])
        if changed:
            _save(items)
    for sid in to_remove:
        try:
            remove(sid, user)
        except Exception as e:
            print(f"[kalkan] otomatik kaldırma başarısız ({sid}): {e}", flush=True)
    if changed:
        oplog.log("kalkan", f"{len(changed)} kalkanın errata'sı kapandı", user=user, shields=changed, autoRemove=to_remove)
    return changed


def auto(user="zamanlayıcı") -> dict:
    """Ayar 'draft' / 'deploy' ise torbadaki seçili önem derecesindeki açık errata'lar için kalkan üretir (ve gönderir)"""
    from . import notify, oplog, satellite

    cfg = get_cfg()
    if cfg["auto"] == "off":
        return {"created": [], "sent": [], "skipped": "otomatik mod kapalı"}
    have = {(s["key"], s["advisory"]) for s in _load()}  # kapatılmış olanlar da yeniden üretilmez
    store = read_json(satellite.BAGS, {}) or {}
    todo = []
    for key, h in (store.get("hosts") or {}).items():
        if not h.get("inventoryName"):
            continue
        for e in h.get("errata", []):
            if e.get("severity") in cfg["severities"] and (key, e["errataId"]) not in have:
                todo.append((satellite.SEVERITY_RANK.get(e["severity"], 9), key, e["errataId"]))
    todo.sort()
    created, sent, errors = [], [], []
    for _, key, adv in todo[: cfg["maxPerRun"]]:
        try:
            sh = generate(key, adv, user, auto=True)
        except Exception as e:
            errors.append(f"{key}/{adv}: {e}")
            continue
        if not any(m["enabled"] for m in sh["mitigations"]):
            continue
        created.append(sh)
        if cfg["auto"] == "deploy":
            try:
                sent.append(deploy(sh["id"], user))
            except Exception as e:
                errors.append(f"{key}/{adv} gönderilemedi: {e}")
    if created:
        oplog.log("kalkan", f"Otomatik: {len(created)} kalkan üretildi, {len(sent)} gönderildi", user=user, errors=errors[:20])
        notify.emit("vulns", f"eBPF kalkanı: {len(created)} geçici koruma {'onayınızı bekliyor' if sent else 'taslak olarak hazır'}", "warning",
                    "Yaması henüz uygulanmamış Critical/Important errata'lar için sunucuya özel kernel politikaları üretildi.",
                    [("Üretilen", len(created)), ("Onaya gönderilen", len(sent)), ("Mod", cfg["defaultMode"])],
                    [f"{s['key']}: {s['advisory']} — {', '.join(m['title'] for m in s['mitigations'] if m['enabled'])[:160]}" for s in created[:10]], "shield")
    return {"created": [s["id"] for s in created], "sent": [s["id"] for s in sent], "errors": errors, "pending": max(0, len(todo) - cfg["maxPerRun"])}


def summary() -> dict:
    items = _load()
    return {"counts": {k: sum(1 for s in items if s["status"] == k) for k in STATUS}, "auto": get_cfg()["auto"]}
