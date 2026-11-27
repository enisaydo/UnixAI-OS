"""Sahte ssh (eBPF kalkan testi): ön kontrol çıktısı ve zafiyet torbası taraması
  web.host   nginx, BPF LSM + Tetragon 1.2.1 (lsmhooks)       → servis kalkanı (LSM Override)
  kern.host  kernel, BPF LSM yok, kprobe override var, kpatch → sysctl + modprobe + kpatch
  ssh.host   openssh (CVE-2024-6387)                          → yalnızca sshd yapılandırma önlemi
  lib.host   openssl (yalnızca DoS)                           → önlem yok
  SHIELD_FAKE_STATE (json): {"patched": ["web.host"]} → o sunucuda errata kapandı
"""
import json
import os
import sys

args = sys.argv[1:]
host = args[args.index("--") + 1]
cmd = args[args.index("--") + 2] if len(args) > args.index("--") + 2 else ""
state = {}
try:
    state = json.load(open(os.environ["SHIELD_FAKE_STATE"], encoding="utf-8"))
except Exception:
    pass

BAGS = {
    "web.host": ("RHSA-2099:0001 Important/Sec. nginx-1.20.1-14.el9.x86_64\nRHSA-2099:0005 Critical/Sec. nginx-1.20.1-14.el9.x86_64\n",
                 "CVE-2099-1001 Important/Sec. nginx-1.20.1-14.el9.x86_64\n"),
    "kern.host": ("RHSA-2099:0002 Important/Sec. kernel-5.14.0-427.el9.x86_64\n", "CVE-2099-2002 Important/Sec. kernel-5.14.0-427.el9.x86_64\n"),
}

if "__kernel" in cmd:  # ön kontrol
    lsm = "lockdown,capability,yama,selinux,bpf" if host == "web.host" else "lockdown,capability,yama,selinux"
    cfg = "CONFIG_BPF_LSM=y\n" + ("CONFIG_BPF_KPROBE_OVERRIDE=y\n" if host == "kern.host" else "")
    procs = {"web.host": "812 /usr/sbin/nginx\n900 /usr/sbin/sshd\n", "ssh.host": "900 /usr/sbin/sshd\n", "lib.host": "900 /usr/sbin/sshd\n812 /usr/sbin/nginx\n"}.get(host, "1 /usr/lib/systemd/systemd\n")
    listen = {"web.host": 'tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=812,fd=6))\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=900,fd=3))\n',
              "ssh.host": 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=900,fd=3))\n',
              "lib.host": 'tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=812,fd=6))\n'}.get(host, "")
    pkgfiles = {"web.host": "nginx /usr/sbin/nginx\nnginx-core /usr/lib64/nginx/modules/ngx_http_perl_module.so\n",
                "ssh.host": "openssh-server /usr/sbin/sshd\nopenssh-server /usr/libexec/openssh/sshd-keygen\n",
                "lib.host": "openssl-libs /usr/lib64/libssl.so.3\n"}.get(host, "")
    maps = "/usr/sbin/nginx\n" if host == "lib.host" else ""
    out = (f"__kernel\n5.14.0-427.13.1.el9_4.x86_64\n__lsm\n{lsm}\n__btf\nyes\n__config\n{cfg}"
           f"__tetragon\n{'active' if host != 'kern.host' else 'inactive'}\n{'CLI version: v1.2.1' if host != 'kern.host' else 'CLI version: v1.0.2'}\n"
           "__sysctl\nuser.max_user_namespaces=63379\nkernel.io_uring_disabled=0\nkernel.unprivileged_bpf_disabled=2\nvm.unprivileged_userfaultfd=0\n"
           f"__modules\nxfs sctp nf_tables\n__pkgfiles\n{pkgfiles}__setuid\n__procs\n{procs}__listen\n{listen}__maps\n{maps}")
    if "__kpatch" in cmd:
        out += "__kpatch\n__kpatchavail\nRHSA-2099:0003 Important/Sec. kpatch-patch-5_14_0-427_13_1-1-2.el9_4.x86_64\n"
    sys.stdout.write(out + "__end\n")
elif "--with-cve" in cmd:  # zafiyet torbası
    adv, cve = BAGS.get(host, ("", ""))
    if host in state.get("patched", []):
        adv, cve = "", ""
    sys.stdout.write(f"{adv}__sep\n{cve}__rc=0\n")
else:
    sys.stdout.write("__rc=0\n")
