#!/usr/bin/env python3
"""
🕵️ Hostname Checker 407 — Subdomain Finder + HTTP Checker

Cara pakai:
  python3 hostname_checker_407.py example.com
  python3 hostname_checker_407.py example.com --threads 50
  python3 hostname_checker_407.py example.com -o hasil.txt

Output: [IP address] [subdomain] (jika IP dipakai N subdomain)
"""
import requests
import sys
import os
import json
import time
import socket
import ssl
import concurrent.futures
import re
from urllib.parse import urlparse
from datetime import datetime

# ============================================================
# KONFIGURASI
# ============================================================
TIMEOUT = 10  # timeout per request (detik)
MAX_THREADS = 30  # thread paralel default
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

# ============================================================
# 1. SUBDOMAIN FINDER — Multi Source
# ============================================================

class SubdomainFinder:
    """Cari subdomain dari berbagai sumber"""
    
    def __init__(self, domain, threads=MAX_THREADS):
        self.domain = domain.lower().strip()
        self.threads = threads
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.found = set()
    
    def find_all(self):
        """Jalankan semua metode pencarian"""
        print(f"\n🔍 [1/3] Mencari subdomain untuk: {self.domain}")
        
        # Sumber 1: crt.sh (Certificate Transparency)
        print("   ├─ crt.sh...", end=" ", flush=True)
        crt = self._crt_sh()
        print(f"{len(crt)} ditemukan")
        
        # Sumber 2: DNS brute-force (common subdomains)
        print("   ├─ DNS brute-force...", end=" ", flush=True)
        dns = self._dns_bruteforce()
        print(f"{len(dns)} ditemukan")
        
        # Sumber 3: Rapiddns.io
        print("   └─ rapiddns.io...", end=" ", flush=True)
        rapid = self._rapiddns()
        print(f"{len(rapid)} ditemukan")
        
        all_subs = crt | dns | rapid
        print(f"\n   ✅ Total: {len(all_subs)} subdomain unik")
        return sorted(all_subs)
    
    def _crt_sh(self):
        """Ambil subdomain dari Certificate Transparency logs (crt.sh)"""
        subs = set()
        try:
            # crt.sh API — return JSON
            url = f"https://crt.sh/?q=%25.{self.domain}&output=json"
            r = self.session.get(url, timeout=TIMEOUT)
            if r.status_code == 200:
                data = r.json()
                for entry in data:
                    name = entry.get('name_value', '').strip()
                    # crt.sh sometimes returns wildcards and multiple values
                    for n in name.split('\n'):
                        n = n.strip().lower()
                        if n.endswith(f".{self.domain}") and '*' not in n:
                            subs.add(n)
        except:
            pass
        return subs
    
    def _dns_bruteforce(self):
        """DNS brute-force pake wordlist umum"""
        subs = set()
        
        # Wordlist umum subdomain Indonesia
        wordlist = [
            # Web umum
            'www', 'mail', 'webmail', 'admin', 'administrator', 'dashboard',
            'portal', 'login', 'panel', 'cp', 'cpanel', 'whm', 'plesk',
            
            # API & dev
            'api', 'dev', 'development', 'staging', 'test', 'testing',
            'beta', 'demo', 'sandbox', 'uat', 'qa',
            
            # DNS
            'ns1', 'ns2', 'ns3', 'ns4', 'dns', 'dns1', 'dns2',
            'mx', 'mx1', 'mx2', 'smtp', 'pop3', 'imap', 'mail',
            
            # Security
            'security', 'secure', 'ssl', 'vpn', 'remote', 'access',
            'gateway', 'proxy', 'firewall', 'fortigate',
            
            # Monitoring
            'monitor', 'monitoring', 'grafana', 'prometheus', 'nagios',
            'zabbix', 'status', 'health', 'uptime',
            
            # Cloud & infra
            'cloud', 'aws', 'azure', 'gcp', 'cdn', 'static', 'assets',
            'media', 'img', 'images', 'css', 'js', 'files',
            'storage', 'backup', 'db', 'database', 'mysql', 'redis',
            
            # Apps & services
            'app', 'apps', 'my', 'account', 'accounts', 'profile',
            'user', 'users', 'member', 'members', 'support', 'help',
            'helpdesk', 'ticket', 'tickets', 'forum', 'community',
            'blog', 'wiki', 'docs', 'documentation', 'knowledgebase',
            
            # Corporate
            'corp', 'corporate', 'internal', 'intranet', 'hrd',
            'employee', 'payroll', 'office', 'office365', 'sharepoint',
            
            # Network
            'router', 'switch', 'network', 'wifi', 'hotspot',
            'radius', 'dhcp', 'ldap', 'ad', 'active-directory',
            
            # IoT & devices
            'cctv', 'cam', 'camera', 'ipcam', 'nvr', 'dvr',
            'printer', 'print', 'scanner', 'scanner',
            
            # Developer tools
            'git', 'gitlab', 'github', 'bitbucket', 'jenkins',
            'jira', 'confluence', 'sonar', 'sonarqube',
            'docker', 'k8s', 'kubernetes', 'rancher',
            
            # ETC
            'autodiscover', 'lyncdiscover', 'sip', 'meet', 'teams',
            'webex', 'zoom', 'chat', 'mattermost', 'slack',
            'ftp', 'sftp', 'ssh', 'telnet', 'rdp', 'vnc',
            'phpmyadmin', 'phpPgAdmin', 'adminer',
            'server', 'server1', 'server2', 'node1', 'node2',
            'master', 'slave', 'primary', 'secondary',
            'download', 'upload', 'transfer', 'files',
            'live', 'stream', 'streaming', 'video', 'tv',
            'shop', 'store', 'payment', 'billing', 'invoice',
            'web', 'web1', 'web2', 'app1', 'app2',
        ]
        
        for sub in wordlist:
            hostname = f"{sub}.{self.domain}"
            try:
                socket.getaddrinfo(hostname, 80, timeout=1)
                subs.add(hostname)
            except:
                pass
        
        return subs
    
    def _rapiddns(self):
        """Ambil subdomain dari rapiddns.io"""
        subs = set()
        try:
            url = f"https://rapiddns.io/subdomain/{self.domain}"
            r = self.session.get(url, timeout=TIMEOUT)
            if r.status_code == 200:
                # Parse HTML table
                matches = re.findall(
                    r'<td[^>]*>([a-zA-Z0-9._-]+\.' + re.escape(self.domain) + r')</td>',
                    r.text
                )
                for m in matches:
                    m = m.strip().lower()
                    if m.endswith(f".{self.domain}"):
                        subs.add(m)
        except:
            pass
        return subs

# ============================================================
# 2. SUBDOMAIN CHECKER — Resolve IP + HTTP Check
# ============================================================

class SubdomainChecker:
    """Cek subdomain: resolve IP + HTTP status"""
    
    def __init__(self, threads=MAX_THREADS):
        self.threads = threads
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        })
        # Disable redirect following — kita mau liat status asli
        self.session.max_redirects = 0
    
    def check_subdomain(self, subdomain):
        """Cek satu subdomain: resolve DNS → HTTP check"""
        result = {
            "subdomain": subdomain,
            "ips": [],
            "http_status": None,
            "http_url": None,
            "error": None
        }
        
        # 2A: DNS Resolution
        try:
            ips = socket.getaddrinfo(subdomain, 80)
            result["ips"] = list(set(
                addr[4][0] for addr in ips
            ))
        except socket.gaierror:
            result["error"] = "DNS_RESOLVE_FAIL"
            return result
        except Exception as e:
            result["error"] = f"DNS_ERROR: {e}"
            return result
        
        if not result["ips"]:
            result["error"] = "NO_IP"
            return result
        
        # 2B: HTTP Check (HTTPS first, then HTTP)
        for protocol in ['https', 'http']:
            url = f"{protocol}://{subdomain}"
            try:
                r = self.session.get(
                    url, timeout=TIMEOUT, allow_redirects=False,
                    verify=False  # skip SSL verification for speed
                )
                result["http_status"] = r.status_code
                result["http_url"] = url
                result["http_protocol"] = protocol
                break
            except requests.exceptions.SSLError:
                # SSL error — coba tanpa SSL
                continue
            except (requests.ConnectionError, requests.Timeout):
                continue
            except Exception:
                continue
        
        return result
    
    def check_all(self, subdomains):
        """Check all subdomains in parallel"""
        print(f"\n🔍 [2/3] Memeriksa {len(subdomains)} subdomain ({self.threads} thread)...")
        
        results = []
        done = 0
        total = len(subdomains)
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.check_subdomain, sub): sub for sub in subdomains}
            
            for future in concurrent.futures.as_completed(futures):
                done += 1
                sub = futures[future]
                try:
                    result = future.result()
                    results.append(result)
                    
                    # Progress bar
                    status = result.get("http_status", "❌") if result.get("http_status") else "❌"
                    if result.get("error"):
                        status = "⚠️"
                    elif result.get("http_status") == 200:
                        status = "✅ 200"
                    elif result.get("http_status"):
                        status = f"  {result['http_status']}"
                    
                    ip = result["ips"][0] if result.get("ips") else "-"
                    pct = done * 50 // total
                    bar = "█" * pct + "░" * (50 - pct)
                    print(f"\r   [{bar}] {done}/{total} | {status} | {ip:<15} | {sub[:50]:<50}", 
                          end="", flush=True)
                    
                except Exception as e:
                    results.append({
                        "subdomain": sub, "ips": [],
                        "http_status": None, "error": str(e)
                    })
        
        print()
        return results

# ============================================================
# 3. FORMAT OUTPUT
# ============================================================

def format_output(domain, results, output_file=None):
    """Format hasil ke format yang diminta user"""
    
    start_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Filter yang respon 200 OK
    ok_200 = [r for r in results if r.get("http_status") == 200]
    
    # Group by IP
    ip_groups = {}
    for r in ok_200:
        for ip in r.get("ips", []):
            # Ambil IP utama aja
            if ip not in ip_groups:
                ip_groups[ip] = []
            ip_groups[ip].append(r["subdomain"])
    
    # Format output
    lines = []
    lines.append("=" * 60)
    lines.append(f"  HOSTNAME CHECKER 407 — LAPORAN")
    lines.append(f"  Target  : {domain}")
    lines.append(f"  Waktu   : {start_time}")
    lines.append(f"  Total   : {len(ok_200)} subdomain dengan HTTP 200")
    lines.append("=" * 60)
    lines.append("")
    
    # Bagian 1: By IP (grouped)
    lines.append("─── SUBDOMAIN BY IP ───")
    lines.append(f"  {'IP Address':>20} | {'Jumlah':>6} | {'Subdomain':<40}")
    lines.append(f"  {'-'*20} | {'-'*6} | {'-'*40}")
    
    for ip in sorted(ip_groups.keys(), key=lambda x: len(ip_groups[x]), reverse=True):
        subs = ip_groups[ip]
        count = len(subs)
        first_sub = subs[0]
        if count > 1:
            note = f" (dipakai {count} subdomain)"
        else:
            note = ""
        lines.append(f"  {ip:>20} | {count:>6} | {first_sub}{note}")
    
    lines.append("")
    
    # Bagian 2: Detail semua subdomain
    lines.append("─── DETAIL SUBDOMAIN ───")
    lines.append(f"  {'IP Address':>20} | {'Status':>6} | {'Subdomain':<50}")
    lines.append(f"  {'-'*20} | {'-'*6} | {'-'*50}")
    
    # Urutkan: 200 OK dulu, baru sisanya
    sorted_results = sorted(results, key=lambda r: (
        0 if r.get("http_status") == 200 else 1,
        r.get("http_status") or 999,
        r["subdomain"]
    ))
    
    for r in sorted_results:
        ip = r["ips"][0] if r.get("ips") else "-"
        status = r.get("http_status") if r.get("http_status") else r.get("error", "?")
        if r.get("http_status") == 200:
            status_str = "✅ 200"
        elif r.get("http_status"):
            status_str = f"  {status}"
        else:
            status_str = "❌ FAIL"
        lines.append(f"  {ip:>20} | {status_str:>6} | {r['subdomain']:<50}")
    
    lines.append("")
    lines.append("=" * 60)
    lines.append("  Hostname Checker 407 — Selesai ✅")
    lines.append("=" * 60)
    
    output = "\n".join(lines)
    
    # Simpan ke file
    if output_file:
        with open(output_file, 'w') as f:
            f.write(output)
        print(f"\n📁 Laporan disimpan ke: {output_file}")
    
    return output

# ============================================================
# MAIN
# ============================================================

def main():
    # Parse arguments
    if len(sys.argv) < 2:
        print("""
🕵️ Hostname Checker 407 — Subdomain Finder + HTTP Checker

Usage:
  python3 hostname_checker_407.py <domain> [options]

Options:
  -t, --threads N    Thread paralel (default: 30)
  -o, --output FILE  Simpan hasil ke file (default: <domain>.txt)

Example:
  python3 hostname_checker_407.py example.com
  python3 hostname_checker_407.py example.com --threads 50
  python3 hostname_checker_407.py example.com -o hasil.txt
""")
        sys.exit(1)
    
    domain = sys.argv[1].lower().strip()
    output_file = None
    threads = MAX_THREADS
    
    # Parse optional args
    args = sys.argv[2:]
    i = 0
    while i < len(args):
        if args[i] in ('-t', '--threads') and i + 1 < len(args):
            threads = int(args[i + 1])
            i += 2
        elif args[i] in ('-o', '--output') and i + 1 < len(args):
            output_file = args[i + 1]
            i += 2
        else:
            i += 1
    
    if not output_file:
        output_file = f"{domain}_hostname_checker_407.txt"
    
    # Suppress SSL warnings
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    
    print(f"""
╔══════════════════════════════════════════╗
║     🕵️ HOSTNAME CHECKER 407              ║
║     Target: {domain:<30}║
║     Threads: {threads:<29}║
╚══════════════════════════════════════════╝
""")
    
    # Step 1: Find subdomains
    finder = SubdomainFinder(domain, threads)
    subdomains = finder.find_all()
    
    if not subdomains:
        print("\n❌ Tidak ada subdomain ditemukan.")
        sys.exit(1)
    
    # Step 2: Check each subdomain
    checker = SubdomainChecker(threads)
    results = checker.check_all(subdomains)
    
    # Step 3: Format & save
    print(f"\n🔍 [3/3] Memformat laporan...")
    output = format_output(domain, results, output_file)
    
    # Print ringkasan
    ok_count = sum(1 for r in results if r.get("http_status") == 200)
    other_count = sum(1 for r in results if r.get("http_status") 
                       and r.get("http_status") != 200)
    fail_count = sum(1 for r in results if r.get("error") or not r.get("http_status"))
    
    print(f"""
╔══════════════════════════════════════════╗
║     📊 RINGKASAN HASIL                   ║
╠══════════════════════════════════════════╣
║  Total subdomain : {len(subdomains):<29}║
║  ✅ HTTP 200     : {ok_count:<29}║
║  ℹ️  HTTP other  : {other_count:<29}║
║  ❌ Gagal        : {fail_count:<29}║
╚══════════════════════════════════════════╝
""")
    
    # Print hasil format yang diminta
    print("\n📋 FORMAT LAPORAN (IP & subdomain):")
    print("=" * 60)
    
    # Group by IP for the requested format
    ip_groups = {}
    for r in results:
        if r.get("http_status") == 200:
            for ip in r.get("ips", []):
                if ip not in ip_groups:
                    ip_groups[ip] = []
                ip_groups[ip].append(r["subdomain"])
    
    for ip in sorted(ip_groups.keys(), key=lambda x: len(ip_groups[x]), reverse=True):
        subs = ip_groups[ip]
        count = len(subs)
        first_sub = subs[0]
        if count > 1:
            print(f"  {ip} [{first_sub}] (dipakai {count} subdomain)")
        else:
            print(f"  {ip} [{first_sub}]")

if __name__ == "__main__":
    main()
