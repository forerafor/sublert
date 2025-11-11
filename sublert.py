#!/usr/bin/env python
# coding: utf-8
# Enhanced Sublert - Multi-source subdomain discovery and monitoring
# Finds new subdomains as soon as they appear online

import argparse
import sys
import requests
import json
import difflib
import os
import re
import time
import threading
import socket
import random
from concurrent.futures import ThreadPoolExecutor, as_completed
import dns.resolver
from tld import get_fld
from termcolor import colored

# Check for required modules
try:
    from termcolor import colored
except ImportError:
    print("[!] Required module 'termcolor' is not installed.")
    print("[!] Please install it using: pip3 install termcolor")
    sys.exit(1)

try:
    import dns.resolver
except ImportError:
    print("[!] Required module 'dnspython' is not installed.")
    print("[!] Please install it using: pip3 install dnspython")
    sys.exit(1)

version = "2.0.0"
requests.packages.urllib3.disable_warnings()

class EnhancedSubdomainFinder:
    def __init__(self, domain, debug=False):
        self.domain = domain.lower()
        self.debug = debug
        self.found_subdomains = set()
        self.new_subdomains = set()
        self.user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        ]

    def get_random_headers(self):
        return {
            'User-Agent': random.choice(self.user_agents),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
        }

    def query_certspotter(self):
        """Query CertSpotter API for certificates"""
        try:
            url = f"https://api.certspotter.com/v1/issuances?domain={self.domain}&include_subdomains=true&expand=dns_names"
            headers = self.get_random_headers()
            response = requests.get(url, headers=headers, timeout=10)

            if response.status_code == 200:
                data = response.json()
                for cert in data:
                    for dns_name in cert.get('dns_names', []):
                        if self.domain in dns_name:
                            self.found_subdomains.add(dns_name.lower())
                if self.debug:
                    print(colored(f"[DEBUG] CertSpotter found {len(data)} certificates", "cyan"))
        except Exception as e:
            if self.debug:
                print(colored(f"[DEBUG] CertSpotter error: {str(e)}", "cyan"))

    def query_crtsh_alternative(self):
        """Alternative method to query crt.sh"""
        try:
            # Use a different endpoint that might work better
            url = f"https://crt.sh/?q=%.{self.domain}&output=json&exclude=expired"
            headers = self.get_random_headers()
            response = requests.get(url, headers=headers, timeout=15)

            if response.status_code == 200:
                try:
                    data = response.json()
                    for entry in data:
                        name_value = entry.get('name_value', '').lower()
                        if self.domain in name_value:
                            # Handle multiple names in one entry
                            for name in name_value.split():
                                if self.domain in name:
                                    self.found_subdomains.add(name)
                    if self.debug:
                        print(colored(f"[DEBUG] crt.sh found {len(data)} entries", "cyan"))
                except json.JSONDecodeError:
                    if self.debug:
                        print(colored("[DEBUG] crt.sh returned invalid JSON", "cyan"))
        except Exception as e:
            if self.debug:
                print(colored(f"[DEBUG] crt.sh error: {str(e)}", "cyan"))

    def query_virustotal(self):
        """Query VirusTotal for subdomains (limited without API key)"""
        try:
            url = f"https://www.virustotal.com/vtapi/v2/domain/report?apikey=dummy&domain={self.domain}"
            headers = self.get_random_headers()
            response = requests.get(url, headers=headers, timeout=10)

            # Even with dummy API key, sometimes we get partial results
            if response.status_code == 200:
                data = response.json()
                if 'subdomains' in data:
                    for subdomain in data['subdomains']:
                        self.found_subdomains.add(subdomain.lower())
                if self.debug:
                    print(colored(f"[DEBUG] VirusTotal found subdomains", "cyan"))
        except Exception as e:
            if self.debug:
                print(colored(f"[DEBUG] VirusTotal error: {str(e)}", "cyan"))

    def dns_brute_force(self):
        """DNS brute force with common subdomains"""
        common_subdomains = [
            'www', 'mail', 'ftp', 'admin', 'api', 'dev', 'test', 'staging', 'prod',
            'blog', 'shop', 'store', 'app', 'web', 'secure', 'vpn', 'remote', 'portal',
            'cdn', 'assets', 'static', 'media', 'img', 'images', 'css', 'js',
            'm', 'mobile', 'wap', 'touch', 'mobi', 'phone', 'sms',
            'ns1', 'ns2', 'ns3', 'ns4', 'dns', 'mx', 'mx1', 'mx2',
            'email', 'smtp', 'pop', 'pop3', 'imap', 'exchange',
            'db', 'database', 'sql', 'mysql', 'oracle', 'postgres',
            'backup', 'bak', 'old', 'archive', 'logs', 'tmp',
            'beta', 'alpha', 'demo', 'preview', 'sandbox',
            'intranet', 'extranet', 'internal', 'private',
            'cpanel', 'whm', 'webmail', 'mail2', 'webdisk',
            'autodiscover', 'autoconfig', 'wpad', 'www2', 'www3',
            'news', 'forum', 'wiki', 'docs', 'help', 'support',
            'live', 'online', 'realtime', 'stream', 'video',
            'git', 'svn', 'cvs', 'devops', 'ci', 'cd', 'jenkins',
            'monitor', 'metrics', 'stats', 'analytics', 'logs',
            'search', 'find', 'lookup', 'whois', 'dns',
            'vpn1', 'vpn2', 'remote1', 'remote2',
            'wifi', 'wireless', 'guest', 'public',
            'partner', 'partners', 'client', 'clients',
            'vendor', 'vendors', 'supplier', 'suppliers',
            'hr', 'jobs', 'careers', 'recruitment',
            'investor', 'investors', 'shareholder', 'shareholders',
            'press', 'media', 'newsroom', 'pr',
            'legal', 'compliance', 'audit', 'security',
            'finance', 'accounting', 'billing', 'payment',
            'crm', 'erp', 'sso', 'oauth', 'saml',
            'ldap', 'ad', 'active', 'directory',
            'cloud', 'aws', 'azure', 'gcp', 'saas',
            'microservice', 'service', 'services',
            'gateway', 'proxy', 'load', 'balancer',
            'firewall', 'ids', 'ips', 'siem',
            'backup1', 'backup2', 'staging1', 'staging2',
            'dev1', 'dev2', 'test1', 'test2',
            'prod1', 'prod2', 'live1', 'live2'
        ]

        if self.debug:
            print(colored(f"[DEBUG] Starting DNS brute force with {len(common_subdomains)} subdomains", "cyan"))

        resolver = dns.resolver.Resolver()
        resolver.timeout = 2
        resolver.lifetime = 2

        for subdomain in common_subdomains:
            full_domain = f"{subdomain}.{self.domain}"
            try:
                resolver.resolve(full_domain, 'A')
                self.found_subdomains.add(full_domain)
                if self.debug:
                    print(colored(f"[DEBUG] Found via brute force: {full_domain}", "cyan"))
            except:
                pass

    def check_dns_resolution(self, domain):
        """Check if a domain resolves"""
        try:
            socket.gethostbyname(domain)
            return True
        except:
            return False

    def search_engine_enum(self):
        """Use search engines to find subdomains"""
        search_engines = [
            f"https://www.google.com/search?q=site:{self.domain}",
            f"https://www.bing.com/search?q=site:{self.domain}",
            f"https://duckduckgo.com/?q=site:{self.domain}"
        ]

        for url in search_engines:
            try:
                headers = self.get_random_headers()
                response = requests.get(url, headers=headers, timeout=10)

                # Simple regex to find subdomains in the HTML
                subdomain_pattern = rf'([a-zA-Z0-9.-]+\.({self.domain}))'
                matches = re.findall(subdomain_pattern, response.text)

                for match in matches:
                    subdomain = match[0].lower()
                    if subdomain.endswith(self.domain):
                        self.found_subdomains.add(subdomain)

                if self.debug:
                    print(colored(f"[DEBUG] Search engine found potential subdomains", "cyan"))

                # Be respectful to search engines
                time.sleep(2)
            except Exception as e:
                if self.debug:
                    print(colored(f"[DEBUG] Search engine error: {str(e)}", "cyan"))

    def find_subdomains(self):
        """Find subdomains using multiple methods"""
        print(colored(f"[*] Starting comprehensive subdomain discovery for {self.domain}", "yellow"))

        # Use ThreadPoolExecutor for parallel execution
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [
                executor.submit(self.query_certspotter),
                executor.submit(self.query_crtsh_alternative),
                executor.submit(self.query_virustotal),
                executor.submit(self.search_engine_enum),
                executor.submit(self.dns_brute_force)
            ]

            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    if self.debug:
                        print(colored(f"[DEBUG] Thread error: {str(e)}", "cyan"))

        # Filter and clean results
        valid_subdomains = set()
        for subdomain in self.found_subdomains:
            # Clean up wildcards and duplicates
            clean_sub = subdomain.replace('*.', '').lower()
            if clean_sub.endswith(self.domain) and len(clean_sub) > len(self.domain):
                valid_subdomains.add(clean_sub)

        return sorted(valid_subdomains)

    def monitor_new_subdomains(self, interval=300):
        """Continuously monitor for new subdomains"""
        print(colored(f"[*] Starting continuous monitoring for {self.domain} (checking every {interval} seconds)", "yellow"))

        # Initial discovery
        initial_subdomains = set(self.find_subdomains())
        self.save_subdomains(initial_subdomains)
        print(colored(f"[+] Found {len(initial_subdomains)} initial subdomains", "green"))

        # Monitoring loop
        while True:
            try:
                time.sleep(interval)
                print(colored(f"[*] Checking for new subdomains...", "yellow"))

                current_subdomains = set(self.find_subdomains())
                new_subs = current_subdomains - initial_subdomains

                if new_subs:
                    print(colored(f"\n[!] FOUND {len(new_subs)} NEW SUBDOMAIN(S):", "red", attrs=['bold']))
                    for sub in sorted(new_subs):
                        print(colored(f"  + {sub}", "yellow", attrs=['bold']))

                        # Check if it resolves
                        if self.check_dns_resolution(sub):
                            print(colored(f"    ✓ Resolves to IP", "green"))
                        else:
                            print(colored(f"    ✗ Does not resolve", "red"))

                    # Update the known subdomains
                    initial_subdomains.update(new_subs)
                    self.save_subdomains(initial_subdomains)

                    # Save new discoveries separately
                    with open(f"./output/{self.domain}_new.txt", "a") as f:
                        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
                        f.write(f"\n--- New discoveries at {timestamp} ---\n")
                        for sub in sorted(new_subs):
                            f.write(f"{sub}\n")
                else:
                    print(colored("[*] No new subdomains found", "blue"))

            except KeyboardInterrupt:
                print(colored("\n[!] Monitoring stopped by user", "red"))
                break
            except Exception as e:
                print(colored(f"[!] Error during monitoring: {str(e)}", "red"))

    def save_subdomains(self, subdomains):
        """Save subdomains to file"""
        if not os.path.exists('./output'):
            os.makedirs('./output')

        with open(f"./output/{self.domain}.txt", "w") as f:
            for subdomain in sorted(subdomains):
                f.write(f"{subdomain}\n")

def banner():
    print(r'''
                   _____       __    __          __
                  / ___/__  __/ /_  / /__  _____/ /_
                  \__ \/ / / / __ \/ / _ \/ ___/ __/
                 ___/ / /_/ / /_/ / /  __/ /  / /_
                /____/\__,_/_.___/_/\___/_/   \__/
    ''')
    print(colored("             Enhanced Subdomain Discovery & Monitoring", "red"))
    print(colored("                           Version: {}", "red").format(version))

def parse_args():
    parser = argparse.ArgumentParser(formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument('-u','--url',
                        dest="target",
                        help="Domain to monitor. E.g: desjardins.com",
                        required=True)
    parser.add_argument('-m', '--monitor',
                        dest="monitor",
                        help="Enable continuous monitoring mode",
                        action='store_true')
    parser.add_argument('-i', '--interval',
                        dest="interval",
                        help="Monitoring interval in seconds (default: 300)",
                        type=int,
                        default=300)
    parser.add_argument('--debug',
                        dest="debug",
                        help="Enable debug mode",
                        action='store_true')
    return parser.parse_args()

def main():
    args = parse_args()

    banner()

    # Validate domain
    try:
        domain = get_fld(args.target, fix_protocol=True)
    except:
        print(colored("[!] Invalid domain format", "red"))
        sys.exit(1)

    # Create finder instance
    finder = EnhancedSubdomainFinder(domain, args.debug)

    if args.monitor:
        # Continuous monitoring mode
        finder.monitor_new_subdomains(args.interval)
    else:
        # One-time discovery
        subdomains = finder.find_subdomains()
        finder.save_subdomains(subdomains)

        print(colored(f"\n[+] Found {len(subdomains)} unique subdomains for {domain}:", "green"))
        for subdomain in subdomains:
            if finder.check_dns_resolution(subdomain):
                print(colored(f"  ✓ {subdomain}", "green"))
            else:
                print(colored(f"  ✗ {subdomain}", "red"))

        print(colored(f"\n[+] Results saved to ./output/{domain}.txt", "yellow"))

if __name__ == '__main__':
    main()
