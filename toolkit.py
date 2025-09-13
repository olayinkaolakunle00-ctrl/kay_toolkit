#!/usr/bin/env python3

import os, json, requests
import whois
from sublist3r import main as sublist3r_main
from wafw00f.main import WAFW00F

def get_whois(domain):
    try:
        info = whois.whois(domain)
        return {k: str(v) for k, v in info.items() if v}
    except Exception as e:
        return {"error": str(e)}

def get_subdomains(domain):
    try:
        result = sublist3r_main(domain, 10, None, ports=None, silent=True, verbose=False, enable_bruteforce=False, engines=None)
        return result or []
    except Exception as e:
        return [f"Error: {e}"]

def get_waf(domain):
    try:
        w = WAFW00F(target=f"http://{domain}")
        w.identwaf()
        if w.wafdetections:
            return list(w.wafdetections.keys())
        else:
            return ["No WAF detected"]
    except Exception as e:
        return [f"Error: {e}"]

def get_robots(domain):
    try:
        url = f"http://{domain}/robots.txt"
        r = requests.get(url, timeout=5)
        if r.status_code == 200:
            return r.text.splitlines()
        else:
            return [f"robots.txt not found (HTTP {r.status_code})"]
    except Exception as e:
        return [f"Error: {e}"]

def run_scan(domain):
    print(f"[*] Running reconnaissance on {domain}...\n")

    data = {
        "domain": domain,
        "whois": get_whois(domain),
        "subdomains": get_subdomains(domain),
        "waf": get_waf(domain),
        "robots_txt": get_robots(domain)
    }

    os.makedirs("reports", exist_ok=True)
    with open(f"reports/{domain}_report.json", "w") as jf:
        json.dump(data, jf, indent=2)

    with open(f"reports/{domain}_report.txt", "w") as tf:
        tf.write("=== Cyber Toolkit Report ===\n")
        tf.write(f"Target: {domain}\n\n")

        tf.write("[ WHOIS ]\n")
        for k, v in data["whois"].items():
            tf.write(f"{k}: {v}\n")

        tf.write("\n[ SUBDOMAINS ]\n")
        for s in data["subdomains"]:
            tf.write(f"- {s}\n")

        tf.write("\n[ WAF DETECTION ]\n")
        for w in data["waf"]:
            tf.write(f"- {w}\n")

        tf.write("\n[ ROBOTS.TXT ]\n")
        for line in data["robots_txt"]:
            tf.write(line + "\n")

    print(f"✅ Reports saved in 'reports/{domain}_report.*'")

if __name__ == "__main__":
    target = input("Enter target domain (e.g. example.com): ").strip()
    if target:
        run_scan(target)
    else:
        print("No domain entered.")
