#!/usr/bin/env python3
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

def load_session(jsonl_path):
    records = []
    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return records

def normalize_endpoint(url):
    parsed = urlparse(url)
    path = parsed.path
    path = re.sub(r"/0x[a-fA-F0-9]{40}", "/:walletAddress", path)
    path = re.sub(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "/:uuid", path)
    path = re.sub(r"/\d+", "/:id", path)
    return parsed.scheme + "://" + parsed.netloc, path

def analyze_traffic(records):
    endpoints = {}
    for rec in records:
        req = rec.get("request", {})
        res = rec.get("response", {})
        url = req.get("url", "")
        method = req.get("method", "GET")
        if not url or method == "OPTIONS":
            continue
        base_url, endpoint_path = normalize_endpoint(url)
        key = f"{method} {endpoint_path}"
        if key not in endpoints:
            headers = req.get("headers", {})
            filtered_headers = {}
            for h_key, h_val in headers.items():
                lk = h_key.lower()
                if lk in ["authorization", "x-signature", "x-tele-init-data", "content-type", "accept"]:
                    filtered_headers[h_key] = h_val
            endpoints[key] = {
                "base_url": base_url,
                "method": method,
                "path": endpoint_path,
                "sample_url": url,
                "headers": filtered_headers,
                "sample_payload": req.get("payload"),
                "sample_status": res.get("status"),
                "count": 1
            }
        else:
            endpoints[key]["count"] += 1
    return endpoints

def generate_r1zax_api_client(endpoints, output_path):
    code_lines = [
        "const axios = require('axios');",
        "const { HttpsProxyAgent } = require('https-proxy-agent');",
        "const { SocksProxyAgent } = require('socks-proxy-agent');",
        "",
        "class ApiClient {",
        "  constructor(account, proxy = null) {",
        "    this.account = account;",
        "    this.proxy = proxy;",
        "    this.client = this.createClient();",
        "  }",
        "",
        "  createClient() {",
        "    const options = {",
        "      timeout: 30000,",
        "      headers: {",
        "        'User-Agent': this.account.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',",
        "        'Accept': 'application/json, text/plain, */*',",
        "        'Content-Type': 'application/json'",
        "      }",
        "    };",
        "    if (this.proxy) {",
        "      if (this.proxy.startsWith('socks')) {",
        "        options.httpsAgent = new SocksProxyAgent(this.proxy);",
        "        options.httpAgent = new SocksProxyAgent(this.proxy);",
        "      } else {",
        "        options.httpsAgent = new HttpsProxyAgent(this.proxy);",
        "        options.httpAgent = new HttpsProxyAgent(this.proxy);",
        "      }",
        "    }",
        "    return axios.create(options);",
        "  }",
        ""
    ]
    for key, data in endpoints.items():
        clean_key = re.sub(r"[^a-zA-Z0-9]", "_", key.lower()).strip("_")
        clean_key = re.sub(r"_+", "_", clean_key)
        method = data["method"].lower()
        path = data["path"]
        code_lines.append(f"  async {clean_key}(payload = null, customHeaders = {{}}) {{")
        code_lines.append(f"    const url = `{data['base_url']}{path}`;")
        code_lines.append(f"    const config = {{")
        code_lines.append(f"      method: '{method}',")
        code_lines.append(f"      url: url,")
        code_lines.append(f"      headers: {{ ...customHeaders }}")
        code_lines.append(f"    }};")
        code_lines.append(f"    if (payload && ['post', 'put', 'patch'].includes('{method}')) {{")
        code_lines.append(f"      config.data = payload;")
        code_lines.append(f"    }}")
        code_lines.append(f"    const response = await this.client(config);")
        code_lines.append(f"    return response.data;")
        code_lines.append(f"  }}")
        code_lines.append("")
    code_lines.append("}")
    code_lines.append("")
    code_lines.append("module.exports = ApiClient;")

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(code_lines))

def main():
    if len(sys.argv) < 2:
        print("Usage: python api_compiler.py <path_to_requests.jsonl>")
        sys.exit(1)
    jsonl_file = sys.argv[1]
    records = load_session(jsonl_file)
    endpoints = analyze_traffic(records)
    out_file = Path("generated_src") / "api-client.js"
    generate_r1zax_api_client(endpoints, out_file)
    print(f"[OK] Compiled {len(endpoints)} endpoint routes into {out_file}")

if __name__ == "__main__":
    main()
