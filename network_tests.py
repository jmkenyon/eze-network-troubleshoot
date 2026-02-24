import socket
import ssl
import time
import json
from datetime import datetime
import os
import tempfile

PORT_TESTS = [
    ("beacon.taltrade.com", 80),
    ("beacon.taltrade.com", 443),
    ("beacon.taltrade.com", 1838),
]

PING_TESTS = [
    ("EU", "beacon.ezesoft.eu"),
    ("NY4", "nyfixtgate.taltrade.com"),
    ("NY4", "pingme.realtick.com"),
    ("CH1", "pingit.taltrade.com"),
    ("CH1", "beacon.taltrade.com"),
]

WHITELIST_DOMAINS = [
    "beacon.taltrade.com",
    "nyfixtgate.taltrade.com",
    "pingme.realtick.com",
    "pingit.taltrade.com",
    "beacon.ezesoft.eu",
]

CRL_DOMAIN = "crl.sectigo.com"
TLS_HOST = "traceblaster.realtick.com"

PATH = r"C:\EzeEMS"

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "unknown"


def run_network_checks():
    results = {
        "client_ip": get_local_ip(),
        "results": {
            "ports": [],
            "ping": [],
            "tls": {},
            "cert": {},
            "whitelist": [],
            "crl": {},
            "perms": {}
        },
    }

    # ---- Port tests ----
    for host, port in PORT_TESTS:
        start = time.time()
        try:
            with socket.create_connection((host, port), timeout=5):
                latency = int((time.time() - start) * 1000)
                results["results"]["ports"].append({
                    "host": host,
                    "port": port,
                    "status": "success",
                    "latency_ms": latency,
                })
        except Exception as e:
            results["results"]["ports"].append({
                "host": host,
                "port": port,
                "status": "fail",
                "error": str(e),
            })

    # ---- Ping (TCP reachability) ----
    for region, host in PING_TESTS:
        start = time.time()
        try:
            with socket.create_connection((host, 443), timeout=5):
                rtt = int((time.time() - start) * 1000)
                results["results"]["ping"].append({
                    "region": region,
                    "host": host,
                    "status": "success",
                    "rtt_ms": rtt,
                })
        except Exception as e:
            results["results"]["ping"].append({
                "region": region,
                "host": host,
                "status": "fail",
                "error": str(e),
            })

    # ---- TLS version (no cert validation) ----
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((TLS_HOST, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=TLS_HOST) as ssock:
                tls_version = ssock.version()

        results["results"]["tls"] = {
            "host": TLS_HOST,
            "version": tls_version,
            "status": "success" if tls_version in ("TLSv1.2", "TLSv1.3") else "fail",
        }
    except Exception as e:
        results["results"]["tls"] = {
            "host": TLS_HOST,
            "status": "fail",
            "error": str(e),
        }

    # ---- Certificate trust ----
    try:
        context = ssl.create_default_context()
        with socket.create_connection((TLS_HOST, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=TLS_HOST):
                pass
        results["results"]["cert"] = {"status": "trusted"}
    except Exception as e:
        results["results"]["cert"] = {"status": "untrusted", "error": str(e)}

    # ---- DNS checks ----
    for host in WHITELIST_DOMAINS:
        try:
            socket.gethostbyname(host)
            results["results"]["whitelist"].append({"host": host, "status": "reachable"})
        except Exception as e:
            results["results"]["whitelist"].append({"host": host, "status": "unreachable", "error": str(e)})

    try:
        socket.gethostbyname(CRL_DOMAIN)
        results["results"]["crl"] = {"host": CRL_DOMAIN, "status": "reachable"}
    except Exception as e:
        results["results"]["crl"] = {"host": CRL_DOMAIN, "status": "unreachable", "error": str(e)}
        
    
    # ---- Read and Write Permissions Check ----
    
    try:
        os.listdir(PATH)
        
        test_file_path = os.path.join(PATH, "perm_test.tmp")
        with open(test_file_path, "w") as f:
            f.write("Permission test")
        os.remove(test_file_path)
        
        results["results"]["perms"] = {"path": PATH, "status": "read/write"}
    
        
    except PermissionError as e:
        results["results"]["perms"] = {"path": PATH, "status": "no read/write", "error": str(e)}
    except FileNotFoundError as e:
        results["results"]["perms"] = {"path": PATH, "status": "path not found", "error": str(e)}
    except Exception as e:
        results["results"]["perms"] = {"path": PATH, "status": "error", "error": str(e)}
        

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"network_results_{timestamp}.json"

    with open(filename, "w") as f:
        json.dump(results, f, indent=2)

    print(f"Results saved to {filename}")
    
    
    


if __name__ == "__main__":
    results = run_network_checks()
    print(json.dumps(results, indent=2))