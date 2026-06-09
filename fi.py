#!/usr/bin/env python3

import pyshark
import json
import requests
import urllib3
import base64
from datetime import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────
INTERFACE = "ens4"
OUTPUT_FILE = "devices.json"

ISE_HOST = "https://10.130.0.6:9060"
ERS_USER = "ers-api"
ERS_PASS = "Axians2003*"

ISE_PUSH_THRESHOLD = 25

# ─────────────────────────────────────────────
# SIGNATURES
# ─────────────────────────────────────────────
MDNS_SIGNATURES = {
    "_hl7":     "HL7-Service",
    "_dicom":   "DICOM-Service",
    "hospital": "Hospital-Network",
    "patient":  "Patient-Data",
    "clinical": "Clinical-System",
}

PAYLOAD_SIGNATURES = {
    "MSH|":              "HL7-Message",
    "StudyDate":         "DICOM-Study",
    "PatientID":         "DICOM-Patient",
    "application/dicom": "DICOM-HTTP",
}

MEDICAL_PORTS = {
    "2575":  "HL7",
    "104":   "DICOM",
    "11112": "DICOM-TLS",
}

# ─────────────────────────────────────────────
# SCORING
#
# mDNS     = 25
# Port     = 35
# Payload  = 40
#
# Total = 100
#
# LOGIC:
#   mDNS only        → TRIGGER-SCAN
#   Port only        → TRIGGER-SCAN
#   Payload only     → TRIGGER-SCAN
#   mDNS + Port      → TRIGGER-SCAN
#   Payload + any    → FULL-ACCESS
# ─────────────────────────────────────────────
MDNS_SCORE = 25
PORT_SCORE = 35
PAYLOAD_SCORE = 40

def calc_score(device):

    score = 0

    if device["mdns_hits"]:
        score += MDNS_SCORE

    if device["port_hits"]:
        score += PORT_SCORE

    if device["payload_hits"]:
        score += PAYLOAD_SCORE

    return min(score, 100)

def score_to_confidence(score):

    if score >= 65:
        return "HIGH"

    if score >= 25:
        return "MEDIUM"

    return "LOW"

def score_to_profile(device):

    has_mdns = len(device["mdns_hits"]) > 0
    has_port = len(device["port_hits"]) > 0
    has_payload = len(device["payload_hits"]) > 0

    # FULL ACCESS ONLY if payload exists
    if has_payload and (has_mdns or has_port):
        return "IOMT-FULL-ACCESS"

    # Everything else suspicious
    if has_mdns or has_port or has_payload:
        return "IOMT-TRIGGER-SCAN"

    return "UNKNOWN-QUARANTINE"

# ─────────────────────────────────────────────
# PROTOCOLS
# ─────────────────────────────────────────────
def get_iomt_protocols(device):

    protocols = []

    all_hits = (
        device["mdns_hits"] +
        device["port_hits"] +
        device["payload_hits"]
    )

    if any("DICOM" in h for h in all_hits):
        protocols.append("DICOM")

    if any("HL7" in h for h in all_hits):
        protocols.append("HL7")

    return ",".join(protocols) if protocols else "UNKNOWN"

# ─────────────────────────────────────────────
# DEVICE TYPE
# ─────────────────────────────────────────────
def get_iomt_type(device):

    protocols = get_iomt_protocols(device)

    if protocols == "DICOM,HL7":
        return "Medical-Imaging"

    if protocols == "DICOM":
        return "DICOM-Device"

    if protocols == "HL7":
        return "Clinical-System"

    return "UNKNOWN"

# ─────────────────────────────────────────────
# STORAGE
# ─────────────────────────────────────────────
devices = {}
pkt_count = 0

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def log(tag, msg):

    print(
        f"[{datetime.now().strftime('%H:%M:%S')}] "
        f"[{tag}] {msg}",
        flush=True
    )

def get_device(mac):

    if mac not in devices:

        devices[mac] = {
            "mac": mac,
            "ip": None,
            "mdns_hits": [],
            "port_hits": [],
            "payload_hits": [],
            "profile": "UNKNOWN-QUARANTINE",
            "iomt_type": "UNKNOWN",
            "protocols": "UNKNOWN",
            "confidence": "LOW",
            "score": 0,
            "ise_pushed": False,
            "first_seen": now(),
            "last_seen": now(),
        }

    return devices[mac]

# ─────────────────────────────────────────────
# PUSH TO ISE
# ─────────────────────────────────────────────
def push_to_ise(device):

    mac = device["mac"]

    payload = {
        "ERSEndPoint": {
            "mac": mac,

            "description":
                f"IoMT Profiler | "
                f"{device['iomt_type']} | "
                f"score={device['score']}%",

            "staticProfileAssignment": False,

            "customAttributes": {
                "customAttributes": {
                    "IoMT_Profile": device["profile"],
                    "IoMT_Type": device["iomt_type"],
                    "IoMT_Confidence": device["confidence"],
                    "IoMT_Score": str(device["score"]),
                    "IoMT_Protocols": device["protocols"],
                    "Asset-Type": "IoMT"
                }
            }
        }
    }

    url_base = f"{ISE_HOST}/ers/config/endpoint"

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": "Basic " + base64.b64encode(
            f"{ERS_USER}:{ERS_PASS}".encode()
        ).decode()
    }

    try:

        search = requests.get(
            f"{url_base}?filter=mac.EQ.{mac}",
            headers=headers,
            verify=False,
            timeout=5
        )

        exists = (
            search.ok and
            search.json()
            .get("SearchResult", {})
            .get("total", 0) > 0
        )

        if exists:

            eid = (
                search.json()["SearchResult"]
                ["resources"][0]["id"]
            )

            r = requests.put(
                f"{url_base}/{eid}",
                json=payload,
                headers=headers,
                verify=False,
                timeout=5
            )

            action = "UPDATE"

        else:

            r = requests.post(
                url_base,
                json=payload,
                headers=headers,
                verify=False,
                timeout=5
            )

            action = "CREATE"

        if r.status_code in (200, 201):

            log(
                "ISE-OK",
                f"{action} {mac} → "
                f"{device['profile']} / "
                f"{device['iomt_type']} / "
                f"{device['confidence']} / "
                f"{device['score']}%"
            )

            device["ise_pushed"] = True

        else:

            log(
                "ISE-ERR",
                f"{r.status_code} {r.text[:200]}"
            )

    except Exception as e:
        log("ISE-ERR", str(e))

# ─────────────────────────────────────────────
# UPDATE DEVICE
# ─────────────────────────────────────────────
def update_device(mac):

    d = devices[mac]

    d["last_seen"] = now()

    prev_profile = d["profile"]
    prev_confidence = d["confidence"]
    prev_score = d["score"]

    d["score"] = calc_score(d)
    d["profile"] = score_to_profile(d)
    d["confidence"] = score_to_confidence(d["score"])
    d["protocols"] = get_iomt_protocols(d)
    d["iomt_type"] = get_iomt_type(d)

    filled = d["score"] // 10

    bar = (
        "█" * filled +
        "░" * (10 - filled)
    )

    print(f"""
┌──────────────────────────────────────────────┐
  MAC        : {d['mac']}
  IP         : {d['ip'] or 'N/A'}
  Profile    : {d['profile']}
  Type       : {d['iomt_type']}
  Protocols  : {d['protocols']}
  Score      : [{bar}] {d['score']}%
  Confidence : {d['confidence']}

  ── Evidence ───────────────────────────────

  mDNS hits  : {d['mdns_hits'] or 'none'}
  Port hits  : {d['port_hits'] or 'none'}
  Payload    : {d['payload_hits'] or 'none'}

  LastSeen   : {d['last_seen']}
└──────────────────────────────────────────────┘
""", flush=True)

    with open(OUTPUT_FILE, "w") as f:
        json.dump(devices, f, indent=2)

    profile_changed = (
        d["profile"] != prev_profile or
        d["confidence"] != prev_confidence or
        d["score"] != prev_score
    )

    if (
        d["score"] >= ISE_PUSH_THRESHOLD and
        (
            not d["ise_pushed"] or
            profile_changed
        )
    ):
        push_to_ise(d)

# ─────────────────────────────────────────────
# ADD HIT
# ─────────────────────────────────────────────
def add_hit(mac, ip, tag, value):

    d = get_device(mac)

    if ip:
        d["ip"] = ip

    if tag == "PORT":
        bucket = d["port_hits"]

    elif tag == "MDNS-HIT":
        bucket = d["mdns_hits"]

    else:
        bucket = d["payload_hits"]

    if value not in bucket:

        bucket.append(value)

        log(tag, f"{mac} → {value}")

        update_device(mac)

# ─────────────────────────────────────────────
# PACKET HANDLERS
# ─────────────────────────────────────────────
def handle_arp(pkt):

    try:

        mac = pkt.arp.src_hw_mac
        ip = pkt.arp.src_proto_ipv4

        d = get_device(mac)

        if d["ip"] != ip:

            d["ip"] = ip
            d["last_seen"] = now()

            log("ARP", f"{mac} → {ip}")

    except Exception as e:
        log("ARP-ERR", str(e))

def handle_mdns(pkt):

    try:

        mac = pkt.eth.src

        ip = (
            pkt.ip.src
            if hasattr(pkt, 'ip')
            else None
        )

        raw = ""

        if hasattr(pkt, 'mdns'):
            raw = str(pkt.mdns).lower()

        elif hasattr(pkt, 'dns'):
            raw = str(pkt.dns).lower()

        if not raw:
            return

        for kw, label in MDNS_SIGNATURES.items():

            if kw in raw:

                add_hit(
                    mac,
                    ip,
                    "MDNS-HIT",
                    label
                )

    except Exception as e:
        log("MDNS-ERR", str(e))

def collect_payload(pkt):

    payloads = []

    try:

        if hasattr(pkt, 'tcp'):

            if hasattr(pkt.tcp, 'payload'):

                raw = pkt.tcp.payload.replace(':', '')

                try:

                    decoded = bytes.fromhex(raw).decode(
                        'utf-8',
                        errors='ignore'
                    )

                    if decoded.strip():
                        payloads.append(decoded)

                except:
                    pass

        if hasattr(pkt, 'data'):

            if hasattr(pkt.data, 'data'):

                raw = pkt.data.data.replace(':', '')

                try:

                    decoded = bytes.fromhex(raw).decode(
                        'utf-8',
                        errors='ignore'
                    )

                    if decoded.strip():
                        payloads.append(decoded)

                except:
                    pass

    except Exception as e:
        log("PAYLOAD-ERR", str(e))

    return " ".join(payloads)

def handle_tcp(pkt):

    try:

        mac = pkt.eth.src

        ip = (
            pkt.ip.src
            if hasattr(pkt, 'ip')
            else None
        )

        src_port = str(pkt.tcp.srcport)
        dst_port = str(pkt.tcp.dstport)

        ports_to_check = [src_port, dst_port]

        for port in ports_to_check:

            if port in MEDICAL_PORTS:

                add_hit(
                    mac,
                    ip,
                    "PORT",
                    f"{MEDICAL_PORTS[port]}:{port}"
                )

        payload = collect_payload(pkt)

        if payload:

            pl = payload.lower()

            for kw, label in PAYLOAD_SIGNATURES.items():

                if kw.lower() in pl:

                    add_hit(
                        mac,
                        ip,
                        "PAYLOAD",
                        label
                    )

    except Exception as e:
        log("TCP-ERR", str(e))

# ─────────────────────────────────────────────
# PROCESS
# ─────────────────────────────────────────────
def process(pkt):

    global pkt_count

    pkt_count += 1

    if pkt_count % 100 == 0:

        log(
            "ALIVE",
            f"{pkt_count} pkts | "
            f"{len(devices)} devices"
        )

    try:

        layers = [
            l.layer_name
            for l in pkt.layers
        ]

        if 'arp' in layers:
            handle_arp(pkt)

        elif 'tcp' in layers:
            handle_tcp(pkt)

        elif (
            ('mdns' in layers or 'dns' in layers)
            and 'udp' in layers
        ):
            handle_mdns(pkt)

    except Exception as e:
        log("ERR", str(e))

# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
def main():

    print(f"""
╔══════════════════════════════════════════════╗
║ IoMT DPI + mDNS Profiler → Cisco ISE ERS    ║
║ Interface : {INTERFACE:<32}║
║ ISE Host  : 10.130.0.6                      ║
║ Push @    : {ISE_PUSH_THRESHOLD}% score                     ║
╚══════════════════════════════════════════════╝
""")

    cap = pyshark.LiveCapture(
        interface=INTERFACE,
        bpf_filter='arp or tcp or (udp port 5353)'
    )

    log("START", f"Capturing on {INTERFACE}...")

    try:

        for pkt in cap.sniff_continuously():
            process(pkt)

    except KeyboardInterrupt:

        print(
            f"\nDone. "
            f"Packets: {pkt_count} | "
            f"Devices: {len(devices)}"
        )

    except Exception as e:
        log("CRASH", str(e))

    finally:

        try:
            cap.close()

        except:
            pass

if __name__ == "__main__":
    main()
