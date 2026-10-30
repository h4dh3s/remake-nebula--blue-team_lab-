#!/usr/bin/env python3
"""
Standalone Solver & Verification Script for the Remake Lab: SolarFlare
Verifies all 10 forensic tasks directly from checkpoint-solarflare-pod.tar
"""

import base64
import datetime
import json
import re
import socket
import struct
import tarfile
from pathlib import Path

TAR_PATH = Path(__file__).resolve().parent / "checkpoint-solarflare-pod.tar"


def read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val, shift = 0, 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def main() -> None:
    with tarfile.open(TAR_PATH, "r") as tf:
        files_img = tf.extractfile("checkpoint/files.img").read()
        ghost_img = tf.extractfile("checkpoint/ghost-file-1.img").read()
        pages_img = tf.extractfile("checkpoint/pages-1.img").read()
        dump_log = tf.extractfile("dump.log").read().decode("utf-8")
        container_log = tf.extractfile("container.log").read().decode("utf-8")

    # Task 1: Covert Channel IP:Port from files.img (ino 0xe4a1 = 58529 -> a1 c9 03)
    ino_pos = files_img.find(b"\x10\xa1\xc9\x03")
    pos = ino_pos
    sk: dict[int, list[int]] = {}
    while pos < len(files_img):
        tw, pos = read_varint(files_img, pos)
        fn, wt = tw >> 3, tw & 7
        if wt == 0:
            v, pos = read_varint(files_img, pos)
            sk.setdefault(fn, []).append(v)
        else:
            break
    dst_ip = socket.inet_ntoa(struct.pack("<I", sk[12][-1]))
    dst_port = sk[8][0]

    # Task 2 & Task 3: Ghost File Path & Inode
    ghost_path_m = re.search(r"\[([^\]]+) \(deleted\)\]", dump_log)
    hdr_sz = struct.unpack("<I", ghost_img[8:12])[0]
    g_proto = ghost_img[12 : 12 + hdr_sz]
    g_pos, ghost_ino = 0, 0
    while g_pos < len(g_proto):
        tw, g_pos = read_varint(g_proto, g_pos)
        fn, wt = tw >> 3, tw & 7
        if wt == 0:
            v, g_pos = read_varint(g_proto, g_pos)
            if fn == 5:
                ghost_ino = v

    # Task 4 & Task 5: Remote Endpoint URL & Credentials from login packet
    pages_str = pages_img.decode("latin1")
    login_m = re.search(r'"method":"login","params":(\{[^\n]+\})', pages_str)
    login_str = login_m.group(1)
    url_m = re.search(r'"url":"([^"]+)"', login_str)
    user_m = re.search(r'"user":"([^"]+)"', login_str)
    pass_m = re.search(r'"pass":"([^"]+)"', login_str)

    # Task 6: Initial Access IP
    reqs = re.findall(r'REQ ip=([\d.]+) method=POST path=/api/v2/ledger status=200 ua="([^"]+)"', container_log)
    ext_req = [r for r in reqs if not r[0].startswith("10.")][0]

    # Task 7: Trusted Workflow Record ID & Title
    ldg_m = re.search(r'\{"id":"(LDG-\d+)","title":"([^"]+)"', pages_str)

    # Task 8: Service Account JWT Expiry
    rep_m = re.search(r'"method":"report","params":\{"data":"([A-Za-z0-9+/=]+)"\}', pages_str)
    recon = json.loads(base64.b64decode(rep_m.group(1)).decode("utf-8"))
    jwt_pay_b64 = recon["k8s"]["sa_token"].split(".")[1]
    jwt_pay = json.loads(base64.urlsafe_b64decode(jwt_pay_b64 + "===").decode("utf-8"))
    exp_utc = datetime.datetime.fromtimestamp(jwt_pay["exp"], tz=datetime.timezone.utc)

    # Task 9 & Task 10: Thread Name & Archive Path
    th_m = re.search(r"G1 Conc#\d+", pages_str)
    ar_m = re.search(r"/dev/shm/[^\s]+\.tar\.gz", pages_str)

    print("=" * 72)
    print("SOLARFLARE LAB REMAKE - VERIFICATION OUTPUT")
    print("=" * 72)
    print(f"Task 1  (Covert Channel IP:Port) : {dst_ip}:{dst_port}")
    print(f"Task 2  (Unlinked Ghost File)    : {ghost_path_m.group(1)}")
    print(f"Task 3  (Ghost File Inode)       : {ghost_ino}")
    print(f"Task 4  (Remote Endpoint URL)    : {url_m.group(1)}")
    print(f"Task 5  (Endpoint Credentials)   : {user_m.group(1)}:{pass_m.group(1)}")
    print(f"Task 6  (Initial Compromise IP)  : {ext_req[0]} (UA: {ext_req[1]})")
    print(f"Task 7  (Workflow ID & Title)    : {ldg_m.group(1)}, {ldg_m.group(2)}")
    print(f"Task 8  (SA Token Expiry UTC)    : {exp_utc.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Task 9  (Masqueraded Thread)     : {th_m.group(0)}")
    print(f"Task 10 (Staging Archive Path)   : {ar_m.group(0)}")
    print("=" * 72)


if __name__ == "__main__":
    main()
