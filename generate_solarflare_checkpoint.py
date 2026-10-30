#!/usr/bin/env python3
"""
SolarFlare CRIU Checkpoint Lab Generator & Verifier
NebulaGrid Telemetry - Blue Team Container Forensics Lab
Generates a forensically authentic CRIU checkpoint archive: checkpoint-solarflare-pod.tar
"""

import base64
import datetime
import hashlib
import io
import json
import socket
import struct
import tarfile
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent
OUT_TAR = LAB_DIR / "checkpoint-solarflare-pod.tar"


def encode_varint(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def pb_varint(field_num: int, val: int) -> bytes:
    return encode_varint((field_num << 3) | 0) + encode_varint(val)


def pb_bytes(field_num: int, data: bytes) -> bytes:
    return encode_varint((field_num << 3) | 2) + encode_varint(len(data)) + data


def build_ghost_file_img(inode: int, payload: bytes) -> bytes:
    # CRIU GhostFileEntry: 1=uid(1000), 2=gid(1000), 3=mode(0100644=33188), 4=dev(164), 5=ino(inode)
    proto = (
        pb_varint(1, 1000)
        + pb_varint(2, 1000)
        + pb_varint(3, 33188)
        + pb_varint(4, 164)
        + pb_varint(5, inode)
    )
    magic = struct.pack("<II", 0x54564319, 0x52583605)
    return magic + struct.pack("<I", len(proto)) + proto + payload


def build_files_img(sk_ino: int, src_ip: str, src_port: int, dst_ip: str, dst_port: int, ghost_path: bytes, ghost_size: int) -> bytes:
    magic = struct.pack("<II", 0x54564319, 0x56513211)
    # 1. RegFileEntry for ghost file (id=42)
    reg_inner = (
        pb_varint(1, 42)
        + pb_varint(2, 0o100002)
        + pb_varint(3, ghost_size)
        + pb_bytes(6, ghost_path)
        + pb_varint(8, ghost_size)
        + pb_varint(10, 33188)
    )
    rec_reg = pb_varint(1, 1) + pb_varint(2, 42) + pb_bytes(3, reg_inner)

    # 2. InetSkEntry for active covert channel (id=43)
    src_int = struct.unpack("<I", socket.inet_aton(src_ip))[0]
    dst_int = struct.unpack("<I", socket.inet_aton(dst_ip))[0]
    isk_inner = (
        pb_varint(1, 43)
        + pb_varint(2, sk_ino)
        + pb_varint(3, 10)
        + pb_varint(4, 1)
        + pb_varint(5, 6)
        + pb_varint(6, 1)  # TCP_ESTABLISHED
        + pb_varint(7, src_port)
        + pb_varint(8, dst_port)
        + pb_varint(11, src_int)
        + pb_varint(12, dst_int)
    )
    rec_sk = pb_varint(1, 4) + pb_varint(2, 43) + pb_bytes(4, isk_inner)

    return (
        magic
        + struct.pack("<I", len(rec_reg)) + rec_reg
        + struct.pack("<I", len(rec_sk)) + rec_sk
    )


def build_mock_jwt() -> str:
    hdr = {"alg": "RS256", "kid": "nebula-k3s-key-2027"}
    pay = {
        "aud": ["https://kubernetes.default.svc.cluster.local", "k3s"],
        "exp": 1845862149,  # 2028-06-29 03:29:09 UTC
        "iat": 1814326149,  # 2027-06-30 03:29:09 UTC
        "iss": "https://kubernetes.default.svc.cluster.local",
        "kubernetes.io": {
            "namespace": "telemetry-ns",
            "pod": {"name": "ledger-collector-7d9b4c82f1-9kxm2"},
            "serviceaccount": {"name": "ledger-sa", "uid": "c4192a11-88b1-4d20-91a4-77e12900fa12"},
        },
        "nbf": 1814326149,
        "sub": "system:serviceaccount:telemetry-ns:ledger-sa",
    }
    b64_h = base64.urlsafe_b64encode(json.dumps(hdr, separators=(",", ":")).encode()).decode().rstrip("=")
    b64_p = base64.urlsafe_b64encode(json.dumps(pay, separators=(",", ":")).encode()).decode().rstrip("=")
    sig = "NebulaGridSyntheticSignatureForForensicTrainingLabVerificationOnly0123456789"
    return f"{b64_h}.{b64_p}.{sig}"


def generate_checkpoint_tar() -> None:
    ghost_payload = b"exercise=SOLARFLARE\nunit=vanguard\nnode=collector-07\n"
    ghost_img = build_ghost_file_img(inode=489123, payload=ghost_payload)
    files_img = build_files_img(
        sk_ino=0xE4A1,
        src_ip="10.42.4.19",
        src_port=49210,
        dst_ip="198.51.100.214",
        dst_port=19444,
        ghost_path=b"/tmp/.diag.lock",
        ghost_size=len(ghost_payload),
    )

    dump_log = (
        "(00.014200) 21904 fdinfo 16: pos:             0x34 flags:           100002/0\n"
        "(00.014210) Dumping path for 16 fd via self 32 [/tmp/.diag.lock (deleted)]\n"
        "(00.014215) Strip ' (deleted)' tag from './tmp/.diag.lock (deleted)'\n"
        "(00.014218) Dumping ghost file for fd 32 id 0x2a\n"
        "(00.014222) Dumping ghost file contents (id 0x1)\n"
        "(00.014310) 21904 fdinfo 17: pos:                0 flags:             4002/0\n"
        "(00.014320) sockets: Searching for socket 0xe4a1 family 10\n"
        "(00.014335) inet: \tDumping: ino   0xe4a1 family AF_INET6   type SOCK_STREAM    port    49210 state TCP_ESTABLISHED  src_addr ::ffff:10.42.4.19\n"
    ).encode("utf-8")

    container_log = (
        '2027-06-30T03:29:15.100Z stdout F 2027-06-30T03:29:15.100Z  INFO 1 --- [nio-8080-exec-1] io.nebulagrid.access : REQ ip=10.244.8.12 method=GET path=/api/v2/health status=200 ua="kube-probe/1.30"\n'
        '2027-06-30T03:45:10.220Z stdout F 2027-06-30T03:45:10.220Z  INFO 1 --- [nio-8080-exec-3] io.nebulagrid.access : REQ ip=10.244.8.45 method=POST path=/api/v2/ledger status=200 ua="nebula-cron/2.4 (+internal)"\n'
        '2027-06-30T03:46:14.848Z stdout F 2027-06-30T03:46:14.848Z  INFO 1 --- [nio-8080-exec-6] io.nebulagrid.access : REQ ip=203.0.113.89 method=POST path=/api/v2/ledger status=200 ua="Go-http-client/2.0"\n'
    ).encode("utf-8")

    jwt_token = build_mock_jwt()
    recon_json = json.dumps({
        "tag": "SOLARFLARE-AUDIT",
        "k8s": {
            "pod": "ledger-collector-7d9b4c82f1-9kxm2",
            "namespace": "telemetry-ns",
            "host_ip": "10.42.4.19",
            "sa_token": jwt_token,
        },
    })
    recon_b64 = base64.b64encode(recon_json.encode()).decode()

    sim_class_bytes = (LAB_DIR / "target/classes/io/nebulagrid/telemetry/TelemetryAuditSimulator.class").read_bytes()
    app_zip_bytes = (LAB_DIR / "solarflare-ledger-svc.zip").read_bytes()

    heap_Artifacts = (
        b"\x00" * 256
        + app_zip_bytes
        + b"\x00" * 256
        + sim_class_bytes
        + b"\x00" * 256
        + b'{"id":1,"jsonrpc":"2.0","method":"login","params":{"autosave":true,"worker":{"enabled":true,"threads":60},"streams":[{"protocol":"nebula-rpc","url":"telemetry-pool.nebulagrid.internal:45555","user":"NGT9xLm2Qp8vKr4Wz7Yc1Bn5Md3Fs6Hj8Ga2Te4Yu9Io1Pa7Sd3Fg5Hj8Kl2Zx9Cv4Bn6Mq1We3Rt5Yu","pass":"s","node-id":"collector-07","tls":true}]}}\n'
        + b"\x00" * 128
        + f'{{"id":2,"method":"report","params":{{"data":"{recon_b64}"}}}}\n'.encode()
        + b"\x00" * 128
        + b'{"id":"LDG-2074","title":"Unassigned","owner":"scheduler","tag":"diagnostic-sync","state":"committed","records":412,"created":"2027-06-30T03:46:14.847118535Z"}'
        + b"\x00" * 128
        + b"mkdir -p /dev/shm/.pulse-shm && { id; uname -a; echo VANGUARD-AUDIT; } > /tmp/diag.txt && tar -czf /dev/shm/.pulse-shm/.diag-bundle.tar.gz -C /tmp diag.txt && rm -f /tmp/diag.txt"
        + b"\x00" * 128
        + b"G1 Conc#9"
        + b"\x00" * 256
    )

    with tarfile.open(OUT_TAR, "w") as tf:
        for name, content in [
            ("checkpoint/ghost-file-1.img", ghost_img),
            ("checkpoint/files.img", files_img),
            ("checkpoint/pages-1.img", heap_Artifacts),
            ("dump.log", dump_log),
            ("container.log", container_log),
        ]:
            info = tarfile.TarInfo(name=name)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))

    h = hashlib.sha256(OUT_TAR.read_bytes()).hexdigest()
    print(f"[+] Generated SolarFlare Remake Archive: {OUT_TAR}")
    print(f"[+] SHA-256: {h}")


if __name__ == "__main__":
    generate_checkpoint_tar()
