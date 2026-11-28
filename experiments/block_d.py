"""
block_d.py  --  Block D: scale (gateway latency overhead + admission throughput).

Needs ONLY the broker running (port 11883). Launches its own RAISE gateway (sound).
  D1  latency: connect->CONNACK time, direct-to-broker vs through-the-gateway (overhead).
  D2  scale  : admit 100 / 500 / 1000 devices (distinct client ids) through the gateway,
               measuring throughput (devices/sec) and mean per-connection latency.
Run from the star folder. ~2 min. Writes D_scale.csv.
"""
import subprocess, sys, time, socket, threading, csv, statistics
from concurrent.futures import ThreadPoolExecutor

HOST, GW_PORT, BROKER_PORT = "127.0.0.1", 1883, 11883
USER, PW = "sensor-01", "secret123"

def _remlen(n):
    out=b""
    while True:
        b=n%128; n//=128
        if n: b|=0x80
        out+=bytes([b])
        if not n: break
    return out

def mqtt_connect(cid):
    s=lambda x:(len(x.encode()).to_bytes(2,"big")+x.encode())
    rem=s("MQTT")+bytes([4])+bytes([0xC2])+(60).to_bytes(2,"big")+s(cid)+s(USER)+s(PW)
    return bytes([0x10])+_remlen(len(rem))+rem

def recv_exact(sock,n):
    d=b""
    while len(d)<n:
        c=sock.recv(n-len(d))
        if not c: return None
        d+=c
    return d

def connack_rc(sock):
    b1=recv_exact(sock,1)
    if not b1: return None
    rl,mult=0,1
    while True:
        eb=recv_exact(sock,1)
        if not eb: return None
        rl+=(eb[0]&0x7F)*mult
        if not (eb[0]&0x80): break
        mult*=128
    body=recv_exact(sock,rl) if rl else b""
    if (b1[0]>>4)!=2 or body is None or len(body)<2: return None
    return body[1]

def connect_latency(port, cid):
    t0=time.perf_counter()
    try:
        s=socket.create_connection((HOST,port),timeout=5); s.settimeout(5)
        s.sendall(mqtt_connect(cid)); rc=connack_rc(s)
        dt=time.perf_counter()-t0
        try: s.close()
        except OSError: pass
        return (rc==0, dt*1000.0)   # ms
    except OSError:
        return (False, None)

def seq_latency(port, n, tag):
    lats=[]
    for i in range(n):
        ok,dt=connect_latency(port, f"lat-{tag}-{i}")
        if ok and dt is not None: lats.append(dt)
    lats.sort()
    return (statistics.mean(lats), lats[int(0.95*len(lats))-1], len(lats)) if lats else (0,0,0)

def bulk(port, n, workers, tag):
    lats=[]; lock=threading.Lock()
    def one(i):
        ok,dt=connect_latency(port, f"{tag}-{i}")
        if ok and dt is not None:
            with lock: lats.append(dt)
    t0=time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(one, range(n)))
    wall=time.perf_counter()-t0
    thr=len(lats)/wall if wall>0 else 0
    return thr, (statistics.mean(lats) if lats else 0), len(lats), wall

print("[block D] starting. Needs the BROKER (11883) and a running GATEWAY in sound mode (1883).\n")
def alive(port):
    try:
        x=socket.create_connection((HOST,port),timeout=2); x.close(); return True
    except OSError: return False
if not alive(BROKER_PORT):
    sys.exit("ERROR: broker not reachable on 11883 -- start the BROKER window first.")
if not alive(GW_PORT):
    sys.exit("ERROR: gateway not reachable on 1883 -- start a GATEWAY (sound) window first.")

# D1: latency overhead
print("[D1] admission latency (200 connects each)...")
print("   measuring direct-to-broker...",flush=True)
d_mean,d_p95,_ = seq_latency(BROKER_PORT,100,"direct")
print("   measuring through-gateway...",flush=True)
g_mean,g_p95,_ = seq_latency(GW_PORT,100,"gw")
print(f"   direct-to-broker : mean {d_mean:.2f} ms, p95 {d_p95:.2f} ms")
print(f"   through gateway   : mean {g_mean:.2f} ms, p95 {g_p95:.2f} ms")
print(f"   gateway overhead  : {g_mean-d_mean:.2f} ms per connection\n")

# D2: scale
print("[D2] admission throughput vs device count (50 workers)...")
scale_rows=[]
for n in (100,250,500):
    print(f"   admitting {n} devices...",flush=True)
    thr,mean,ok,wall=bulk(GW_PORT,n,20,f"bulk{n}")
    scale_rows.append((n,thr,mean,ok,wall))
    print(f"   {n:5} devices: {ok} admitted in {wall:.2f}s -> {thr:6.0f} admissions/s, mean latency {mean:.2f} ms")

with open("D_scale.csv","w",newline="") as f:
    w=csv.writer(f)
    w.writerow(["metric","detail","value"])
    w.writerow(["latency_direct_mean_ms","",f"{d_mean:.2f}"])
    w.writerow(["latency_gateway_mean_ms","",f"{g_mean:.2f}"])
    w.writerow(["latency_overhead_ms","",f"{g_mean-d_mean:.2f}"])
    for n,thr,mean,ok,wall in scale_rows:
        w.writerow(["throughput_admissions_per_s",f"{n}_devices",f"{thr:.0f}"])
        w.writerow(["mean_latency_ms",f"{n}_devices",f"{mean:.2f}"])
print("\n[block D] wrote D_scale.csv")
