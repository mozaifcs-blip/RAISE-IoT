"""
block_e.py  --  Block E: statistics + attack-rate sweep (measured).  [v2: true-rate attacker]

Needs ONLY the broker running (port 11883). It launches/restarts the RAISE gateway itself
per trial, so each trial starts clean. For each policy and attack rate it runs several
independent trials, flooding at the TARGET rate (each attack in its own thread, so the rate
is real) while probing the victim, and reports mean +/- 95% CI. ~12 min.

Run from the star folder (where raise_gateway.py is).
"""
import subprocess, sys, time, socket, threading, csv, math, statistics

HOST, PORT = "localhost", 1883
USER, CORRECT, WRONG, CLIENT_ID = "sensor-01", "secret123", "WRONG-password", "sensor-01"
RATES   = [1, 2, 5, 10]
N_NAIVE, N_SOUND = 6, 3
WINDOW, BAN, PROBE_GAP = 20.0, 8, 0.5

def _remlen(n):
    out=b""
    while True:
        b=n%128; n//=128
        if n: b|=0x80
        out+=bytes([b])
        if not n: break
    return out

def mqtt_connect(cid,user,pw):
    s=lambda x:(len(x.encode()).to_bytes(2,"big")+x.encode())
    rem=s("MQTT")+bytes([4])+bytes([0xC2])+(60).to_bytes(2,"big")+s(cid)+s(user)+s(pw)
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

def connect_as(pw, timeout=2):
    try:
        s=socket.create_connection((HOST,PORT),timeout=timeout); s.settimeout(timeout)
        s.sendall(mqtt_connect(CLIENT_ID,USER,pw)); rc=connack_rc(s)
        try: s.close()
        except OSError: pass
        return rc
    except OSError:
        return None

def run_trial(mode, rate):
    gw=subprocess.Popen([sys.executable,"raise_gateway.py",mode,str(BAN)],
                        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    ready=False
    for _ in range(60):
        try:
            s=socket.create_connection((HOST,PORT),timeout=0.5); s.close(); ready=True; break
        except OSError: time.sleep(0.1)
    if not ready:
        gw.terminate(); return None, 0

    stop=threading.Event()
    nattacks=[0]; alock=threading.Lock()
    gap=1.0/rate
    def fire():
        connect_as(WRONG)
        with alock: nattacks[0]+=1
    def pacer():
        nxt=time.time()
        while not stop.is_set():
            threading.Thread(target=fire,daemon=True).start()   # each attack in its own thread -> true rate
            nxt+=gap
            d=nxt-time.time()
            if d>0: stop.wait(d)
    threading.Thread(target=pacer,daemon=True).start()

    ok=tot=0; t0=time.time()
    while time.time()-t0<WINDOW:
        rc=connect_as(CORRECT)
        tot+=1; ok+=1 if rc==0 else 0
        time.sleep(PROBE_GAP)
    stop.set()
    gw.terminate()
    try: gw.wait(timeout=5)
    except Exception: gw.kill()
    time.sleep(1.2)
    avail = ok/tot*100 if tot else 0.0
    eff = nattacks[0]/WINDOW
    return avail, eff

def ci95(vals):
    if len(vals)<2: return 0.0
    t={2:12.71,3:4.30,4:3.18,5:2.78,6:2.57,7:2.45,8:2.36,9:2.31,10:2.26}.get(len(vals),2.0)
    return t*statistics.stdev(vals)/math.sqrt(len(vals))

print("[block E v2] sweep starting (broker must be running). ~12 min.\n")
rows=[]
for mode,N in (("sound",N_SOUND),("naive",N_NAIVE)):
    for rate in RATES:
        vals=[]; effs=[]
        for i in range(N):
            a,e=run_trial(mode,rate)
            if a is not None: vals.append(a); effs.append(e)
            print(f"  {mode:5}  rate={rate:2}/s  trial {i+1}/{N}: avail={a:.1f}%  (true atk {e:.1f}/s)")
        m=statistics.mean(vals) if vals else 0.0; c=ci95(vals)
        em=statistics.mean(effs) if effs else 0.0
        rows.append((mode,rate,m,c,len(vals),em))
        print(f"  ==> {mode:5}  rate={rate:2}/s  mean={m:5.1f}%  +/-{c:4.1f}  (n={len(vals)}, true atk {em:.1f}/s)\n")

with open("E_rate_sweep.csv","w",newline="") as f:
    w=csv.writer(f); w.writerow(["mode","rate_per_s","availability_mean_pct","ci95","n","true_attack_rate"])
    for r in rows: w.writerow([r[0],r[1],f"{r[2]:.1f}",f"{r[3]:.1f}",r[4],f"{r[5]:.1f}"])

print("[block E v2] done. Summary:")
print(f"{'mode':6}{'rate':>6}{'avail%':>9}{'±95%CI':>9}{'n':>4}{'trueAtk/s':>11}")
for mode,rate,m,c,n,em in rows:
    print(f"{mode:6}{rate:>6}{m:>9.1f}{c:>9.1f}{n:>4}{em:>11.1f}")
print("\n[block E v2] wrote E_rate_sweep.csv")
