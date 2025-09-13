import random, time
import matplotlib.pyplot as plt
import numpy as np

class Device:
    def __init__(self, did, dtype, policy, pos):
        self.did = did
        self.dtype = dtype
        self.policy = policy.copy()
        self.trust = 1.0
        self.compromised = False
        self.pos = pos  # (x, y) for plotting

    def generate_telemetry(self):
        base = {"temp": random.uniform(15,40), "batt": random.uniform(30,100)}
        if self.compromised:
            base["comp"] = 1
            if random.random()<0.6: base['batt'] -= random.uniform(10,25)
            base["malware"] = random.choice(["c2chk","dns","none"])
        # Policy can block or redact
        for k,v in list(base.items()):
            if k in self.policy.get("block",[]):
                del base[k]
            if k in self.policy.get("redact",[]):
                base[k] = "***"
        return base

    def update_policy(self, newpol):
        self.policy.update(newpol)

    def receive_attack(self, kind="malware"):
        self.compromised = True
        self.trust -= random.uniform(0.3,0.8)
        self.trust = max(self.trust, 0.1)

    def cycle(self):
        t = self.generate_telemetry()
        if random.random()<0.03:
            self.receive_attack()
        return t

def swarm_simulation_visual(devices, cycles=22):
    events = []
    fig, ax = plt.subplots(figsize=(8,5))
    plt.ion()
    xs = np.array([d.pos[0] for d in devices])
    ys = np.array([d.pos[1] for d in devices])
    for cycle in range(1, cycles+1):
        alerts = []
        logs = []
        for d in devices:
            tel = d.cycle()
            if d.trust < 0.5:
                try:
                    alerts.append(f"{d.did}: LOW_TRUST ({tel.get('temp','?')})")
                except:
                    alerts.append(f"{d.did}: LOW_TRUST (policy block)")
            logs.append( (d, tel, d.trust, d.compromised) )
        # Policy update
        if random.random()<0.17:
            tgt = random.choice(devices)
            tgt.update_policy({"block":["temp"]})
            alerts.append(f"Policy update: {tgt.did} blocks temp field now.")

        ax.clear()
        trust = np.array([d.trust for d in devices])
        compromised = np.array([d.compromised for d in devices])
        colors = plt.cm.RdYlGn(trust*0.8 + 0.2)  # Green is healthy, red is low trust
        # Outlined circles if compromised, otherwise dots
        for i,d in enumerate(devices):
            marker = 'o'
            fillstyle = 'full' if not d.compromised else 'none'
            edgecolor = '#fd577a' if d.compromised else '#212222'
            ax.plot(d.pos[0], d.pos[1], marker, 
                    markerfacecolor=colors[i],
                    markeredgecolor=edgecolor,
                    markeredgewidth=2 if d.compromised else 1,
                    markersize=12)
            ax.text(d.pos[0], d.pos[1], d.did[-2:], fontsize=8, ha='center', va='center', color="#223" if d.trust>0.5 else "#fd577a")
        ax.set_title(f"IoT Swarm Security t={cycle} | Compromised:{sum(d.compromised for d in devices)} | Alerts: {len(alerts)}")
        ax.axis('off')
        if alerts:
            ax.text(0.5, 1.04, "\n".join(alerts[:4])[:120], transform=ax.transAxes, ha='center', va='bottom', fontsize=9, color='#fd577a')
        plt.pause(0.7)
    plt.ioff()
    plt.show()

def generate_swarm(n=48, seed=0):
    random.seed(seed)
    types = ["sensor","camera","lock","hvac","light"]
    positions = np.random.rand(n,2)
    return [
        Device(
            did=f"dev{i:03}",
            dtype=random.choice(types),
            policy={"block": [], "redact": ["batt"] if i%7==0 else []},
            pos=positions[i]
        ) for i in range(n)
    ]

if __name__ == "__main__":
    devices = generate_swarm(48)
    swarm_simulation_visual(devices, cycles=24)
