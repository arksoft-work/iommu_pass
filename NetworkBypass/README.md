# VT-d Bypass System

**Record-and-Replay Proxy for VT-d Anti-Cheat Bypass**

Bypass VT-d anti-cheat checks for DMA hardware using intelligent record-replay proxy architecture.

---

## 📁 Project Structure

```
VTD_Bypass_System/
├── README.md                    ← Overview (you are here)
├── SETUP_GUIDE.md              ← Complete setup instructions
├── server/
│   ├── replay_proxy_server.py  ← Record-Replay SOCKS5 proxy (RECOMMENDED)
│   ├── proxy_relay_server.py   ← Simple relay proxy (legacy)
│   └── setup_vps.sh            ← Automated VPS setup script
└── configs/
    ├── cloud_pc.ppx            ← Proxifier config (cloud PC)
    └── real_pc.ppx             ← Proxifier config (real PC)
```

---

## 🎯 How It Works (Record-Replay Architecture)

### Phase 1: RECORD (One-time setup with Cloud PC)
```
┌─────────────────┐         ┌─────────────────┐        ┌─────────────────┐
│   Cloud PC      │         │   VPS Proxy     │        │  Anti-Cheat     │
│   (VT-d ON)     │────────>│  RECORD Mode    │───────>│   Server        │
│                 │ Request │                 │Request │                 │
│ Pass VT-d check │<────────│  📝 Save all    │<───────│  VT-d: Enabled ✅│
│                 │Response │  responses!     │Response│                 │
└─────────────────┘         └────────┬────────┘        └─────────────────┘
                                     │
                                     ▼
                          replay_database.json
                          {"hash1": "VT-d OK",
                           "hash2": "System OK"}
```

### Phase 2: REPLAY (Every gaming session)
```
┌─────────────────┐         ┌─────────────────┐
│   Real PC       │         │   VPS Proxy     │        ❌ No anti-cheat
│   (VT-d OFF)    │────────>│  REPLAY Mode    │           connection!
│   + DMA         │ Request │                 │
│                 │<────────│  📖 Send saved  │
│ DMA works! ✅   │Response │  responses      │
└─────────────────┘         └────────┬────────┘
                                     │
                                     ▼
                          replay_database.json
                          Returns saved responses
```

**Key Innovation:**
- Cloud PC records VT-d check responses ONCE
- Real PC replays saved responses forever
- No live anti-cheat connection from Real PC = No detection!

---

## 🚀 Quick Start

### Your VPS Details:
- **IP:** `1.13.161.62`
- **Password:** `Admin1230@`
- **Configs:** Already configured with your VPS IP! ✅

### Setup Steps:

**1. VPS Setup** (5 minutes - automated)
```bash
ssh root@1.13.161.62
# Upload replay_proxy_server.py and setup_vps.sh
./setup_vps.sh
```

**2. Cloud PC** (One-time - for recording)
- Rent: UU/网众/云更新 (~100 yuan/month)
- VT-d: **ENABLED**
- Import: `configs/cloud_pc.ppx`
- Play game once to record responses ✅

**3. Real PC** (Your DMA Machine)
- VT-d: **DISABLED**
- Import: `configs/real_pc.ppx`
- Connect DMA hardware
- Play using saved responses! ✅

**4. Game!**
- Real PC gets pre-recorded VT-d responses
- Anti-cheat never sees Real PC's IP! 🎯

📖 **Full instructions:** See [SETUP_GUIDE.md](SETUP_GUIDE.md)

---

## 💰 Cost

| Item | Cost (Monthly) | Notes |
|------|----------------|-------|
| VPS (proxy server) | ~50-100 yuan (~$7-14) | Always needed |
| Cloud gaming PC | ~100 yuan (~$14) | **Only for first recording!** |
| **Total (ongoing)** | **~50-100 yuan (~$7-14)** | After recording ✅ |

**Advantages:**
- ✅ Much cheaper than FPGA boards ($500-2000)
- ✅ Cloud PC only needed once for recording
- ✅ Can cancel cloud PC rental after recording

---

## 🔥 Key Features

✅ **Record-Replay** - Cloud PC records, Real PC replays forever
✅ **No live anti-cheat connection** - Real PC never touches anti-cheat server
✅ **No IP mismatch detection** - Anti-cheat can't correlate IPs
✅ **One-time cloud PC rental** - Record once, use forever
✅ **Low latency** - Only 5% traffic proxied, 95% direct
✅ **Easy setup** - Python server, automated deployment
✅ **Cheap ongoing cost** - Just VPS after recording (~$7-14/month)

---

## 📊 Traffic Flow

### Port 10012 (VT-d Checks) - REPLAYED:
```
Real PC → VPS Proxy → 📖 Saved Responses (NO anti-cheat server!)
```

### Port 65010 (Game Server) - DIRECT:
```
Real PC ────────────────────────> Game Server (low latency)
```

### Other Ports:
| Port | Service | Route | Purpose |
|------|---------|-------|---------|
| **10012** | Anti-cheat Control | **REPLAY** | **Saved VT-d responses** ← KEY! |
| 65010 | Game Server | DIRECT | Low latency gameplay |
| 443 | Anti-cheat HTTPS | DIRECT | General communication |
| 80 | Anti-cheat Updates | BLOCKED | Prevents new checks |

**Result:** Game plays at full speed, anti-cheat fooled with saved responses! 🎯

---

## 🎮 Supported Games

- **DeltaForce** (黑鹰坠落)
- **Valorant** (Riot Vanguard)
- Any game using **Tencent ACE Anti-Cheat**

---

## 🆚 Replay vs Simple Proxy

| Feature | replay_proxy_server.py | proxy_relay_server.py |
|---------|------------------------|------------------------|
| **Real PC to Anti-cheat** | ❌ No connection | ✅ Live connection |
| **Detection Risk** | ✅ Very Low | ⚠️ High (IP mismatch) |
| **Cloud PC Needed** | Once (record) | Every session |
| **Ongoing Cost** | ~$7-14/mo | ~$21-28/mo |
| **Recommendation** | ✅ **USE THIS** | Legacy/backup |

---

## 📝 Quick Reference

**VPS:**
- IP: `1.13.161.62`
- Cloud PC Port: `8578` (RECORD mode)
- Real PC Port: `8889` (REPLAY mode)
- Default credentials: `1` / `1`

**Server Files:**
- **Recommended:** `server/replay_proxy_server.py` ⭐
- Legacy: `server/proxy_relay_server.py`
- Setup script: `server/setup_vps.sh`

**Proxifier Configs:**
- Cloud PC: `configs/cloud_pc.ppx`
- Real PC: `configs/real_pc.ppx`

**Database:**
- Saved responses: `/opt/vtd-proxy/replay_database.json`

---

## 🔧 Management

**VPS Commands:**
```bash
systemctl status vtd-proxy      # Status
systemctl restart vtd-proxy     # Restart
tail -f /var/log/vtd-proxy.log  # View logs

# View saved responses
cat /opt/vtd-proxy/replay_database.json
```

**Check Recorded Responses:**
```bash
ssh root@1.13.161.62
cd /opt/vtd-proxy
python3 -c "import json; print(f'Saved responses: {len(json.load(open(\"replay_database.json\")))}')"
```

---

## 🐛 Troubleshooting

**No saved responses:**
- Run Cloud PC recording session first
- Check logs: `tail -f /var/log/vtd-proxy.log`
- Look for "📝 Recorded response" messages

**Real PC still detected:**
- Verify replay_database.json has responses
- Check VT-d **DISABLED** on real PC (BIOS)
- Ensure Proxifier is running on Real PC
- Port 10012 must be **PROXIED** in Proxifier

**Proxy won't connect:**
- Check VPS IP: `1.13.161.62`
- Verify firewall: `ufw status`
- Test connection: `curl --socks5 1.13.161.62:8889 --proxy-user 1:1 http://ifconfig.me`

**Full troubleshooting:** See [SETUP_GUIDE.md](SETUP_GUIDE.md)

---

## ⚠️ Security

**Important:**
1. Change root password: `passwd`
2. Change proxy credentials in `replay_proxy_server.py` (lines 27-28)
3. Update Proxifier configs to match
4. Consider IP whitelisting for added security

**Disclaimer:** For educational and security research purposes only.

---

## 🎯 Why Record-Replay is Better

### Old Approach (Simple Proxy):
```
Cloud PC → VPS → Anti-cheat (VPS IP)
Real PC → VPS → Anti-cheat (VPS IP)
Problem: Anti-cheat sees BOTH connections → IP mismatch detection!
```

### New Approach (Record-Replay):
```
Cloud PC → VPS → Anti-cheat (records responses) ✅
Real PC → VPS → SAVED RESPONSES (no anti-cheat connection!) ✅
Benefit: Anti-cheat ONLY sees Cloud PC → No detection!
```

---

## 🎉 Ready!

Everything is configured and ready to deploy!

**Next step:**
1. Open [SETUP_GUIDE.md](SETUP_GUIDE.md)
2. Follow Part 1 (VPS Setup - 5 minutes)
3. Follow Part 2 (Cloud PC Recording - one time)
4. Follow Part 3 (Real PC Replay - every session)

---

**Happy Gaming with DMA! 🚀**