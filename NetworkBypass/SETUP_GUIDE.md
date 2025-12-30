# VT-d Bypass System - Complete Setup Guide

**Record-and-Replay Architecture**

**Your VPS Details:**
- IP: `1.13.161.62`
- Password: `Admin1230@`
- Configs ready: VPS IP already configured!

---

## 📋 Overview

This system uses an intelligent **record-replay** architecture to bypass VT-d checks:

```
Phase 1 (RECORD - One time):
Cloud PC (VT-d ON) → VPS → Anti-cheat → 📝 Save responses

Phase 2 (REPLAY - Every session):
Real PC (VT-d OFF) → VPS → 📖 Replay saved responses
                             ❌ No anti-cheat connection!
```

**Cost:**
- Setup: ~200 yuan/month (VPS + Cloud PC)
- Ongoing: ~50-100 yuan/month (VPS only) ✅

---

## 🚀 Part 1: VPS Setup (5 minutes - Automated)

### Automated Setup (Recommended)

**Step 1: Connect to VPS**
```powershell
ssh root@1.13.161.62
# Password: Admin1230@
```

**Step 2: Upload Server Files**

**Method A: Using SCP (Windows PowerShell):**
```powershell
# Upload both files
scp "c:\Users\1\Documents\Projects\DeltaForce\Work\DeltaForce\VTD_Bypass_System\server\replay_proxy_server.py" root@1.13.161.62:/root/
scp "c:\Users\1\Documents\Projects\DeltaForce\Work\DeltaForce\VTD_Bypass_System\server\setup_vps.sh" root@1.13.161.62:/root/
```

**Method B: Using WinSCP (GUI):**
1. Download WinSCP: https://winscp.net/
2. Connect to `1.13.161.62` as `root`
3. Upload to `/root/`:
   - `server/replay_proxy_server.py`
   - `server/setup_vps.sh`

**Step 3: Run Automated Setup**
```bash
cd /root
chmod +x setup_vps.sh
./setup_vps.sh
```

**Done! ✅** The script automatically:
- Installs Python 3 and dependencies
- Configures firewall (ports 22, 8578, 8889)
- Creates systemd service
- Starts replay proxy server
- Shows test commands

**Verify Installation:**
```bash
# Check service status
systemctl status vtd-proxy

# Check ports listening
netstat -tlnp | grep -E "8578|8889"

# Should show:
# 0.0.0.0:8578   python3
# 0.0.0.0:8889   python3
```

**✅ VPS setup complete!**

---

## 🖥️ Part 2: Cloud PC Setup (One-Time Recording)

### Important: Cloud PC is only needed ONCE to record responses!

### Step 1: Rent Cloud Gaming PC

**Recommended providers:**
- **UU**: https://uu.163.com/ (稳定)
- **网众**: Most popular
- **云更新**: Alternative

**Cost:** ~100 yuan/month
**Duration:** 1 month (can cancel after recording!)

**Requirements:**
- VT-d **ENABLED** in BIOS
- Good network connection

### Step 2: Install Proxifier

1. Download: https://www.proxifier.com/download/
2. Install on Cloud PC
3. Run as Administrator

### Step 3: Import Configuration

1. Open Proxifier
2. Profile → Import Profile
3. Select: `VTD_Bypass_System\configs\cloud_pc.ppx`
4. Verify settings:
   - Server: `1.13.161.62:8578`
   - Username: `1`
   - Password: `1`
   - ✅ Config ready to use!

### Step 4: Install Game

- Install DeltaForce via WeGame or Steam
- **Keep VT-d ENABLED** in BIOS
- Ensure game can launch normally

### Step 5: RECORDING SESSION (Critical!)

This is where Cloud PC records VT-d responses for Real PC to use!

**Workflow:**
```bash
1. ✅ Start Proxifier (make sure it's active!)
2. ✅ Launch DeltaForce
3. ✅ Login to your account
4. ✅ Enter a match / play for 5-10 minutes
5. ✅ Exit game normally
```

**Monitor VPS Logs (during recording):**
```bash
# On VPS, watch for recording:
ssh root@1.13.161.62
tail -f /var/log/vtd-proxy.log

# You should see:
# [CloudPC] Request to xxx.xxx.xxx.xxx:10012
# 📝 Recorded response for request hash: abc123
```

### Step 6: Verify Recording

**Check saved responses:**
```bash
ssh root@1.13.161.62
cat /opt/vtd-proxy/replay_database.json

# Should show JSON with saved responses:
# {
#   "abc123def456": "0568656c6c6f...",
#   "789ghi012jkl": "0a426f6479206f..."
# }
```

**If file is empty:**
- Verify Proxifier was running during game
- Check port 10012 was proxied in Proxifier logs
- Repeat Step 5 (play again)

**✅ Recording complete! You can now cancel Cloud PC rental.**

---

## 💻 Part 3: Real PC Setup (Your DMA Machine)

### Step 1: Disable VT-d in BIOS

**Critical:** VT-d MUST be disabled for DMA to work!

1. Reboot → Enter BIOS (usually F2, Del, or F12)
2. Find:
   - Intel: `VT-d` or `Intel Virtualization Technology for Directed I/O`
   - AMD: `IOMMU` or `AMD-Vi`
3. Set to: **DISABLED**
4. Save and exit

**Verify VT-d is disabled:**
```powershell
# Windows PowerShell (as Administrator):
Get-VMHost | Select-Object Name,IovEnabled

# Should show: IovEnabled : False
```

### Step 2: Install Proxifier

1. Download: https://www.proxifier.com/download/
2. Install on Real PC
3. Run as Administrator

### Step 3: Import Configuration

1. Open Proxifier
2. Profile → Import Profile
3. Select: `VTD_Bypass_System\configs\real_pc.ppx`
4. Verify settings:
   - Server: `1.13.161.62:8889` (port 8889, not 8578!)
   - Username: `1`
   - Password: `1`
   - ✅ Config ready to use!

### Step 4: Connect DMA Hardware

- Connect your FPGA DMA board
- Ensure drivers are installed
- Verify DMA software (MemProcFS/LeechCore) works

**Test DMA:**
```powershell
# Test with your DMA software
# Should be able to read memory since VT-d is disabled
```

**✅ Real PC ready for replay mode!**

---

## 🎮 Part 4: Gaming Workflow (Every Session)

### Normal Gaming (After Recording is Done)

You DON'T need Cloud PC anymore! Just use Real PC directly:

**Every Gaming Session:**

1. **Start Proxifier on Real PC**
   - Run as Administrator
   - Verify "Active" in system tray
   - Check rule for port 10012 is enabled

2. **Launch DeltaForce**
   ```
   - Start game normally
   - Login to your account
   - Join match
   - ✅ DMA works!
   - ✅ Anti-cheat gets saved responses!
   ```

3. **Monitor (Optional)**
   ```bash
   # Check VPS logs to see replay in action
   ssh root@1.13.161.62
   tail -f /var/log/vtd-proxy.log

   # You should see:
   # [RealPC] 🎬 REPLAY mode for port 10012
   # ▶️ Replaying saved response for hash: abc123
   # ✅ Sent saved response (256 bytes)
   ```

**That's it!** No Cloud PC needed, no session handoff, just play!

---

## 🔄 When to Re-Record

You might need to record again if:

❌ Game/anti-cheat updates significantly
❌ VT-d check protocol changes
❌ Saved responses stop working

**How to tell:**
- Real PC gets VT-d detection popup
- Logs show "⚠️ No saved response" warnings

**Solution:**
1. Rent Cloud PC again (1 month)
2. Repeat Part 2 (Recording Session)
3. New responses overwrite old ones
4. Continue using Real PC

---

## 🔧 VPS Management

### Service Commands

```bash
# Start service
systemctl start vtd-proxy

# Stop service
systemctl stop vtd-proxy

# Restart service
systemctl restart vtd-proxy

# Check status
systemctl status vtd-proxy

# View logs (live)
tail -f /var/log/vtd-proxy.log

# View logs (last 100 lines)
journalctl -u vtd-proxy -n 100
```

### Monitor Saved Responses

```bash
# Count saved responses
cd /opt/vtd-proxy
python3 -c "import json; data=json.load(open('replay_database.json')); print(f'Responses: {len(data)}')"

# View response hashes
cat replay_database.json | python3 -m json.tool | grep -A 1 "^  \""

# Backup database
cp replay_database.json replay_database_backup.json
```

### Monitor Connections

```bash
# Active connections
netstat -an | grep -E "8578|8889" | grep ESTABLISHED

# Connection counts
echo "Cloud PC (8578): $(netstat -an | grep 8578 | grep ESTABLISHED | wc -l)"
echo "Real PC (8889): $(netstat -an | grep 8889 | grep ESTABLISHED | wc -l)"
```

---

## 🐛 Troubleshooting

### Issue: No Responses Recorded

**Symptoms:**
- `replay_database.json` is empty or missing
- Logs don't show "📝 Recorded response"

**Solutions:**
1. Verify Cloud PC Proxifier is running:
   - Check system tray for Proxifier icon
   - Profile → View → Traffic (should show connections)

2. Check Cloud PC config:
   - Port 8578 (not 8889!)
   - Proxy server: `1.13.161.62`

3. Verify port 10012 is proxied:
   - Proxifier → Profile → Proxification Rules
   - Rule "代理cschannel" (port 10012) must be enabled
   - Check Proxifier logs for port 10012 connections

4. Firewall not blocking:
   ```bash
   # On VPS
   ufw status | grep 8578
   # Should show: 8578/tcp ALLOW Anywhere
   ```

### Issue: Real PC Still Detected

**Symptoms:**
- VT-d popup appears on Real PC
- Game kicks you out

**Solutions:**
1. Verify responses were recorded:
   ```bash
   ssh root@1.13.161.62
   cat /opt/vtd-proxy/replay_database.json
   # Should NOT be empty!
   ```

2. Check Real PC config:
   - Port 8889 (not 8578!)
   - Proxifier is running
   - Rule for port 10012 is enabled

3. Verify VT-d disabled in BIOS:
   ```powershell
   # Windows PowerShell (Admin)
   Get-VMHost | Select IovEnabled
   # Should show: False
   ```

4. Check VPS logs:
   ```bash
   tail -f /var/log/vtd-proxy.log
   # Should show: "🎬 REPLAY mode for port 10012"
   # Should NOT show: "⚠️ No saved response"
   ```

### Issue: Can't Connect to Proxy

**Symptoms:**
- Proxifier shows connection errors
- Can't reach VPS

**Solutions:**
1. Test VPS connectivity:
   ```powershell
   # From Real PC
   ping 1.13.161.62
   Test-NetConnection -ComputerName 1.13.161.62 -Port 8889
   ```

2. Verify VPS firewall:
   ```bash
   ssh root@1.13.161.62
   ufw status | grep -E "8578|8889"
   # Both should show ALLOW
   ```

3. Check service is running:
   ```bash
   systemctl status vtd-proxy
   # Should show: active (running)

   netstat -tlnp | grep -E "8578|8889"
   # Should show both ports listening
   ```

4. Test proxy manually:
   ```powershell
   # From Real PC (PowerShell)
   curl --socks5 1.13.161.62:8889 --proxy-user 1:1 http://ifconfig.me
   # Should return: 1.13.161.62
   ```

### Issue: High Latency

**Cause:** Game traffic is going through proxy instead of direct.

**Solutions:**
1. Verify port 65010 (game server) is DIRECT:
   - Proxifier → Profile → Proxification Rules
   - Rule "代理lobby-prod" should be action: Direct (not Proxy)

2. Check Proxifier logs:
   - Most connections should show "Direct"
   - Only port 10012 should show proxy connection

3. Rule order matters:
   - Specific rules (port 10012, 65010) before generic rules
   - Default rule at bottom

---

## 🔐 Security Hardening

### 1. Change Root Password (Important!)

```bash
passwd
# Enter strong password
# Save in password manager
```

### 2. Change Proxy Credentials

```bash
nano /opt/vtd-proxy/replay_proxy_server.py

# Find lines 27-28:
USERNAME = b"your_secure_username_2024"
PASSWORD = b"YourStrongPass!@#$123"

# Save: Ctrl+X, Y, Enter

# Restart service
systemctl restart vtd-proxy
```

**Don't forget:** Update Proxifier configs on both Cloud and Real PC to match!

### 3. IP Whitelisting (Advanced)

Restrict proxy access to only your IPs:

```bash
# Get your Real PC IP
curl ifconfig.me

# Add firewall rules (replace YOUR_IP)
ufw delete allow 8889/tcp
ufw allow from YOUR_REAL_PC_IP to any port 8889 proto tcp
ufw allow from YOUR_CLOUD_PC_IP to any port 8578 proto tcp

# Reload firewall
ufw reload
```

### 4. Regular Backups

```bash
# Backup replay database
cp /opt/vtd-proxy/replay_database.json ~/replay_database_$(date +%Y%m%d).json

# Schedule weekly backups (cron)
crontab -e
# Add line:
# 0 3 * * 0 cp /opt/vtd-proxy/replay_database.json ~/backup_$(date +\%Y\%m\%d).json
```

---

## 📊 Understanding Traffic Flow

### What Gets Recorded (Cloud PC - Port 8578):
```
Game → Proxifier → VPS → Anti-cheat Server
              ↓
       VPS records:
       Request: "Check VT-d status"
       Response: "VT-d Enabled ✅"
              ↓
       Saved to database
```

### What Gets Replayed (Real PC - Port 8889):
```
Game → Proxifier → VPS (lookup database)
                    ↓
              Send saved response:
              "VT-d Enabled ✅"
                    ↓
Game believes VT-d is on!
       (Actually off, DMA works!)
```

### What Stays Direct (Both PCs):
```
Game Server (65010): Real PC ──────> Game Server (low latency)
Updates (80/443):    Real PC ──────> CDN (fast downloads)
Platform (Steam):    Real PC ──────> Steam (normal)
```

---

## ✅ Complete Checklist

### One-Time Setup:

**VPS (5 min):**
- [ ] SSH to 1.13.161.62
- [ ] Uploaded replay_proxy_server.py
- [ ] Ran setup_vps.sh
- [ ] Verified service running
- [ ] Verified ports 8578/8889 listening

**Cloud PC (30 min - ONE TIME):**
- [ ] Rented cloud gaming PC
- [ ] VT-d ENABLED in BIOS
- [ ] Installed Proxifier
- [ ] Imported cloud_pc.ppx (port 8578)
- [ ] Installed DeltaForce
- [ ] Played game 5-10 minutes
- [ ] Verified responses recorded
- [ ] ✅ Can cancel rental now!

**Real PC (15 min):**
- [ ] VT-d DISABLED in BIOS
- [ ] Verified VT-d off (PowerShell check)
- [ ] Connected DMA hardware
- [ ] Installed Proxifier
- [ ] Imported real_pc.ppx (port 8889)
- [ ] Installed DeltaForce

### Every Gaming Session:

**Real PC Only:**
- [ ] Start Proxifier (as Administrator)
- [ ] Verify "Active" in system tray
- [ ] Launch DeltaForce
- [ ] ✅ Play with DMA!

---

## 🎯 Cost Breakdown

| Phase | Item | Cost | Duration |
|-------|------|------|----------|
| **Setup** | VPS | 50-100 yuan | Monthly (ongoing) |
| **Setup** | Cloud PC | 100 yuan | 1 month (one-time) |
| **Ongoing** | VPS | 50-100 yuan | Monthly |
| **Ongoing** | Cloud PC | 0 yuan | Not needed! ✅ |

**Total Setup Cost:** ~150-200 yuan first month
**Total Ongoing Cost:** ~50-100 yuan/month (VPS only) ✅

---

## 🎉 You're Done!

Your VT-d bypass system is fully configured!

**To start gaming:**
1. Start Proxifier on Real PC
2. Launch DeltaForce
3. Play with DMA working! 🎮

**Questions?**
- Check logs: `tail -f /var/log/vtd-proxy.log`
- Review troubleshooting section above
- Verify replay_database.json has responses

---

**Happy Gaming with DMA! 🚀**

**Remember:** This setup is for educational and security research purposes only.