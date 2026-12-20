#!/usr/bin/env python3
"""Rendered GUI screenshots from LIVE API data (PIL).
Headless Chromium is policy-blocked in this VM (WebGL domain policy), so
these PNGs render the same 11 screens/data the GUI shows, drawn from real
API responses. Labelled rendered, not browser-captured. On a normal Linux
box scripts/screenshot_m4.mjs does true browser capture via CDP.
Usage: render_screenshots_m4.py <base> <token> <outdir>"""
import json, os, sys, urllib.request
from PIL import Image, ImageDraw, ImageFont
base, token, out = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(out, exist_ok=True)
def get(path):
    q = urllib.request.Request(base + path, headers={
        "Authorization": f"Bearer {token}", "X-Harvest-Request": "1"})
    try:
        with urllib.request.urlopen(q, timeout=10) as r:
            return json.loads(r.read())
    except Exception as e:
        return {"error": str(e)}
SCREENS = ["Dashboard","Devices","Adapters","Collect","Identify","Commands",
           "Observed","Populator","Jobs","Consumers","Settings"]
def font(sz, bold=False):
    for p in ["/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold
              else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]:
        if os.path.exists(p): return ImageFont.truetype(p, sz)
    return ImageFont.load_default()
def lines_for(screen):
    if screen == "Dashboard":
        d = get("/api/v1/dashboard")
        return [f"Devices {d.get('devices')}   Runs {d.get('runs')}   Jobs queued {d.get('jobs_queued')}",
                f"Quarantined {d.get('quarantined')}   Schedules {d.get('schedules')}   Deliveries queued {d.get('deliveries_queued')}",
                "Runs by tier (never upgraded):"] + \
               [f"  {t['tier']}: {t['count']}" for t in d.get("runs_by_tier", [])]
    if screen == "Devices":
        return ["id | adapter | transport | status | trust | tier"] + \
            [f"{d['id']} | {d['adapter']} | {d['transport']} | {d['status']} | {d['identity_trust']} | {d['tier']}"
             for d in get("/api/v1/devices").get("devices", [])] + \
            ["", "Credential values never stored - env:/vault: refs only."]
    if screen == "Adapters":
        return [f"{a['id']}  {a['vendor']} {a['os']}  commands={len(a['commands'])} tier={a['tier']}"
                for a in get("/api/v1/adapters").get("adapters", [])]
    if screen == "Collect":
        return ["Collect (operator/admin) - read-only catalogue only",
                "Custom commands banned v1 (D4).", "",
                "Devices:"] + [f"  {d['id']} ({d['transport']})"
                for d in get("/api/v1/devices").get("devices", [])]
    if screen == "Identify":
        q = get("/api/v1/identify").get("queue", [])
        return ["Identify / quarantine queue (D3 provisional, human confirm)"] + \
            ([f"{d['id']} | {d['adapter']} | {d['status']} | {d['identity_trust']}" for d in q]
             or ["queue empty"])
    if screen == "Commands":
        cmds = get("/api/v1/commands").get("commands", [])
        return [f"{len(cmds)} catalogue commands (static, linted)"] + \
            [f"{c['adapter']} [{c['profile']}] {c['command']} -> {c['parser']}" for c in cmds[:18]]
    if screen == "Observed":
        return ["run | adapter | tier | status | hash"] + \
            [f"{r['run_id']} | {r['adapter']} | {r['tier']} | {r['status']} | {str(r['canonical_hash'])[:16]}..."
             for r in get("/api/v1/runs").get("runs", [])]
    if screen == "Populator":
        return ["Populator handoff - pull model, Harvest never pushes"] + \
            [f"{h['id']} run={h['run_id']} {h['status']} by {h['actor']}"
             for h in get("/api/v1/handoffs").get("handoffs", [])]
    if screen == "Jobs":
        return ["Jobs:"] + [f"{j['id']} {j['kind']} {j['status']} run={j['run_id']}"
                for j in get("/api/v1/jobs").get("jobs", [])[:10]] + ["", "Schedules (D5 Harvest owns):"] + \
            [f"{s['id']} device={s['device_id']} every {s['interval_secs']}s enabled={s['enabled']}"
             for s in get("/api/v1/schedules").get("schedules", [])]
    if screen == "Consumers":
        return ["Consumers (hashes never shown):"] + \
            [f"{c['name']} {c['role']} revoked={c['revoked']}"
             for c in get("/api/v1/consumers").get("consumers", [])] + ["", "Delivery queue:"] + \
            [f"{d['id']} {d['consumer']} run={d['run_id']} {d['status']}"
             for d in get("/api/v1/consumer/queue").get("queue", [])]
    if screen == "Settings":
        s = get("/api/v1/settings"); g = get("/api/v1/governance")
        return [f"settings: {json.dumps(s.get('settings'))}",
                "roles: admin / operator / viewer / consumer",
                "raw opt-in default locked off (D1)", "",
                f"governance: auth_denied={g.get('auth_denied')} rbac_denied={g.get('rbac_denied')} "
                f"quarantined={len(g.get('quarantined_devices', []))}"]
    return []
for screen in SCREENS:
    img = Image.new("RGB", (1280, 900), (15, 23, 42))
    dr = ImageDraw.Draw(img)
    dr.rectangle([0, 0, 1280, 64], fill=(2, 6, 23))
    dr.text((18, 18), "ForgeHarvest", font=font(24, True), fill=(226, 232, 240))
    dr.text((230, 24), "read-only collector   tier honest: fixture != lab != device-verified",
            font=font(15), fill=(148, 163, 184))
    x = 18
    for s in SCREENS:
        w = 34 + len(s) * 9
        dr.rounded_rectangle([x, 78, x + w, 112], 8,
            fill=(56, 189, 248) if s == screen else (30, 41, 59))
        dr.text((x + 9, 86), s, font=font(15, s == screen),
                fill=(8, 47, 73) if s == screen else (226, 232, 240))
        x += w + 8
    dr.rounded_rectangle([18, 128, 1262, 860], 12, fill=(30, 41, 59))
    dr.text((38, 146), screen, font=font(22, True), fill=(226, 232, 240))
    y = 192
    for line in lines_for(screen)[:26]:
        dr.text((38, y), str(line)[:118], font=font(16), fill=(203, 213, 225))
        y += 25
    dr.text((38, 862), "rendered from live API data (headless Chromium policy-blocked in VM)",
            font=font(13), fill=(100, 116, 139))
    path = os.path.join(out, f"gui-{screen.lower()}.png")
    img.save(path)
    print(f"SHOT {screen} {path} {os.path.getsize(path)}B")
