#!/usr/bin/env python3
"""
NetAgent Web
Android Endpoint Security & Anomaly Detection (Web Edition)
Developed by Ali Derouiche
"""

import os
import csv
import json
import secrets
import threading
import time
import math
from functools import wraps
from collections import deque, defaultdict
from datetime import datetime

from flask import Flask, request, jsonify, render_template_string, session, redirect, url_for

# Optionnel : Imports pour l'IA (Isolation Forest)
try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
    AI_ENABLED = True
except ImportError:
    AI_ENABLED = False

# Optionnel : Import pour le LLM
try:
    from openai import OpenAI
    LLM_ENABLED = True
except ImportError:
    LLM_ENABLED = False

# ===========================================================================
# Configuration & Constantes Sécurité
# ===========================================================================
HOST          = "0.0.0.0"
PORT          = 5000
OFFLINE_SEC   = 60

DATA_SPIKE_THRESHOLD_MB = 50
RSSI_WEAK_THRESHOLD_DBM = -80
RSSI_STRONG_THRESHOLD_DBM = -30
ANDROID_MAC_PLACEHOLDER = "02:00:00:00:00:00"

AI_MIN_TRAINING_SAMPLES = 50
AI_CONTAMINATION = 0.02
AI_ANOMALY_CONSENSUS = 3

NAMES_FILE = "device_names.json"
APP_BASELINE_FILE = "app_baseline.json"
API_KEYS_FILE = "api_keys.json"

# 1. CLE DE PROVISIONING
PROVISIONING_KEY = "epidor2026"

# 2. CREDENTIALS WEB
WEB_USER = "adminepidor"
WEB_PASS = "epidorcyber2026"

# 3. CLE API POUR LE LLM (OpenRouter)
LLM_API_KEY = "" # REMPLACEZ PAR VOTRE CLÉ
LLM_MODEL = "openrouter/free"

# ===========================================================================
# État partagé (Thread-Safe)
# ===========================================================================
STATE_LOCK = threading.Lock()
DEVICES = {}
HISTORY = deque(maxlen=5000)
EVENT_LOG = deque(maxlen=300)
_PREV_ONLINE = {}

DEVICE_SECURITY_STATE = {}
MAC_REGISTRY = {}
PENDING_COMMANDS = {}

DEVICE_NAMES = {}
APP_BASELINE = {}   
NEW_APP_EVENTS = deque(maxlen=200)   

ai_model = None
last_ai_train_time = 0
AI_RETRAIN_INTERVAL = 60
DEVICE_LAST_TELEMETRY = {}
DEVICE_AI_PREDICTIONS = defaultdict(lambda: deque(maxlen=5))
AI_ANOMALY_STATE = {}

# ===========================================================================
# Gestion des Données
# ===========================================================================
def load_json(filename, default):
    if os.path.exists(filename):
        try:
            with open(filename, "r", encoding="utf-8") as f:
                return json.load(f)
        except:
            return default
    return default

def save_json(filename, data):
    try:
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print(f"Erreur sauvegarde {filename}: {e}")

def load_device_names():
    global DEVICE_NAMES
    DEVICE_NAMES = load_json(NAMES_FILE, {})

def save_device_names():
    save_json(NAMES_FILE, DEVICE_NAMES)

def load_app_baseline():
    global APP_BASELINE
    raw = load_json(APP_BASELINE_FILE, {})
    APP_BASELINE = {did: set(pkgs) for did, pkgs in raw.items()}

def save_app_baseline():
    serializable = {did: sorted(pkgs) for did, pkgs in APP_BASELINE.items()}
    save_json(APP_BASELINE_FILE, serializable)

def get_device_display_name(device_id, model=""):
    return DEVICE_NAMES.get(device_id, model if model and model != "?" else device_id[:8])

# ===========================================================================
# Moteur de Sécurité
# ===========================================================================
def _get_security_state(device_id):
    if device_id not in DEVICE_SECURITY_STATE:
        DEVICE_SECURITY_STATE[device_id] = {
            "last_bytes_received": None, "last_bytes_sent": None,
            "known_bssid_per_ssid": {}, "known_dns": None, "known_gateway": None,
            "logged_static_alerts": set(),
            "prev_bt": False, "prev_gps": False, "prev_vpn": False,
            "prev_hotspot": False, "prev_nfc": False, "prev_camera": False,
        }
    return DEVICE_SECURITY_STATE[device_id]

def log_event(device_id, event_type, severity, description):
    EVENT_LOG.appendleft({
        "timestamp": time.time(), "device_id": device_id,
        "type": event_type, "severity": severity, "description": description,
    })

def _log_once(state, key, device_id, event_type, severity, description):
    if key not in state["logged_static_alerts"]:
        state["logged_static_alerts"].add(key)
        log_event(device_id, event_type, severity, description)

def apply_app_inventory_rules(telemetry):
    device_id = telemetry["deviceId"]
    apps = telemetry.get("apps") or []
    if not apps: return []
    current_pkgs = {a.get("packageName") for a in apps if a.get("packageName")}
    apps_by_pkg = {a.get("packageName"): a for a in apps}
    alerts = []
    known = APP_BASELINE.get(device_id)
    dev_name = get_device_display_name(device_id, telemetry.get("deviceModel", "?"))
    dev_meta = f"{dev_name} ({device_id[:8]})"
    if known is None:
        APP_BASELINE[device_id] = current_pkgs
        save_app_baseline()
        return alerts
    new_pkgs = current_pkgs - known
    removed_pkgs = known - current_pkgs
    if new_pkgs:
        for pkg in new_pkgs:
            info = apps_by_pkg.get(pkg, {})
            app_name = info.get("appName", pkg)
            is_system = info.get("isSystemApp", False)
            installer = info.get("installerPackageName")
            sideloaded = (not is_system) and (installer is None or installer == "")
            if sideloaded:
                alerts.append("App sideloadée")
                severity = "critical"
                desc = f"📲 Nouvelle app SIDELOADÉE : {app_name} ({pkg}) sur {dev_meta}"
            else:
                alerts.append("Nouvelle app installée")
                severity = "warning"
                source = installer or "source inconnue"
                desc = f"📲 Nouvelle app : {app_name} ({pkg}) via {source} sur {dev_meta}"
            log_event(device_id, "new_app_installed", severity, desc)
            NEW_APP_EVENTS.appendleft({
                "timestamp": time.time(), "device_id": device_id,
                "package_name": pkg, "app_name": app_name,
                "sideloaded": sideloaded, "installer": installer,
            })
    if removed_pkgs:
        for pkg in removed_pkgs:
            log_event(device_id, "app_uninstalled", "warning", f"🗑️ Application désinstallée : {pkg} sur {dev_meta}")
    if new_pkgs or removed_pkgs:
        APP_BASELINE[device_id] = current_pkgs
        save_app_baseline()
    return alerts

def apply_privacy_sensor_rules(telemetry):
    device_id = telemetry["deviceId"]
    state = _get_security_state(device_id)
    alerts = []
    dev_name = get_device_display_name(device_id, telemetry.get("deviceModel", "?"))
    dev_meta = f"{dev_name} ({device_id[:8]})"

    camera_in_use = telemetry.get("isCameraInUse")
    if camera_in_use is None: camera_in_use = telemetry.get("cameraInUse")
    if camera_in_use is None: camera_in_use = telemetry.get("isCameraActive")
    if camera_in_use is None: camera_in_use = telemetry.get("cameraInUse", False)

    screen_on = telemetry.get("isScreenOn")

    if camera_in_use and not state.get("prev_camera", False):
        alerts.append("Caméra activée")
        log_event(device_id, "camera_enabled", "warning", f"📷 Caméra activée sur {dev_meta}")

    suspicious = (camera_in_use is True) and (screen_on is False)
    was_suspicious = state.get("camera_screen_off_alert_active", False)

    if suspicious:
        alerts.append("Caméra active écran éteint")
        if not was_suspicious:
            log_event(device_id, "camera_screen_off", "critical", f"📷⚠️ Caméra active alors que l'écran est éteint sur {dev_meta}")
    state["camera_screen_off_alert_active"] = suspicious
    state["prev_camera"] = camera_in_use

    bt_enabled = telemetry.get("isBluetoothEnabled")
    if bt_enabled and not state.get("prev_bt", False):
        alerts.append("Bluetooth activé")
        log_event(device_id, "bluetooth_enabled", "warning", f"🔵 Bluetooth activé sur {dev_meta}")
    state["prev_bt"] = bt_enabled

    gps_enabled = telemetry.get("isGpsEnabled")
    if gps_enabled and not state.get("prev_gps", False):
        alerts.append("GPS activé")
        log_event(device_id, "gps_enabled", "warning", f"📍 GPS activé sur {dev_meta}")
    state["prev_gps"] = gps_enabled

    nfc_enabled = telemetry.get("isNfcEnabled")
    if nfc_enabled and not state.get("prev_nfc", False):
        alerts.append("NFC activé")
        log_event(device_id, "nfc_enabled", "warning", f"📡 NFC activé sur {dev_meta}")
    state["prev_nfc"] = nfc_enabled

    return alerts

def apply_security_rules(telemetry, is_new_device):
    device_id = telemetry["deviceId"]
    state = _get_security_state(device_id)
    rule_alerts = []
    dev_name = get_device_display_name(device_id, telemetry.get("deviceModel", "?"))
    dev_meta = f"{dev_name} ({device_id[:8]})"

    if telemetry.get("isRooted"):
        rule_alerts.append("Device rooté")
        _log_once(state, "rooted", device_id, "device_rooted", "critical", f"Le device {dev_meta} semble rooté/débloqué")
    if telemetry.get("isDevModeEnabled") or telemetry.get("isUsbDebuggingEnabled"):
        rule_alerts.append("Mode développeur/USB actif")
        _log_once(state, "dev_mode", device_id, "dev_mode_enabled", "warning", f"Mode développeur activé sur {dev_meta}")
    if telemetry.get("isScreenLockEnabled") is False:
        rule_alerts.append("Pas de verrouillage écran")
        _log_once(state, "no_lock", device_id, "no_screen_lock", "warning", f"Aucun code PIN/biométrie sur {dev_meta}")
    
    if telemetry.get("isVpnActive") and not state.get("prev_vpn", False):
        rule_alerts.append("VPN actif")
        log_event(device_id, "vpn_enabled", "warning", f"🛡️ VPN activé sur {dev_meta}")
    state["prev_vpn"] = telemetry.get("isVpnActive")

    if telemetry.get("isHotspotEnabled") and not state.get("prev_hotspot", False):
        rule_alerts.append("Hotspot actif")
        log_event(device_id, "hotspot_enabled", "warning", f"📶 Hotspot activé sur {dev_meta}")
    state["prev_hotspot"] = telemetry.get("isHotspotEnabled")

    if is_new_device:
        log_event(device_id, "new_device", "info", f"Nouveau device : {dev_meta}")
    if telemetry.get("ssid_changed"):
        rule_alerts.append("Changement WiFi")
        log_event(device_id, "ssid_change", "warning", f"Changement réseau sur {dev_meta} : {telemetry.get('ssid')}")

    ssid = telemetry.get("ssid"); bssid = telemetry.get("bssid")
    if ssid and bssid:
        known_bssid = state["known_bssid_per_ssid"].get(ssid)
        if known_bssid is None: state["known_bssid_per_ssid"][ssid] = bssid
        elif known_bssid != bssid:
            rule_alerts.append("Rogue AP")
            log_event(device_id, "bssid_mismatch", "critical", f"Rogue AP sur {dev_meta} : SSID '{ssid}' avec BSSID {bssid} (attendu {known_bssid})")

    mac = telemetry.get("macAddress")
    if mac and mac != ANDROID_MAC_PLACEHOLDER:
        existing_owner = MAC_REGISTRY.get(mac)
        if existing_owner is None: MAC_REGISTRY[mac] = device_id
        elif existing_owner != device_id:
            rule_alerts.append("MAC spoofing")
            log_event(device_id, "mac_duplicate", "critical", f"MAC spoofing sur {dev_meta} : MAC {mac} usurpée")

    dns_servers = telemetry.get("dnsServers")
    if dns_servers:
        dns_tuple = tuple(sorted(dns_servers))
        if state["known_dns"] is None: state["known_dns"] = dns_tuple
        elif state["known_dns"] != dns_tuple:
            rule_alerts.append("DNS Hijacking")
            log_event(device_id, "dns_change", "warning", f"DNS changé sur {dev_meta} : {state['known_dns']} → {dns_tuple}")
            state["known_dns"] = dns_tuple

    gateway = telemetry.get("gatewayIp")
    if gateway:
        if state["known_gateway"] is None: state["known_gateway"] = gateway
        elif state["known_gateway"] != gateway:
            rule_alerts.append("Rogue DHCP")
            log_event(device_id, "gateway_change", "warning", f"Passerelle changée sur {dev_meta} : {state['known_gateway']} → {gateway}")
            state["known_gateway"] = gateway

    rssi = telemetry.get("rssiDbm")
    if isinstance(rssi, (int, float)):
        if rssi <= RSSI_WEAK_THRESHOLD_DBM:
            rule_alerts.append("Signal faible")
            log_event(device_id, "weak_signal", "info", f"Signal WiFi faible sur {dev_meta} : {rssi} dBm")
        elif rssi >= RSSI_STRONG_THRESHOLD_DBM:
            rule_alerts.append("Signal anormal")
            log_event(device_id, "strong_signal", "warning", f"Signal anormal sur {dev_meta} : {rssi} dBm")

    bytes_recv = telemetry.get("bytesReceived") or 0
    bytes_sent = telemetry.get("bytesSent") or 0
    if state["last_bytes_received"] is not None:
        delta_recv = max(0, bytes_recv - state["last_bytes_received"])
        delta_sent = max(0, bytes_sent - state["last_bytes_sent"])
        if delta_recv/(1024*1024) > DATA_SPIKE_THRESHOLD_MB or delta_sent/(1024*1024) > DATA_SPIKE_THRESHOLD_MB:
            rule_alerts.append("Pic de trafic")
            log_event(device_id, "data_spike", "warning", f"Pic de trafic détecté sur {dev_meta}")
    state["last_bytes_received"] = bytes_recv
    state["last_bytes_sent"] = bytes_sent

    rule_alerts.extend(apply_app_inventory_rules(telemetry))
    rule_alerts.extend(apply_privacy_sensor_rules(telemetry))

    telemetry["rule_alerts"] = rule_alerts
    return telemetry

# ===========================================================================
# Moteur IA
# ===========================================================================
def extract_features(current, previous):
    if not previous: return None
    time_diff = current.get("received_at", 0) - previous.get("received_at", 0)
    if time_diff <= 0: return None
    rx_rate = max(0, (current.get("bytesReceived", 0) - previous.get("bytesReceived", 0))) / time_diff
    tx_rate = max(0, (current.get("bytesSent", 0) - previous.get("bytesSent", 0))) / time_diff
    rssi_delta = abs(current.get("rssiDbm", -100) - previous.get("rssiDbm", -100))
    bat_delta = abs(current.get("batteryLevel", 100) - previous.get("batteryLevel", 100))
    link_speed = max(0, current.get("linkSpeedMbps", 0))
    return [math.log1p(rx_rate), math.log1p(tx_rate), rssi_delta, bat_delta, link_speed]

def train_ai_model():
    global ai_model, last_ai_train_time
    if not AI_ENABLED: return
    now = time.time()
    if now - last_ai_train_time < AI_RETRAIN_INTERVAL: return
    with STATE_LOCK: recent_history = list(HISTORY)[-500:]
    features = []
    history_by_device = defaultdict(list)
    for h in recent_history: history_by_device[h.get("deviceId")].append(h)
    for did, hist in history_by_device.items():
        for i in range(1, len(hist)):
            feat = extract_features(hist[i], hist[i-1])
            if feat: features.append(feat)
    if len(features) < AI_MIN_TRAINING_SAMPLES: return
    try:
        X = np.array(features)
        ai_model = IsolationForest(contamination=AI_CONTAMINATION, random_state=42)
        ai_model.fit(X)
        last_ai_train_time = now
        log_event("SYSTEM", "ai_train", "info", f"🧠 IA: Modèle réentraîné ({len(features)} échantillons)")
    except Exception as e:
        print(f"Erreur entraînement IA: {e}")

def predict_ai_anomalies():
    global ai_model
    if not AI_ENABLED or not ai_model: return
    with STATE_LOCK: devices = list(DEVICES.values())
    for d in devices:
        did = d.get("deviceId")
        prev = DEVICE_LAST_TELEMETRY.get(did)
        DEVICE_LAST_TELEMETRY[did] = d
        feat = extract_features(d, prev)
        if not feat: continue
        try:
            X = np.array([feat])
            pred = ai_model.predict(X)[0]
            preds = DEVICE_AI_PREDICTIONS[did]
            preds.append(pred)
            is_anomaly = (sum(list(preds)[-AI_ANOMALY_CONSENSUS:]) == -AI_ANOMALY_CONSENSUS)
            prev_ai_state = AI_ANOMALY_STATE.get(did, False)
            if is_anomaly and not prev_ai_state:
                AI_ANOMALY_STATE[did] = True
                dev_name = get_device_display_name(did, d.get("deviceModel", "?"))
                log_event(did, "ai_anomaly", "critical", f"🧠 IA: Comportement anormal détecté sur {dev_name} ({did[:8]})")
            elif not is_anomaly and prev_ai_state:
                AI_ANOMALY_STATE[did] = False
                dev_name = get_device_display_name(did, d.get("deviceModel", "?"))
                log_event(did, "ai_recovered", "success", f"🧠 IA: Comportement revenu à la normale sur {dev_name} ({did[:8]})")
        except Exception: pass

def ai_background_worker():
    while True:
        time.sleep(10)
        if AI_ENABLED:
            train_ai_model()
            predict_ai_anomalies()

# ===========================================================================
# Serveur Flask & Auth
# ===========================================================================
app = Flask(__name__)
app.secret_key = "epidor_netagent_secret_key_2026"

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username")
        p = request.form.get("password")
        if u == WEB_USER and p == WEB_PASS:
            session["logged_in"] = True
            return redirect(url_for("index"))
        return render_template_string(LOGIN_TEMPLATE, error="Identifiants invalides")
    return render_template_string(LOGIN_TEMPLATE, error=None)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/register", methods=["POST"])
def register_device():
    provided_key = request.headers.get("X-Provisioning-Key", "")
    if provided_key != PROVISIONING_KEY:
        return jsonify({"error": "clé de provisioning invalide"}), 401
    payload = request.get_json(force=True, silent=True)
    if not payload or "deviceId" not in payload:
        return jsonify({"error": "payload invalide"}), 400
    device_id = payload["deviceId"]
    api_keys = load_json(API_KEYS_FILE, {})
    if device_id in api_keys:
        api_key = api_keys[device_id]
    else:
        api_key = secrets.token_hex(32)
        api_keys[device_id] = api_key
        save_json(API_KEYS_FILE, api_keys)
        log_event(device_id, "device_registered", "info", f"Nouvelle tablette enregistrée : {device_id[:8]}")
    return jsonify({"apiKey": api_key}), 200

@app.route("/telemetry", methods=["POST"])
def receive_telemetry():
    data = request.get_json(force=True, silent=True)
    if not data or "deviceId" not in data: 
        return jsonify({"error": "payload invalide"}), 400
    device_id = data["deviceId"]
    data["received_at"] = time.time()
    with STATE_LOCK:
        previous = DEVICES.get(device_id)
        is_new_device = previous is None
        data["ssid_changed"] = bool(previous and previous.get("ssid") != data.get("ssid"))
        data = apply_security_rules(data, is_new_device)
        DEVICES[device_id] = data
        HISTORY.append(data.copy())
        commands = PENDING_COMMANDS.pop(device_id, [])
    return jsonify({"status": "ok", "commands": commands}), 200

@app.route("/api/data")
@login_required
def get_data():
    with STATE_LOCK:
        devices = list(DEVICES.values())
        events = list(EVENT_LOG)
        ai_states = dict(AI_ANOMALY_STATE)
        names = dict(DEVICE_NAMES)
        new_apps = list(NEW_APP_EVENTS)
    return jsonify({
        "devices": devices,
        "events": events,
        "ai_states": ai_states,
        "names": names,
        "new_apps": new_apps,
        "ai_enabled": AI_ENABLED,
        "llm_enabled": LLM_ENABLED
    })

@app.route("/api/command", methods=["POST"])
@login_required
def queue_command():
    payload = request.get_json(force=True, silent=True)
    if not payload or "deviceId" not in payload or "type" not in payload: 
        return jsonify({"error": "payload invalide"}), 400
    device_id = payload["deviceId"]
    command = {"type": payload["type"], "message": payload.get("message", "")}
    with STATE_LOCK: PENDING_COMMANDS.setdefault(device_id, []).append(command)
    return jsonify({"status": "queued"}), 200

@app.route("/api/rename", methods=["POST"])
@login_required
def rename_device():
    payload = request.get_json(force=True, silent=True)
    if not payload or "deviceId" not in payload or "newName" not in payload: 
        return jsonify({"error": "payload invalide"}), 400
    with STATE_LOCK:
        DEVICE_NAMES[payload["deviceId"]] = payload["newName"]
        save_device_names()
    return jsonify({"status": "ok"}), 200

@app.route("/api/llm_analyze", methods=["POST"])
@login_required
def llm_analyze():
    if not LLM_ENABLED:
        return jsonify({"error": "Le module openai n'est pas installé."}), 400
    payload = request.get_json(force=True, silent=True) or {}
    question = payload.get("question", "")
    with STATE_LOCK:
        devices = list(DEVICES.values())
    context = f"Temps actuel: {datetime.now().strftime('%H:%M:%S')}\nTotal devices: {len(devices)}\n\n"
    for d in devices:
        did = str(d.get("deviceId", "-"))[:8]
        model = d.get("deviceModel", "?")
        alerts = d.get("rule_alerts", [])
        ai_anom = AI_ANOMALY_STATE.get(d.get("deviceId"), False)
        elapsed = time.time() - d.get("received_at", 0)
        status = "ONLINE" if elapsed <= OFFLINE_SEC else "OFFLINE"
        context += f"- Device {did} ({model}) [{status}]:\n"
        context += f"  SSID: {d.get('ssid', '?')}, IP: {d.get('ipAddress', '?')}\n"
        context += f"  Batterie: {d.get('batteryLevel', '?')}%, Root: {d.get('isRooted', False)}, Hotspot: {d.get('isHotspotEnabled', False)}\n"
        if alerts: context += f"  Alertes règles: {', '.join(alerts)}\n"
        if ai_anom: context += f"  ANOMALIE IA DETECTEE: Oui\n"
        context += "\n"
    try:
        client = OpenAI(base_url="https://openrouter.ai/api/v1", api_key=LLM_API_KEY)
        system_prompt = (
            "Tu es un analyste SOC (Security Operations Center) expert nommé NetAgent-AI. "
            "Tu analyses l'état de sécurité d'une flotte de tablettes Android professionnelles. "
            "Réponds de manière concise, professionnelle et structurée. "
            "Utilise des puces si nécessaire. Voici les données de télémétrie en temps réel :\n\n"
            f"{context}"
        )
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": question if question else "Fais une synthèse rapide de la situation. Y a-t-il des menaces critiques ou des violations de politique ?"}
        ]
        response = client.chat.completions.create(model=LLM_MODEL, messages=messages)
        return jsonify({"response": response.choices[0].message.content}), 200
    except Exception as e:
        return jsonify({"error": f"Erreur API LLM: {str(e)}"}), 500

# ===========================================================================
# Templates HTML
# ===========================================================================
LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetAgent // Login</title>
    <style>
        body {
            margin: 0; padding: 0; height: 100vh;
            background: radial-gradient(circle at center, #0d0f12 0%, #050608 100%);
            color: #fff; font-family: 'Consolas', monospace;
            display: flex; justify-content: center; align-items: center;
        }
        .login-box {
            background: rgba(13, 15, 18, 0.8);
            border: 1px solid #00f0ff;
            box-shadow: 0 0 20px rgba(0, 240, 255, 0.2);
            padding: 40px; border-radius: 8px; width: 350px;
            backdrop-filter: blur(10px);
        }
        h1 { color: #00f0ff; margin: 0 0 10px 0; text-align: center; font-size: 28px; }
        h1 span { color: #fff; }
        p.sub { text-align: center; color: #636e72; font-size: 12px; margin-bottom: 30px; letter-spacing: 1px; }
        input {
            width: 100%; padding: 12px; margin-bottom: 15px;
            background: #08090b; border: 1px solid #2d3436; color: #fff;
            box-sizing: border-box; border-radius: 4px; font-family: inherit;
        }
        input:focus { outline: none; border-color: #00f0ff; box-shadow: 0 0 5px rgba(0, 240, 255, 0.3); }
        button {
            width: 100%; padding: 12px; background: #00f0ff; color: #000;
            border: none; border-radius: 4px; cursor: pointer; font-weight: bold;
            font-family: inherit; transition: 0.2s;
        }
        button:hover { background: #00d2cc; }
        .error { color: #ff003c; text-align: center; margin-bottom: 15px; font-size: 13px; }
    </style>
</head>
<body>
    <div class="login-box">
        <h1>NET<span>AGENT</span></h1>
        <p class="sub">SECURE OPERATIONS CENTER</p>
        {% if error %}<div class="error">{{ error }}</div>{% endif %}
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required autofocus>
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit">🔐 AUTHENTICATE</button>
        </form>
    </div>
</body>
</html>
"""

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetAgent NMS // SOC Console</title>
    <style>
        :root {
            --bg-main: #050608;
            --bg-panel: rgba(13, 15, 18, 0.9);
            --bg-table: #08090b;
            --border-color: #1a1d24;
            --text-main: #dfe6e9;
            --text-dim: #636e72;
            --accent-cyan: #00f0ff;
            --accent-green: #00ff41;
            --accent-red: #ff003c;
            --accent-orange: #e67e22;
            --accent-yellow: #f1c40f;
            --accent-purple: #9b59b6;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            background: radial-gradient(circle at top right, #0d0f12 0%, #050608 100%);
            color: var(--text-main);
            font-family: 'Consolas', 'Segoe UI', monospace;
            font-size: 14px;
            min-height: 100vh;
            display: flex; flex-direction: column;
        }
        h1, h2, h3 { color: var(--accent-cyan); font-weight: bold; }
        a { color: var(--accent-cyan); text-decoration: none; }
        
        /* Header */
        .header {
            display: flex; justify-content: space-between; align-items: center;
            background: var(--bg-panel); border-bottom: 1px solid var(--accent-cyan);
            padding: 15px 30px; box-shadow: 0 4px 15px rgba(0,0,0,0.5);
        }
        .logo h1 { font-size: 24px; letter-spacing: 2px; }
        .logo h1 span { color: #fff; }
        .logo p { font-size: 10px; color: var(--text-dim); letter-spacing: 1px; }
        .header-right { text-align: right; }
        .header-right .company { color: var(--accent-orange); font-size: 16px; font-weight: bold; }
        .header-right .role { font-size: 10px; color: var(--text-dim); margin-bottom: 5px; }
        .logout-btn { font-size: 11px; padding: 5px 10px; background: #1e272e; border: 1px solid #2d3436; border-radius: 2px; color: var(--text-main); }
        .logout-btn:hover { border-color: var(--accent-red); color: var(--accent-red); }
        .ai-status { font-size: 12px; font-weight: bold; }

        /* Container */
        .container { padding: 20px 30px; max-width: 1800px; margin: 0 auto; flex-grow: 1; }
        
        /* KPIs */
        .kpi-row {
            display: grid; grid-template-columns: repeat(6, 1fr); gap: 15px; margin-bottom: 20px;
        }
        .kpi-card {
            background: var(--bg-panel); border: 1px solid var(--border-color);
            border-top: 2px solid var(--accent-cyan);
            border-radius: 6px; padding: 15px; transition: 0.2s;
        }
        .kpi-card:hover { transform: translateY(-3px); box-shadow: 0 5px 15px rgba(0,0,0,0.3); }
        .kpi-title { color: var(--text-dim); font-size: 11px; font-weight: bold; text-transform: uppercase; margin-bottom: 5px; }
        .kpi-value { font-size: 28px; font-weight: bold; }
        .kpi-sub { color: var(--text-dim); font-size: 10px; margin-top: 5px; }

        /* SOAR Panel */
        .soar-panel {
            background: var(--bg-panel); border: 1px solid var(--accent-red);
            border-radius: 6px; padding: 15px; margin-bottom: 20px;
            display: flex; align-items: center; gap: 15px; box-shadow: 0 0 10px rgba(255, 0, 60, 0.1);
        }
        .soar-title { color: var(--accent-red); font-weight: bold; font-size: 14px; padding-right: 15px; border-right: 1px solid var(--border-color); }
        .soar-panel select, .soar-panel input { 
            background: var(--bg-table); border: 1px solid #2d3436; color: var(--text-main); 
            padding: 8px; border-radius: 4px; font-family: inherit; transition: 0.2s;
        }
        .soar-panel select:focus, .soar-panel input:focus { outline: none; border-color: var(--accent-cyan); }
        .soar-panel input { flex-grow: 1; }
        .btn { padding: 8px 16px; border: 1px solid #2d3436; border-radius: 4px; cursor: pointer; font-weight: bold; font-family: inherit; background: #1e272e; color: var(--text-main); transition: 0.2s; }
        .btn:hover { background: #2d3436; border-color: var(--accent-cyan); color: var(--accent-cyan); }
        .btn-primary { background: var(--accent-cyan); color: #000; border: 1px solid var(--accent-cyan); }
        .btn-primary:hover { background: #00d2cc; border-color: #00d2cc; box-shadow: 0 0 10px rgba(0, 240, 255, 0.4); }

        /* Main Grid */
        .main-grid { display: grid; grid-template-columns: 2fr 1fr; gap: 20px; margin-bottom: 20px; }
        .panel {
            background: var(--bg-panel); border: 1px solid var(--border-color);
            border-radius: 6px; padding: 15px; box-shadow: 0 4px 10px rgba(0,0,0,0.2);
        }
        .panel-title { color: var(--accent-cyan); font-size: 12px; font-weight: bold; letter-spacing: 1px; margin-bottom: 10px; text-transform: uppercase; border-bottom: 1px solid var(--border-color); padding-bottom: 8px; }

        /* Table */
        .table-wrap { max-height: 600px; overflow-y: auto; }
        table { width: 100%; border-collapse: collapse; font-size: 12px; }
        th { text-align: left; padding: 12px 6px; color: var(--accent-cyan); border-bottom: 2px solid var(--accent-cyan); position: sticky; top: 0; background: var(--bg-panel); z-index: 10; }
        td { padding: 12px 6px; border-bottom: 1px solid var(--border-color); transition: 0.1s; }
        tr { cursor: pointer; transition: 0.1s; }
        tr:hover td { background: rgba(0, 240, 255, 0.08); }
        tr.selected td { background: rgba(0, 240, 255, 0.15); box-shadow: inset 3px 0 0 var(--accent-cyan); }
        .status-online { color: var(--accent-green); }
        .status-offline { color: var(--accent-red); }
        .sec-critical { color: var(--accent-red); font-weight: bold; }
        .sec-warning { color: var(--accent-yellow); }
        .sec-safe { color: var(--accent-green); }

        /* Details Panel */
        .details-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 15px; }
        .detail-section { background: var(--bg-table); padding: 12px; border-radius: 4px; margin-bottom: 10px; border: 1px solid var(--border-color); }
        .detail-label { color: var(--text-dim); font-size: 10px; text-transform: uppercase; margin-bottom: 4px; }
        .detail-value { color: #fff; font-size: 13px; font-weight: bold; }
        .badge-active { color: var(--accent-green); }
        .badge-inactive { color: var(--text-dim); }
        .badge-danger { color: var(--accent-red); }

        /* Event Log */
        .event-log {
            background: var(--bg-main); border: 1px solid var(--border-color);
            padding: 15px; height: 200px; overflow-y: auto; font-size: 11px;
            border-radius: 4px; box-shadow: inset 0 0 10px rgba(0,0,0,0.5);
        }
        .event-line { margin-bottom: 5px; display: flex; gap: 10px; }
        .event-time { color: var(--text-dim); white-space: nowrap; }
        .event-info { color: var(--accent-cyan); }
        .event-warning { color: var(--accent-yellow); }
        .event-critical, .event-error { color: var(--accent-red); }
        .event-success { color: var(--accent-green); }

        /* Footer */
        .footer {
            text-align: center; padding: 20px; border-top: 1px solid var(--border-color);
            margin-top: auto; font-size: 11px; color: var(--text-dim); background: var(--bg-panel);
        }
        .footer strong { color: var(--accent-cyan); }
        .footer .dev { color: var(--accent-orange); margin-top: 5px; }
        .footer .corp { color: var(--accent-yellow); margin-top: 5px; }

        /* Modal */
        .modal-overlay {
            display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0,0,0,0.8); z-index: 1000; justify-content: center; align-items: center;
            backdrop-filter: blur(5px);
        }
        .modal-content {
            background: var(--bg-panel); border: 1px solid var(--accent-cyan);
            box-shadow: 0 0 30px rgba(0, 240, 255, 0.2);
            padding: 25px; border-radius: 8px; width: 80%; max-width: 1000px; max-height: 85vh; overflow-y: auto;
            animation: fadeIn 0.3s ease;
        }
        @keyframes fadeIn { from { opacity: 0; transform: scale(0.95); } to { opacity: 1; transform: scale(1); } }
        .modal-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; border-bottom: 1px solid var(--border-color); padding-bottom: 10px; }
        .modal-close { background: none; border: none; color: var(--text-dim); font-size: 20px; cursor: pointer; }
        .modal-close:hover { color: var(--accent-red); }
        .modal-tabs { display: flex; border-bottom: 1px solid var(--border-color); margin-bottom: 15px; gap: 5px; }
        .modal-tab { padding: 10px 20px; cursor: pointer; color: var(--text-dim); border-bottom: 2px solid transparent; transition: 0.2s; }
        .modal-tab:hover { color: var(--accent-cyan); }
        .modal-tab.active { color: var(--accent-cyan); border-bottom: 2px solid var(--accent-cyan); }
        
        /* Chat */
        .chat-box { background: var(--bg-table); border: 1px solid var(--border-color); padding: 15px; height: 300px; overflow-y: auto; margin-bottom: 10px; border-radius: 4px; }
        .chat-msg { margin-bottom: 10px; line-height: 1.4; }
        .chat-input { display: flex; gap: 10px; }

        /* Toast */
        #toast-container { position: fixed; top: 20px; right: 20px; z-index: 2000; }
        .toast { background: var(--bg-panel); border-left: 4px solid var(--accent-green); padding: 15px; margin-bottom: 10px; border-radius: 4px; box-shadow: 0 4px 10px rgba(0,0,0,0.3); animation: slideIn 0.3s ease; }
        @keyframes slideIn { from { transform: translateX(100%); } to { transform: translateX(0); } }
    </style>
</head>
<body>
    <div id="toast-container"></div>

    <!-- Header -->
    <div class="header">
        <div class="logo">
            <h1>NET<span>AGENT</span></h1>
            <p>Android Endpoint Security & Anomaly Detection</p>
        </div>
        <div class="header-right">
            <div class="company">L'EPI D'OR</div>
            <div class="role">SECURE OPERATIONS</div>
            <div class="ai-status" id="ai-status">AI: LOADING...</div>
            <br>
            <a href="/logout" class="logout-btn">🚪 DÉCONNEXION</a>
        </div>
    </div>

    <div class="container">
        <!-- KPIs -->
        <div class="kpi-row" id="kpi-row">
            <div class="kpi-card" style="border-top-color: var(--accent-cyan);">
                <div class="kpi-title">Total Assets</div>
                <div class="kpi-value" id="kpi-total" style="color: var(--accent-cyan);">0</div>
                <div class="kpi-sub" id="kpi-total-sub">assets</div>
            </div>
            <div class="kpi-card" style="border-top-color: var(--accent-green);">
                <div class="kpi-title">Online</div>
                <div class="kpi-value" id="kpi-online" style="color: var(--accent-green);">0</div>
                <div class="kpi-sub" id="kpi-online-sub">0% uptime</div>
            </div>
            <div class="kpi-card" style="border-top-color: var(--accent-red);">
                <div class="kpi-title">Rule Alerts</div>
                <div class="kpi-value" id="kpi-alerts" style="color: var(--accent-red);">0</div>
                <div class="kpi-sub" id="kpi-alerts-sub">rules violated</div>
            </div>
            <div class="kpi-card" style="border-top-color: var(--accent-purple);">
                <div class="kpi-title">AI Anomalies</div>
                <div class="kpi-value" id="kpi-ai" style="color: var(--accent-purple);">0</div>
                <div class="kpi-sub" id="kpi-ai-sub">active anomalies</div>
            </div>
            <div class="kpi-card" style="border-top-color: var(--accent-orange);">
                <div class="kpi-title">Hotspot Bypass</div>
                <div class="kpi-value" id="kpi-hotspot" style="color: var(--accent-orange);">0</div>
                <div class="kpi-sub" id="kpi-hotspot-sub">network bypass</div>
            </div>
            <div class="kpi-card" style="border-top-color: var(--accent-yellow);">
                <div class="kpi-title">Avg Battery</div>
                <div class="kpi-value" id="kpi-battery" style="color: var(--accent-yellow);">0%</div>
                <div class="kpi-sub" id="kpi-battery-sub">fleet average</div>
            </div>
        </div>

        <!-- SOAR Panel -->
        <div class="soar-panel">
            <div class="soar-title">⚡ COMMAND & CONTROL</div>
            <select id="soar-target" style="width: 250px;"></select>
            <button class="btn" onclick="renameDevice()">✏ RENAME</button>
            <input type="text" id="soar-message" placeholder="Broadcast message..." onkeypress="if(event.key==='Enter') sendNotify()">
            <button class="btn-primary" onclick="sendNotify()">📡 PUSH NOTIFY</button>
        </div>

        <!-- Main Content -->
        <div class="main-grid">
            <!-- Device Table -->
            <div class="panel">
                <div class="panel-title">🎯 TARGETS</div>
                <div class="table-wrap">
                    <table id="device-table">
                        <thead>
                            <tr>
                                <th>TARGET</th><th>ID</th><th>SSID</th><th>IP</th>
                                <th>RSSI</th><th>BATT</th><th>SEC</th><th>AI</th><th>STATUS</th>
                            </tr>
                        </thead>
                        <tbody id="device-table-body"></tbody>
                    </table>
                </div>
            </div>

            <!-- Details Panel -->
            <div class="panel">
                <div class="panel-title">📊 TARGET PROFILE</div>
                <div id="details-content">
                    <p style="text-align:center; color: var(--text-dim); margin-top: 50px;">Select a target from the table</p>
                </div>
            </div>
        </div>

        <!-- Event Log -->
        <div class="panel">
            <div class="panel-title">📜 SYSTEM EVENTS & ALERTS</div>
            <div class="event-log" id="event-log"></div>
        </div>
    </div>

    <!-- Footer -->
    <div class="footer">
        <div><strong>NetAgent Android Endpoint Security & Anomaly Detection</strong></div>
        <div class="dev">Developed by Ali Derouiche | Cybersecurity R&D Engineer</div>
        <div class="corp">L'epi D'or 2026</div>
    </div>

    <!-- Modal for Full Details -->
    <div class="modal-overlay" id="details-modal">
        <div class="modal-content">
            <div class="modal-header">
                <h2 id="details-modal-title">📊 TARGET PROFILE</h2>
                <button class="modal-close" onclick="closeDetailsModal()">✖</button>
            </div>
            <div id="full-details-content"></div>
        </div>
    </div>

    <!-- Modal for Apps -->
    <div class="modal-overlay" id="app-modal">
        <div class="modal-content">
            <div class="modal-header">
                <h2>📋 Applications Installées - <span id="modal-device-name"></span></h2>
                <button class="modal-close" onclick="closeAppModal()">✖</button>
            </div>
            <input type="text" placeholder="🔍 Rechercher..." oninput="filterApps(this.value)" style="width:100%; padding:10px; margin-bottom:15px; background:var(--bg-table); border:1px solid #2d3436; color:var(--text-main); border-radius:4px;">
            <div class="modal-tabs">
                <div class="modal-tab active" onclick="switchTab('system')">⚙️ APPLICATIONS SYSTÈME</div>
                <div class="modal-tab" onclick="switchTab('user')">📱 APPLICATIONS UTILISATEUR</div>
            </div>
            <div id="app-system-container" class="table-wrap" style="max-height: 400px;">
                <table>
                    <thead><tr><th>NOM APP</th><th>PACKAGE</th><th>VERSION</th><th>INSTALLÉE</th><th>SOURCE</th><th>SIDELOAD</th></tr></thead>
                    <tbody id="app-system-body"></tbody>
                </table>
            </div>
            <div id="app-user-container" class="table-wrap" style="display:none; max-height: 400px;">
                <table>
                    <thead><tr><th>NOM APP</th><th>PACKAGE</th><th>VERSION</th><th>INSTALLÉE</th><th>SOURCE</th><th>SIDELOAD</th></tr></thead>
                    <tbody id="app-user-body"></tbody>
                </table>
            </div>
        </div>
    </div>

    <!-- Modal for AI Chat -->
    <div class="modal-overlay" id="chat-modal">
        <div class="modal-content" style="max-width: 800px;">
            <div class="modal-header">
                <h2>🧠 AI SOC ANALYST CHAT</h2>
                <button class="modal-close" onclick="closeChat()">✖</button>
            </div>
            <div class="chat-box" id="chat-history"></div>
            <div class="chat-input">
                <input type="text" id="chat-input" placeholder="Posez votre question..." style="flex-grow:1; padding:10px; background:var(--bg-table); border:1px solid #2d3436; color:var(--text-main); border-radius:4px;" onkeypress="if(event.key==='Enter') sendChat()">
                <button class="btn-primary" onclick="sendChat()">Envoyer</button>
            </div>
        </div>
    </div>

    <script>
        let allDevices = [];
        let allEvents = [];
        let aiStates = {};
        let newAppEvents = [];
        let selectedDeviceId = null;
        let currentApps = [];
        let detailsModalOpen = false;
        
        const fmtTime = (ts) => ts ? new Date(ts * 1000).toLocaleTimeString('fr-FR') : '-';
        const fmtDate = (ts) => ts ? new Date(ts * 1000).toLocaleString('fr-FR') : '-';
        const getDevName = (d) => d._displayName || (d.deviceModel && d.deviceModel !== "?" ? d.deviceModel : d.deviceId.substring(0, 8));
        
        function rssiColor(r) {
            if (r >= -50) return '#00ff41';
            if (r >= -60) return '#82e0aa';
            if (r >= -67) return '#f1c40f';
            if (r >= -75) return '#e67e22';
            return '#ff003c';
        }
        function batColor(l, c) {
            if (c) return '#00f0ff';
            if (l >= 60) return '#00ff41';
            if (l >= 30) return '#f1c40f';
            if (l >= 15) return '#e67e22';
            return '#ff003c';
        }
        function pctDisplay(v) {
            if (v === null || v === undefined || v === -1) return "N/A";
            return v + "%";
        }
        function mbDisplay(v) {
            if (v === null || v === undefined || v < 0) return "—";
            if (v >= 1024) return (v/1024).toFixed(1) + " GB";
            return v + " MB";
        }
        function fmtElapsed(sec) {
            if (!sec) return "—";
            if (sec < 60) return Math.floor(sec) + "s";
            if (sec < 3600) return Math.floor(sec / 60) + "min";
            return Math.floor(sec / 3600) + "h";
        }
        function boolBadge(v, trueTxt="● ACTIVE", falseTxt="○ INACTIVE", noneTxt="— N/A") {
            if (v === null || v === undefined) return `<span style="color:var(--text-dim)">${noneTxt}</span>`;
            return v ? `<span style="color:var(--accent-green)">${trueTxt}</span>` : `<span style="color:var(--text-dim)">${falseTxt}</span>`;
        }

        function showToast(msg, type='success') {
            const t = document.createElement('div');
            t.className = 'toast';
            t.style.borderLeftColor = type === 'success' ? 'var(--accent-green)' : 'var(--accent-red)';
            t.innerText = msg;
            document.getElementById('toast-container').appendChild(t);
            setTimeout(() => t.remove(), 3000);
        }

        async function fetchData() {
            try {
                const res = await fetch('/api/data');
                if(res.status === 401) { window.location.href = '/login'; return; }
                const data = await res.json();
                
                allDevices = data.devices.map(d => {
                    d._displayName = data.names[d.deviceId] || getDevName(d);
                    return d;
                });
                allEvents = data.events;
                aiStates = data.ai_states;
                newAppEvents = data.new_apps;
                
                document.getElementById('ai-status').innerHTML = data.ai_enabled ? '● AI ACTIVE' : '● AI OFFLINE';
                document.getElementById('ai-status').style.color = data.ai_enabled ? 'var(--accent-green)' : 'var(--accent-red)';
                
                updateUI();
            } catch (e) { console.error("Fetch error:", e); }
        }

        function updateUI() {
            const now = Date.now() / 1000;
            const online = allDevices.filter(d => now - d.received_at <= 60);
            const alerts = allDevices.filter(d => d.rule_alerts && d.rule_alerts.length > 0);
            const aiAnoms = allDevices.filter(d => aiStates[d.deviceId]);
            const hotspots = allDevices.filter(d => d.isHotspotEnabled);
            const batVals = allDevices.filter(d => typeof d.batteryLevel === 'number').map(d => d.batteryLevel);
            const avgBat = batVals.length > 0 ? Math.round(batVals.reduce((a,b) => a+b, 0) / batVals.length) : null;

            document.getElementById('kpi-total').innerText = allDevices.length;
            document.getElementById('kpi-online').innerText = online.length;
            document.getElementById('kpi-alerts').innerText = alerts.length;
            document.getElementById('kpi-ai').innerText = aiAnoms.length;
            document.getElementById('kpi-hotspot').innerText = hotspots.length;
            document.getElementById('kpi-battery').innerText = avgBat !== null ? avgBat + '%' : '—';

            const soarSel = document.getElementById('soar-target');
            const currentVal = soarSel.value;
            soarSel.innerHTML = '';
            allDevices.forEach(d => {
                const opt = document.createElement('option');
                opt.value = d.deviceId;
                opt.innerText = `${d._displayName} (${d.deviceId.substring(0,8)})`;
                soarSel.appendChild(opt);
            });
            if(currentVal) soarSel.value = currentVal;

            const tbody = document.getElementById('device-table-body');
            tbody.innerHTML = '';
            allDevices.forEach(d => {
                const elapsed = now - d.received_at;
                const isOnline = elapsed <= 60;
                const alerts = d.rule_alerts || [];
                const hasCrit = alerts.some(a => a.includes("rooté") || a.includes("MAC") || a.includes("rogue AP"));
                const hasWarn = alerts.length > 0 && !hasCrit;
                const hasAi = aiStates[d.deviceId];
                
                const tr = document.createElement('tr');
                tr.onclick = () => selectDevice(d.deviceId);
                if (d.deviceId === selectedDeviceId) tr.classList.add('selected');
                
                tr.innerHTML = `
                    <td style="color:#fff; font-weight:bold;">${d._displayName}</td>
                    <td style="color:var(--text-dim);">${d.deviceId.substring(0,8)}</td>
                    <td>${d.ssid || '-'}</td>
                    <td>${d.ipAddress || '-'}</td>
                    <td style="color:${rssiColor(d.rssiDbm)};">${d.rssiDbm || '-'}</td>
                    <td style="color:${batColor(d.batteryLevel, d.isCharging)};">${d.batteryLevel || '-'}%</td>
                    <td class="${hasCrit ? 'sec-critical' : hasWarn ? 'sec-warning' : 'sec-safe'}">${hasCrit ? '🚨' : hasWarn ? '⚠️' : '🛡️'}</td>
                    <td style="color:${hasAi ? 'var(--accent-purple)' : 'var(--text-dim)'};">${hasAi ? '🧠' : '✓'}</td>
                    <td class="${isOnline ? 'status-online' : 'status-offline'}">${isOnline ? '🟢' : '🔴'}</td>
                `;
                tbody.appendChild(tr);
            });

            const logDiv = document.getElementById('event-log');
            logDiv.innerHTML = '';
            allEvents.slice(0, 50).forEach(e => {
                const div = document.createElement('div');
                div.className = 'event-line';
                const devName = e.device_id !== "SYSTEM" ? (allDevices.find(d=>d.deviceId===e.device_id)?._displayName || e.device_id.substring(0,8)) : "SYSTEM";
                div.innerHTML = `<span class="event-time">[${fmtTime(e.timestamp)}] [${devName}]</span> <span class="event-${e.severity}">${e.description}</span>`;
                logDiv.appendChild(div);
            });

            if (selectedDeviceId) {
                updateDetails();
                if (detailsModalOpen) updateFullDetails();
            }
        }

        function selectDevice(id) {
            selectedDeviceId = id;
            updateDetails();
            document.querySelectorAll('#device-table-body tr').forEach(tr => tr.classList.remove('selected'));
            fetchData(); 
        }

        function updateDetails() {
            const d = allDevices.find(d => d.deviceId === selectedDeviceId);
            if (!d) return;
            
            const now = Date.now() / 1000;
            const elapsed = now - d.received_at;
            const isOnline = elapsed <= 60;
            const alerts = d.rule_alerts || [];
            const aiAlert = aiStates[d.deviceId];
            
            const camInUse = d.isCameraInUse !== undefined ? d.isCameraInUse : (d.cameraInUse || false);
            
            const secText = alerts.length > 0 ? "⚠ " + alerts.join(" | ") + (aiAlert ? " | 🧠 AI ANOMALY" : "") : "✓ SECURE - NO THREATS";
            const secColor = alerts.length > 0 || aiAlert ? "var(--accent-red)" : "var(--accent-green)";

            document.getElementById('details-content').innerHTML = `
                <div style="margin-bottom: 15px; border-bottom: 1px solid var(--border-color); padding-bottom: 10px;">
                    <h3 style="font-size:18px; color:#fff; margin-bottom:5px;">${d._displayName}</h3>
                    <div style="font-size:11px; color:var(--text-dim); margin-bottom:5px;">ID: ${d.deviceId.substring(0,20)} // MODEL: ${d.deviceModel || '?'}</div>
                    <div style="font-size:14px; font-weight:bold; color:${isOnline ? 'var(--accent-green)' : 'var(--accent-red)'};">${isOnline ? '● ONLINE' : '● OFFLINE'}</div>
                </div>
                
                <div class="panel-title">NETWORK INTEL</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">SSID</div><div class="detail-value">${d.ssid || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">MAC ADDR</div><div class="detail-value">${d.macAddress || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">IP ADDR</div><div class="detail-value">${d.ipAddress || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">GATEWAY</div><div class="detail-value">${d.gatewayIp || '—'}</div></div>
                </div>

                <div class="panel-title" style="margin-top:15px;">SYSTEM & SECURITY</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">ROOT STATUS</div><div class="detail-value ${d.isRooted ? 'badge-danger' : 'badge-active'}">${d.isRooted ? '⚠ ROOTED' : '✓ CLEAN'}</div></div>
                    <div class="detail-section"><div class="detail-label">VPN</div><div class="detail-value ${d.isVpnActive ? 'badge-active' : 'badge-inactive'}">${d.isVpnActive ? '● ACTIVE' : '○ INACTIVE'}</div></div>
                    <div class="detail-section"><div class="detail-label">HOTSPOT</div><div class="detail-value ${d.isHotspotEnabled ? 'badge-active' : 'badge-inactive'}">${d.isHotspotEnabled ? '● ACTIVE' : '○ INACTIVE'}</div></div>
                    <div class="detail-section"><div class="detail-label">BLUETOOTH</div><div class="detail-value ${d.isBluetoothEnabled ? 'badge-active' : 'badge-inactive'}">${d.isBluetoothEnabled ? '● ACTIVE' : '○ INACTIVE'}</div></div>
                </div>

                <div class="panel-title" style="margin-top:15px;">PRIVACY & SENSORS</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">CAMERA</div><div class="detail-value ${camInUse ? 'badge-danger' : 'badge-active'}">${camInUse ? '🔴 IN USE' : '🟢 FREE'}</div></div>
                    <div class="detail-section"><div class="detail-label">NFC</div><div class="detail-value ${d.isNfcEnabled ? 'badge-active' : 'badge-inactive'}">${d.isNfcEnabled ? '● ENABLED' : '○ DISABLED'}</div></div>
                    <div class="detail-section"><div class="detail-label">GPS</div><div class="detail-value ${d.isGpsEnabled ? 'badge-active' : 'badge-inactive'}">${d.isGpsEnabled ? '● ACTIVE' : '○ INACTIVE'}</div></div>
                    <div class="detail-section"><div class="detail-label">SCREEN</div><div class="detail-value ${d.isScreenOn ? 'badge-active' : 'badge-inactive'}">${d.isScreenOn ? '● ON' : '○ OFF'}</div></div>
                </div>

                <div class="panel-title" style="margin-top:15px;">APPLICATION INVENTORY</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">TOTAL APPS</div><div class="detail-value">${(d.apps || []).length}</div></div>
                    <div class="detail-section"><div class="detail-label">SIDELOADED</div><div class="detail-value">${(d.apps || []).filter(a => !a.isSystemApp && !a.installerPackageName).length}</div></div>
                </div>
                <button class="btn-primary" style="width:100%; margin-top:10px; margin-bottom:10px;" onclick="openAppModal('${d.deviceId}')">📜 VIEW FULL APP LIST</button>
                <button class="btn-primary" style="width:100%; margin-bottom:10px;" onclick="openDetailsModal()">🔍 EXPAND DETAILS</button>
                <button class="btn-primary" style="width:100%;" onclick="openChat()">💬 AI SOC ANALYST</button>
            `;
        }

        function openDetailsModal() {
            detailsModalOpen = true;
            updateFullDetails();
            document.getElementById('details-modal').style.display = 'flex';
        }
        function closeDetailsModal() {
            detailsModalOpen = false;
            document.getElementById('details-modal').style.display = 'none';
        }

        function updateFullDetails() {
            const d = allDevices.find(d => d.deviceId === selectedDeviceId);
            if (!d) return;

            const camInUse = d.isCameraInUse !== undefined ? d.isCameraInUse : (d.cameraInUse || false);
            const apps = d.apps || [];
            const now_ms = Date.now();
            const sideloaded_apps = apps.filter(a => !a.isSystemApp && !a.installerPackageName);
            const recent_apps = apps.filter(a => a.firstInstallTime && (now_ms - a.firstInstallTime <= (48 * 3600 * 1000)));
            let last_new_app = "—";
            const devNewApps = newAppEvents.find(e => e.device_id === d.deviceId);
            if (devNewApps) last_new_app = devNewApps.app_name;

            document.getElementById('details-modal-title').innerText = `📊 TARGET PROFILE: ${d._displayName}`;
            
            document.getElementById('full-details-content').innerHTML = `
                <div style="margin-bottom: 15px; color:var(--text-dim); font-size:12px;">
                    ID: ${d.deviceId} // MODEL: ${d.deviceModel || '?'}
                </div>

                <div class="panel-title">NETWORK INTEL</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">SSID</div><div class="detail-value">${d.ssid || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">MAC ADDR</div><div class="detail-value">${d.macAddress || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">IP ADDR</div><div class="detail-value">${d.ipAddress || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">GATEWAY</div><div class="detail-value">${d.gatewayIp || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">DNS SRV</div><div class="detail-value">${(d.dnsServers || []).join(', ') || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">NET TYPE</div><div class="detail-value">${d.networkType || '—'}</div></div>
                </div>

                <div class="panel-title" style="margin-top:15px;">SYSTEM & SECURITY</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">ROOT STATUS</div><div class="detail-value ${d.isRooted ? 'badge-danger' : 'badge-active'}">${d.isRooted ? '⚠ ROOTED' : '✓ CLEAN'}</div></div>
                    <div class="detail-section"><div class="detail-label">VPN</div><div class="detail-value">${boolBadge(d.isVpnActive)}</div></div>
                    <div class="detail-section"><div class="detail-label">BLUETOOTH</div><div class="detail-value">${boolBadge(d.isBluetoothEnabled)}</div></div>
                    <div class="detail-section"><div class="detail-label">GPS</div><div class="detail-value">${boolBadge(d.isGpsEnabled)}</div></div>
                    <div class="detail-section"><div class="detail-label">HOTSPOT</div><div class="detail-value">${boolBadge(d.isHotspotEnabled)}</div></div>
                    <div class="detail-section"><div class="detail-label">POWER SAVE</div><div class="detail-value">${boolBadge(d.isPowerSaveMode)}</div></div>
                    <div class="detail-section"><div class="detail-label">SILENT MODE</div><div class="detail-value">${boolBadge(d.isRingerSilent, "● MUTED", "○ RINGING")}</div></div>
                </div>

                <div class="panel-title" style="margin-top:15px;">DEVICE STATE & METRICS</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">AIRPLANE MODE</div><div class="detail-value">${boolBadge(d.isAirplaneModeEnabled)}</div></div>
                    <div class="detail-section"><div class="detail-label">MOBILE DATA</div><div class="detail-value">${boolBadge(d.isMobileDataEnabled)}</div></div>
                    <div class="detail-section"><div class="detail-label">SCREEN STATE</div><div class="detail-value">${boolBadge(d.isScreenOn, "● ON", "○ OFF")}</div></div>
                    <div class="detail-section"><div class="detail-label">BRIGHTNESS</div><div class="detail-value">${pctDisplay(d.screenBrightnessPercent)}</div></div>
                    <div class="detail-section"><div class="detail-label">VOLUME</div><div class="detail-value">${pctDisplay(d.mediaVolumePercent)}</div></div>
                    <div class="detail-section"><div class="detail-label">FREE STORAGE</div><div class="detail-value">${pctDisplay(d.freeStoragePercent)}</div></div>
                </div>

                <div class="panel-title" style="margin-top:15px;">APPLICATION INVENTORY</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">TOTAL APPS</div><div class="detail-value">${apps.length}</div></div>
                    <div class="detail-section"><div class="detail-label">SIDELOADED</div><div class="detail-value">${sideloaded_apps.length}</div></div>
                    <div class="detail-section"><div class="detail-label">RECENT INSTALLS</div><div class="detail-value">${recent_apps.length}</div></div>
                    <div class="detail-section"><div class="detail-label">LAST NEW APP</div><div class="detail-value">${last_new_app}</div></div>
                </div>

                <div class="panel-title" style="margin-top:15px;">PRIVACY & SENSORS</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">CAMERA</div><div class="detail-value ${camInUse ? 'badge-danger' : 'badge-active'}">${camInUse ? '🔴 IN USE' : '🟢 FREE'}</div></div>
                    <div class="detail-section"><div class="detail-label">NFC</div><div class="detail-value">${boolBadge(d.isNfcEnabled, "● ENABLED", "○ DISABLED", "— NO CHIP")}</div></div>
                    <div class="detail-section"><div class="detail-label">ACCELEROMETER</div><div class="detail-value">${boolBadge(d.hasAccelerometer, "✓ PRESENT", "✗ ABSENT")}</div></div>
                    <div class="detail-section"><div class="detail-label">GYROSCOPE</div><div class="detail-value">${boolBadge(d.hasGyroscope, "✓ PRESENT", "✗ ABSENT")}</div></div>
                    <div class="detail-section"><div class="detail-label">PROXIMITY</div><div class="detail-value">${boolBadge(d.hasProximitySensor, "✓ PRESENT", "✗ ABSENT")}</div></div>
                    <div class="detail-section"><div class="detail-label">LIGHT SENSOR</div><div class="detail-value">${boolBadge(d.hasLightSensor, "✓ PRESENT", "✗ ABSENT")}</div></div>
                </div>

                <div class="panel-title" style="margin-top:15px;">OS & BUILD</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">API LEVEL</div><div class="detail-value">${d.apiLevel || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">SECURITY PATCH</div><div class="detail-value">${d.securityPatch || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">BUILD NUMBER</div><div class="detail-value">${d.buildNumber || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">UPTIME</div><div class="detail-value">${fmtElapsed(d.uptimeMillis ? d.uptimeMillis/1000 : 0)}</div></div>
                    <div class="detail-section"><div class="detail-label">ENCRYPTION</div><div class="detail-value">${boolBadge(d.isDeviceEncrypted, "🔒 ENCRYPTED", "⚠ NOT ENCRYPTED", "— UNKNOWN")}</div></div>
                    <div class="detail-section"><div class="detail-label">LOW-RAM DEVICE</div><div class="detail-value">${d.isLowRamDevice ? '⚠ YES' : 'NO'}</div></div>
                </div>

                <div class="panel-title" style="margin-top:15px;">RESOURCES</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">RAM TOTAL</div><div class="detail-value">${mbDisplay(d.totalRamMb)}</div></div>
                    <div class="detail-section"><div class="detail-label">RAM AVAILABLE</div><div class="detail-value">${mbDisplay(d.availableRamMb)}</div></div>
                    <div class="detail-section"><div class="detail-label">STORAGE TOTAL</div><div class="detail-value">${mbDisplay(d.totalStorageMb)}</div></div>
                    <div class="detail-section"><div class="detail-label">STORAGE USED</div><div class="detail-value">${mbDisplay(d.usedStorageMb)}</div></div>
                </div>

                <div class="panel-title" style="margin-top:15px;">EXTENDED NETWORK</div>
                <div class="details-grid">
                    <div class="detail-section"><div class="detail-label">WIFI CHANNEL</div><div class="detail-value">${d.wifiChannel || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">HIDDEN SSID</div><div class="detail-value">${d.isHiddenSsid ? '⚠ YES' : (d.isHiddenSsid === false ? 'NO' : '—')}</div></div>
                    <div class="detail-section"><div class="detail-label">CHARGER TYPE</div><div class="detail-value">${d.chargerType || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">SIM STATE</div><div class="detail-value">${d.simState || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">CARRIER</div><div class="detail-value">${d.carrierName || '—'}</div></div>
                    <div class="detail-section"><div class="detail-label">ROAMING</div><div class="detail-value">${d.isRoaming ? '⚠ YES' : (d.isRoaming === false ? 'NO' : '—')}</div></div>
                </div>
            `;
        }

        async function sendNotify() {
            const id = document.getElementById('soar-target').value;
            const msg = document.getElementById('soar-message').value;
            if(!id || !msg) return showToast('Select target and type message', 'error');
            await fetch('/api/command', {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({deviceId: id, type: 'notify', message: `ADMIN BROADCAST: ${msg}`})
            });
            document.getElementById('soar-message').value = '';
            showToast('Command queued successfully!');
        }

        async function renameDevice() {
            const id = document.getElementById('soar-target').value;
            if(!id) return;
            const newName = prompt("New alias:");
            if(newName) {
                await fetch('/api/rename', {
                    method: 'POST', headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({deviceId: id, newName: newName})
                });
                fetchData();
                showToast('Device renamed!');
            }
        }

        function openAppModal(id) {
            const d = allDevices.find(d => d.deviceId === id);
            if(!d || !d.apps) return;
            currentApps = d.apps;
            document.getElementById('modal-device-name').innerText = d._displayName;
            renderApps('');
            document.getElementById('app-modal').style.display = 'flex';
        }
        function closeAppModal() { document.getElementById('app-modal').style.display = 'none'; }
        function switchTab(tab) {
            document.querySelectorAll('.modal-tab').forEach(t => t.classList.remove('active'));
            if(tab === 'system') {
                document.querySelector('.modal-tab:nth-child(1)').classList.add('active');
                document.getElementById('app-system-container').style.display = 'block';
                document.getElementById('app-user-container').style.display = 'none';
            } else {
                document.querySelector('.modal-tab:nth-child(2)').classList.add('active');
                document.getElementById('app-system-container').style.display = 'none';
                document.getElementById('app-user-container').style.display = 'block';
            }
        }
        function filterApps(text) { renderApps(text); }
        function renderApps(filter) {
            const sysBody = document.getElementById('app-system-body');
            const userBody = document.getElementById('app-user-body');
            sysBody.innerHTML = ''; userBody.innerHTML = '';
            currentApps.forEach(a => {
                if(filter && !a.appName.toLowerCase().includes(filter.toLowerCase()) && !a.packageName.toLowerCase().includes(filter.toLowerCase())) return;
                const isSystem = a.isSystemApp;
                const installer = a.installerPackageName || '—';
                const sideloaded = !isSystem && installer === '—';
                const installDate = a.firstInstallTime ? fmtDate(a.firstInstallTime / 1000) : '—';
                const row = `<tr>
                    <td style="color:${isSystem ? '#82e0aa' : 'var(--accent-cyan)'}; ${sideloaded ? 'color:var(--accent-red); font-weight:bold;' : ''}">${a.appName || '?'}</td>
                    <td>${a.packageName || '?'}</td><td>${a.versionName || '—'}</td><td>${installDate}</td><td>${installer}</td>
                    <td style="color:${sideloaded ? 'var(--accent-red)' : 'var(--accent-green)'}">${sideloaded ? '⚠ OUI' : '✓ NON'}</td>
                </tr>`;
                if(isSystem) sysBody.innerHTML += row; else userBody.innerHTML += row;
            });
        }

        function openChat() {
            document.getElementById('chat-modal').style.display = 'flex';
            document.getElementById('chat-history').innerHTML = '<div class="chat-msg" style="color:var(--accent-cyan); font-weight:bold;">Analyste IA:</div><div class="chat-msg">Bonjour ! Je suis NetAgent-AI. Posez-moi une question sur la sécurité de votre flotte.</div>';
        }
        function closeChat() { document.getElementById('chat-modal').style.display = 'none'; }
        async function sendChat() {
            const input = document.getElementById('chat-input');
            const msg = input.value.trim();
            if(!msg) return;
            const history = document.getElementById('chat-history');
            history.innerHTML += `<div class="chat-msg" style="color:var(--accent-green); font-weight:bold;">Vous:</div><div class="chat-msg">${msg}</div>`;
            input.value = '';
            history.innerHTML += `<div id="thinking" class="chat-msg" style="color:var(--text-dim); font-style:italic;">Système: Réflexion en cours...</div>`;
            history.scrollTop = history.scrollHeight;

            try {
                const res = await fetch('/api/llm_analyze', {
                    method: 'POST', headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({question: msg})
                });
                const data = await res.json();
                document.getElementById('thinking').remove();
                if(data.response) {
                    history.innerHTML += `<div class="chat-msg" style="color:var(--accent-cyan); font-weight:bold;">Analyste IA:</div><div class="chat-msg">${data.response.replace(/\\n/g, '<br>')}</div>`;
                } else {
                    history.innerHTML += `<div class="chat-msg" style="color:var(--accent-red);">Erreur: ${data.error}</div>`;
                }
                history.scrollTop = history.scrollHeight;
            } catch(e) {
                document.getElementById('thinking').remove();
                history.innerHTML += `<div class="chat-msg" style="color:var(--accent-red);">Erreur de connexion.</div>`;
            }
        }

        // Init
        setInterval(fetchData, 2000);
        fetchData();
    </script>
</body>
</html>
"""

@app.route("/")
@login_required
def index():
    return render_template_string(HTML_TEMPLATE)

# ===========================================================================
# Entrée
# ===========================================================================
def main():
    load_device_names()
    load_app_baseline()

    if AI_ENABLED:
        ai_thread = threading.Thread(target=ai_background_worker, daemon=True)
        ai_thread.start()

    print(f"[*] NetAgent Web Dashboard démarré sur http://0.0.0.0:{PORT}")
    print(f"[*] Login: {WEB_USER} / {WEB_PASS}")
    app.run(host=HOST, port=PORT, debug=False, threaded=True)

if __name__ == "__main__":
    main()