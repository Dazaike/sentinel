"""Pure helpers for the home network inventory: MAC parsing and the heuristic camera/microphone classification."""
import re

PORTS = (21, 22, 23, 53, 80, 443, 445, 554, 1883, 5000, 7000, 8000, 8008, 8009, 8080, 8443, 8554, 9100, 49152, 62078)

CAMERA_VENDORS = ("hikvision", "dahua", "wyze", "reolink", "amcrest", "ezviz", "foscam", "uniview", "axis communications",
                  "arlo", "ring", "eufy", "anker", "blink", "tuya", "tp-link", "xiaomi", "imou", "lorex", "swann", "hangzhou",
                  "shenzhen")
MIC_VENDORS = ("amazon", "google", "apple", "sonos", "samsung", "meta platforms", "oculus", "bose", "lg electronics", "roku")
HEADSET_VENDORS = ("meta platforms", "oculus")

_CAPTURE_RANK = {"none": 0, "unknown": 1, "microphone": 2, "camera_or_microphone": 3, "camera": 4}
_SEV_RANK = {"info": 0, "low": 1, "med": 2, "high": 3}
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}\Z")


def _match(vendor, names):
    """First name found in ``vendor`` as a whole word (case-insensitive): "ring" must not match "Engineering"."""
    v = vendor.lower()
    return next((n for n in names if re.search(rf"(?<![a-z0-9]){re.escape(n)}(?![a-z0-9])", v)), None)


def classify(device, vendor):
    if device.get("is_self"):
        return {"capture": "none", "severity": "info", "reasons": ["This PC"]}
    ports = set(device.get("open_ports") or ())
    state = {"capture": None, "severity": "info"}
    reasons = []

    def raise_to(capture=None, severity=None):
        if capture and (state["capture"] is None or _CAPTURE_RANK[capture] > _CAPTURE_RANK[state["capture"]]):
            state["capture"] = capture
        if severity and _SEV_RANK[severity] > _SEV_RANK[state["severity"]]:
            state["severity"] = severity

    if ports & {554, 8554}:
        raise_to("camera", "med")
        reasons.append("RTSP video-streaming port open (typical of IP cameras and NVRs)")
    if 23 in ports:
        raise_to(severity="high")
        reasons.append("Telnet open: unencrypted remote login, common on cheap IoT")
    if vendor and _match(vendor, CAMERA_VENDORS):
        raise_to("camera_or_microphone", "low")
        reasons.append(f"Vendor makes IP cameras or generic IoT modules: {vendor}")
    mic = vendor and _match(vendor, MIC_VENDORS)
    if mic:
        raise_to("camera_or_microphone" if mic in HEADSET_VENDORS else "microphone")
        reasons.append(f"Vendor makes smart speakers, TVs, phones or headsets with microphones: {vendor}")
    if ports & {8008, 8009}:
        raise_to("microphone")
        reasons.append("Google Cast receiver (Chromecast, Nest speaker/display, or Cast-enabled TV)")
    if vendor and _match(vendor, ("raspberry pi",)):
        raise_to("unknown")
        reasons.append("General-purpose computer: can run a camera or microphone")
    if device.get("randomized") and not vendor:
        raise_to("unknown")
        reasons.append("Randomized (private) MAC: usually a phone, tablet or laptop; vendor cannot be identified")
    capture = state["capture"] or ("none" if vendor else "unknown")
    return {"capture": capture, "severity": state["severity"], "reasons": reasons}


def norm_mac(s):
    if not isinstance(s, str):
        return None
    m = s.strip().lower().replace("-", ":")
    return m if _MAC.match(m) else None


def oui_of(mac):
    return mac[:8].lower()


def is_randomized(mac):
    return int(mac[0:2], 16) & 0x02 != 0


def is_unicast(mac):
    return int(mac[0:2], 16) & 0x01 == 0 and mac.replace(":", "").strip("0") != ""
