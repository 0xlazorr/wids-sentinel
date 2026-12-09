"""
Tests for DeauthFloodDetector.
"""

from wids.detectors.deauth_flood import DeauthFloodDetector
from wids.core.parser import FrameParser
from wids.core.models import Severity
from tests.conftest import make_deauth


def test_deauth_below_threshold(base_config):
    detector = DeauthFloodDetector(base_config)
    # Threshold is 5. Send 3 frames.
    alerts = []
    for _ in range(3):
        raw = make_deauth("00:11:22:33:44:55", "00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff")
        parsed = FrameParser.parse(raw)
        alerts.extend(detector.process(parsed))

    assert len(alerts) == 0


def test_deauth_burst_triggers_alert(base_config):
    detector = DeauthFloodDetector(base_config)
    alerts = []
    # Send 6 frames (threshold is 5) within the same window
    for _ in range(6):
        raw = make_deauth("00:11:22:33:44:55", "00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff")
        parsed = FrameParser.parse(raw)
        alerts.extend(detector.process(parsed))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_name == "WIDS-RULE-001:DEAUTH_FLOOD"
    assert alert.severity in (Severity.CRITICAL, Severity.HIGH)
    assert alert.bssid == "00:11:22:33:44:55"
    assert alert.target_mac == "aa:bb:cc:dd:ee:ff"
    assert alert.ssid == "Corp_Secure_WiFi"


def test_broadcast_deauth_severity_critical(base_config):
    detector = DeauthFloodDetector(base_config)
    alerts = []
    for _ in range(6):
        raw = make_deauth("00:99:88:77:66:55", "00:99:88:77:66:55", "ff:ff:ff:ff:ff:ff")
        parsed = FrameParser.parse(raw)
        alerts.extend(detector.process(parsed))

    assert len(alerts) == 1
    assert alerts[0].severity == Severity.CRITICAL
    assert alerts[0].details["is_broadcast"] is True


def test_disassoc_respects_own_toggle_and_threshold(base_config):
    from wids.core.models import ParsedFrame, FrameSubtype

    base_config.enable_deauth_detection = False
    base_config.enable_disassoc_detection = True
    base_config.disassoc_threshold_burst = 3
    base_config.disassoc_window_seconds = 2.0

    detector = DeauthFloodDetector(base_config)
    # Deauth frames should be ignored when deauth detection is disabled
    for i in range(6):
        raw = make_deauth("00:11:22:33:44:55", "00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", timestamp=1000.0 + i * 0.01)
        assert detector.process(FrameParser.parse(raw)) == []

    # Disassoc frames should trigger at disassoc_threshold_burst (3)
    alerts = []
    for i in range(3):
        frame = ParsedFrame(
            timestamp=1000.0 + i * 0.05,
            subtype=FrameSubtype.DISASSOC,
            subtype_name="Disassociation",
            addr1="aa:bb:cc:dd:ee:ff",
            addr2="00:11:22:33:44:55",
            addr3="00:11:22:33:44:55",
        )
        alerts.extend(detector.process(frame))

    assert len(alerts) == 1
    assert alerts[0].details["frame_type"] == "Disassoc"
