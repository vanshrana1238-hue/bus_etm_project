"""Layer 2 tests. Run with:  python -m pytest -v"""
import hashlib
import hmac
import json

import pyotp
import pytest

from etm_store import PersistentETMSystem, SampleFareCalculator
from security import (AccessDeniedError, CryptoVerificationError, LimitExceededError, PaymentMode,
                      ReplayAttackError, Role, SyncRequiredError, ValidationSecurityError)

NOW = 1_798_700_000
PW = "StrongDevKeystore#2026"
CARD, CASH = PaymentMode.SMART_CARD, PaymentMode.CASH


def boot(path, at=NOW):
    return PersistentETMSystem(str(path / "t.db"), str(path / "keystore.enc"), PW, rtc=lambda: at)


@pytest.fixture
def shop(tmp_path):
    s = boot(tmp_path)
    s.sync_with_server([], NOW)
    s.register_staff("ram", Role.CONDUCTOR, "ConductorPass#1")
    s.register_staff("depot", Role.DEPOT, "DepotPass#2026")
    s.provision_device(s.login("depot", "DepotPass#2026"), "CARD-101", "SMART_CARD", 50_000)
    ram = s.login("ram", "ConductorPass#1")
    return s, ram, s.open_shift(ram, "NH44-DEL-AMB"), tmp_path


def card_sale(s, ram, sh, **kw):
    return s.sell(ram, sh, "PANIPAT", "KARNAL", 1, 0, CARD, "CARD-101", **kw)


def test_fares():
    calc = SampleFareCalculator()
    assert calc.quote("NH44-DEL-AMB", "PANIPAT", "KARNAL", 1, 1)["total_paise"] == 6_750
    assert CARD not in calc.quote("NH44-DEL-AMB", "DELHI_ISBT", "AMBALA_CANTT", 1, 0)["modes"]
    with pytest.raises(ValidationSecurityError):
        calc.quote("NH44-DEL-AMB", "KARNAL", "PANIPAT", 1, 0)


def test_restart_keeps_everything(shop):
    s, ram, sh, path = shop
    s.sell(ram, sh, "SONIPAT", "PANIPAT", 2, 0, CASH)
    card_sale(s, ram, sh)
    s.close()
    s = boot(path, NOW + 60)
    ram = s.login("ram", "ConductorPass#1")
    assert s.load_device("CARD-101").balance_paise == 45_500
    assert s.verify_storage()["total_records"] == 2
    card_sale(s, ram, sh)
    assert s.close_shift(ram, sh)["total_paise"] == 19_000


def test_crash_mid_payment_changes_nothing(shop, monkeypatch):
    s, ram, sh, _ = shop
    monkeypatch.setattr(s, "_add_to_shift", lambda *a: (_ for _ in ()).throw(RuntimeError("crash")))
    with pytest.raises(RuntimeError):
        card_sale(s, ram, sh)
    assert s.load_device("CARD-101").balance_paise == 50_000
    assert s.verify_storage()["total_records"] == 0


def test_double_press_charges_once(shop):
    s, ram, sh, _ = shop
    first = card_sale(s, ram, sh, request_id="REQ-00000001")
    assert card_sale(s, ram, sh, request_id="REQ-00000001") == first
    assert s.load_device("CARD-101").balance_paise == 45_500
    with pytest.raises(ReplayAttackError):
        s.sell(ram, sh, "PANIPAT", "KARNAL", 2, 0, CARD, "CARD-101", request_id="REQ-00000001")


def test_edited_balance_detected(shop):
    s = shop[0]
    s.conn.execute("UPDATE state SET value=replace(value,'50000','99999') WHERE key='device:CARD-101'")
    with pytest.raises(CryptoVerificationError, match="edited"):
        s.load_device("CARD-101")


def test_old_balance_put_back_detected(shop):
    s, ram, sh, _ = shop
    old = s.conn.execute("SELECT * FROM state WHERE key='device:CARD-101'").fetchone()
    card_sale(s, ram, sh)
    s.conn.execute("INSERT OR REPLACE INTO state VALUES (?,?,?)", old)
    with pytest.raises(ReplayAttackError, match="rolled back"):
        s.load_device("CARD-101")


def test_deleted_latest_ticket_blocks_startup(shop):
    s, ram, sh, path = shop
    card_sale(s, ram, sh)
    s.conn.execute("DELETE FROM ledger")
    s.close()
    with pytest.raises(CryptoVerificationError, match="missing"):
        boot(path)


def test_restart_does_not_reset_24_hour_rule_or_accept_old_clock(shop):
    s, ram, sh, path = shop
    s.close()
    late = boot(path, NOW + 25 * 3600)
    with pytest.raises(SyncRequiredError, match="24 hours"):
        card_sale(late, late.login("ram", "ConductorPass#1"), sh)
    late.close()
    back = boot(path, NOW - 3600)
    with pytest.raises(SyncRequiredError, match="unreliable"):
        card_sale(back, back.login("ram", "ConductorPass#1"), sh)


def test_lockout_survives_restart(shop):
    s, _, _, path = shop
    for _ in range(5):
        with pytest.raises(AccessDeniedError):
            s.login("ram", "wrong-password")
    s.close()
    with pytest.raises(AccessDeniedError, match="locked"):
        boot(path).login("ram", "ConductorPass#1")


def test_wrong_password_and_lost_files(shop):
    s, _, _, path = shop
    s.close()
    with pytest.raises(CryptoVerificationError, match="unlock"):
        PersistentETMSystem(str(path / "t.db"), str(path / "keystore.enc"), "WrongPassword#999")
    (path / "t.db").unlink()
    with pytest.raises(CryptoVerificationError, match="missing or reset"):
        boot(path)


def test_limits_blocklist_and_roles(shop):
    s, ram, sh, _ = shop
    with pytest.raises(LimitExceededError):
        s.sell(ram, sh, "DELHI_ISBT", "AMBALA_CANTT", 1, 0, CARD, "CARD-101")
    with pytest.raises(AccessDeniedError):
        s.top_up(ram, "CARD-101", "TOP-1", 100)
    s.sync_with_server(["CARD-101"], NOW + 1)
    with pytest.raises(AccessDeniedError, match="blocklist"):
        card_sale(s, ram, sh)


def webhook(s, order, event="evt_1"):
    body = json.dumps({"payload": {"payment": {"entity": {
        "id": "pay_" + order["order_id"], "order_id": order["order_id"],
        "amount": order["quote"]["total_paise"], "status": "captured"}}}}).encode()
    secret = s.keys.get_or_create_master_secret("RAZORPAY_WEBHOOK_SECRET")
    return body, hmac.new(secret, body, hashlib.sha256).hexdigest(), event


def test_upi_pending_paid_once(shop):
    s, ram, sh, _ = shop
    order = s.create_upi_order(ram, sh, "DELHI_ISBT", "AMBALA_CANTT", 1, 0, "USER-1")
    with pytest.raises(ValidationSecurityError, match="pending"):
        s.close_shift(ram, sh)
    body, sig, event = webhook(s, order)
    with pytest.raises(CryptoVerificationError):
        s.confirm_upi(body, "0" * 64, event)
    assert s.confirm_upi(body, sig, event)["status"] == "PAID"
    assert s.confirm_upi(body, sig, "evt_2")["status"] == "PAID"
    assert s.close_shift(ram, sh)["digital_paise"] == 24_000


def test_upi_paid_after_cancel_is_flagged(shop):
    s, ram, sh, _ = shop
    order = s.create_upi_order(ram, sh, "PANIPAT", "KARNAL", 1, 0, "USER-1")
    s.cancel_upi_order(ram, sh, order["order_id"])
    assert s.confirm_upi(*webhook(s, order))["status"] == "REFUND_NEEDED"


def test_deleting_tickets_and_marker_blocks_startup(shop):
    s, ram, sh, path = shop
    card_sale(s, ram, sh)
    s.conn.execute("DELETE FROM ledger")
    s.conn.execute("DELETE FROM state WHERE key='head'")
    s.close()
    with pytest.raises(CryptoVerificationError):
        boot(path)


def test_deleting_open_shift_to_hide_cash_blocks_startup(shop):
    s, ram, sh, path = shop
    s.sell(ram, sh, "SONIPAT", "PANIPAT", 1, 0, CASH)
    s.conn.execute("DELETE FROM state WHERE key='open_shift'")
    s.close()
    with pytest.raises(CryptoVerificationError):
        boot(path)


def test_conductor_cannot_create_cards(shop):
    s, ram = shop[0], shop[1]
    with pytest.raises(AccessDeniedError):
        s.provision_device(ram, "CARD-FREE", "SMART_CARD", 50_000)


def test_cards_still_work_after_40_days(shop):
    s, ram, sh, path = shop
    s.close()
    later = NOW + 40 * 86400
    s = boot(path, later)
    s.sync_with_server([], later)
    card_sale(s, s.login("ram", "ConductorPass#1"), sh)


def test_admin_mfa_after_restart(shop):
    s, _, _, path = shop
    secret = s.register_staff("boss", Role.ADMIN, "AdminPass#2026")
    s.close()
    s = boot(path)
    assert s.login("boss", "AdminPass#2026", pyotp.TOTP(secret).now()).role == Role.ADMIN
    assert secret.encode() not in (path / "t.db").read_bytes()