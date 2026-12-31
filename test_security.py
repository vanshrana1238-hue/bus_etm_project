"""Attack tests. Run with:  python -m pytest -v"""
import hashlib
import hmac
import json
import uuid

import pyotp
import pytest
from pydantic import ValidationError

from security import *  # noqa: F403

NOW = 1_798_700_000


@pytest.fixture
def env():
    ks = InMemorySimulatedKeyStore()
    auth = CentralSecurityAuthority(ks)
    clock = ProtectedClock(NOW)
    cipher = DeviceCipher(ks)

    def cert(device_id, kind):
        return auth.issue_device_certificate(device_id, kind, ks.generate_ecdsa_keypair(device_id), NOW)

    etm = ETMSecurityEngine("ETM-HR-01", ks, cert("ETM-HR-01", "ETM"), auth, clock, cipher)
    etm.sync_with_server(auth.publish_signed_blocklist(["STOLEN-CARD-99"], NOW), NOW)
    card = PayerDevice("CARD-101", "SMART_CARD", ks, cert("CARD-101", "SMART_CARD"), auth, 50_000)
    phone = PayerDevice("PHONE-201", "OFFLINE_PHONE", ks, cert("PHONE-201", "OFFLINE_PHONE"), auth, 20_000)
    return dict(ks=ks, auth=auth, clock=clock, cipher=cipher, etm=etm, card=card, phone=phone)


def ticket(tx_id, fare=10_000, mode=PaymentMode.SMART_CARD, payer="CARD-101", passengers=1):
    return TicketRequest(tx_id=tx_id, etm_id="ETM-HR-01", route_code="R1", passenger_count=passengers,
                         fare_paise=fare, payment_mode=mode, payer_id=payer)


def pay(env, req, device="card"):
    etm, payer = env["etm"], env[device]
    challenge, sig = etm.create_payment_challenge(req)
    response = payer.authorize_payment(etm.certificate, challenge, sig, NOW + 1)
    receipt = etm.process_offline_digital_payment(req, response)
    payer.store_etm_receipt(receipt)
    return receipt


def depot_user():
    acm = AccessControlManager()
    acm.register_user("depot_one", Role.DEPOT, "DepotPass#2026")
    return acm.authenticate("depot_one", "DepotPass#2026")


def test_expired_and_revoked_certificates(env):
    auth, cert = env["auth"], env["card"].certificate
    with pytest.raises(CryptoVerificationError, match="expired"):
        auth.verify_device_certificate(cert, NOW + 40 * 86400)
    auth.revoke_device("CARD-101")
    with pytest.raises(CryptoVerificationError, match="revoked"):
        auth.verify_device_certificate(cert, NOW)


def test_key_rotation_revokes_old_key(env):
    env["auth"].rotate_root_key("HQ-ROOT-V2", "v2")
    with pytest.raises(CryptoVerificationError, match="revoked"):
        env["auth"].verify_device_certificate(env["card"].certificate, NOW)


def test_phone_cannot_pretend_to_be_etm(env):
    phone, card = env["phone"], env["card"]
    fake = {"tx_id": "tx-fake-001", "etm_id": "PHONE-201", "nonce": uuid.uuid4().hex,
            "amount_paise": 5_000, "passenger_count": 1, "expires_at": NOW + 30}
    sig = env["ks"].sign_with_key("PHONE-201", canonical_json_bytes(fake))
    with pytest.raises(CryptoVerificationError, match="genuine ETM"):
        card.authorize_payment(phone.certificate, fake, sig, NOW + 1)
    assert card.balance_paise == 50_000


def test_encryption_tamper_and_key_isolation(env):
    cipher = env["cipher"]
    blob = cipher.encrypt_for_device("ETM-HR-01", "P", {"route_code": "R1"}, {"seq": 1})
    with pytest.raises(CryptoVerificationError):
        cipher.decrypt_for_device("ETM-HR-01", "P", blob, {"seq": 2})
    with pytest.raises(CryptoVerificationError):
        cipher.decrypt_for_device("ETM-HR-02", "P", blob, {"seq": 1})


def test_sensitive_fields_blocked(env):
    for name in ("aadhaar", "cvv", "upi_pin", "card_number"):
        with pytest.raises(ValidationSecurityError, match="Data minimisation"):
            env["cipher"].encrypt_for_device("ETM-HR-01", "P", {name: "123"}, {})


def test_interrupted_tap_retry_charges_once_and_replay_fails(env):
    etm, card = env["etm"], env["card"]
    req = ticket("tx-tap-0001")
    challenge, sig = etm.create_payment_challenge(req)
    card.authorize_payment(etm.certificate, challenge, sig, NOW + 1)  # reply gets lost
    challenge2, sig2 = etm.create_payment_challenge(req)              # tap again
    response = card.authorize_payment(etm.certificate, challenge2, sig2, NOW + 2)
    etm.process_offline_digital_payment(req, response)
    assert card.balance_paise == 40_000

    other = ticket("tx-tap-0002")
    etm.create_payment_challenge(other)
    with pytest.raises(ReplayAttackError):
        etm.process_offline_digital_payment(other, response)


def test_duplicate_topup_and_max_balance(env):
    ks, card = env["ks"], env["card"]
    payload = {"action": "TOPUP", "device_id": "CARD-101", "topup_id": "TOP-01", "amount_paise": 5_000}
    sig = ks.sign_with_key("HQ-ROOT-V1", canonical_json_bytes(payload))
    with pytest.raises(LimitExceededError):
        card.apply_signed_topup("TOP-01", 5_000, sig)
    card.balance_paise = 40_000
    assert card.apply_signed_topup("TOP-01", 5_000, sig) == 45_000
    with pytest.raises(ReplayAttackError):
        card.apply_signed_topup("TOP-01", 5_000, sig)


@pytest.mark.parametrize("fare", [0, -100, 200_100])
def test_bad_amounts_rejected(fare):
    with pytest.raises(ValidationError):
        ticket("tx-bad-amt", fare=fare)


def test_offline_limits(env):
    with pytest.raises(LimitExceededError, match="Rs 50"):
        pay(env, ticket("tx-phone-big", 5_100, PaymentMode.OFFLINE_PHONE, "PHONE-201"), "phone")
    with pytest.raises(LimitExceededError, match="Rs 200"):
        pay(env, ticket("tx-card-big", 20_100))


def test_etm_enforces_limit_even_if_phone_app_is_hacked(env):
    env["phone"].config = SecurityConfig(offline_phone_tx_cap_paise=100_000)
    with pytest.raises(LimitExceededError, match="at ETM"):
        pay(env, ticket("tx-hacked-1", 10_000, PaymentMode.OFFLINE_PHONE, "PHONE-201"), "phone")


def test_unsynced_cap_ignores_cash(env):
    etm = env["etm"]
    for i in range(3):
        etm.record_cash_ticket(ticket(f"tx-cash-{i}", 200_000, PaymentMode.CASH, None, 10))
    assert etm.get_unsynced_offline_digital_total() == 0
    etm._append_atomic_record("tx-seed-4900", RecordType.SALE, None, "R1", 5, 490_000, 490_000,
                              PaymentMode.SMART_CARD, "CARD-999", NOW, 0)
    with pytest.raises(LimitExceededError, match="Rs 5,000"):
        etm.create_payment_challenge(ticket("tx-over-cap", 20_000))


def test_webhook_and_one_ticket_per_payment(env):
    ks, etm = env["ks"], env["etm"]
    verifier = RazorpayWebhookVerifier(ks)
    body = json.dumps({"payload": {"payment": {"entity": {
        "id": "pay_1", "order_id": "order_1", "amount": 15_000, "status": "captured"}}}}).encode()
    good = hmac.new(ks.get_or_create_master_secret("RAZORPAY_WEBHOOK_SECRET"), body,
                    hashlib.sha256).hexdigest()
    with pytest.raises(CryptoVerificationError):
        verifier.verify_and_parse(body, "0" * 64, "evt_1", "order_1", 15_000)
    result = verifier.verify_and_parse(body, good, "evt_1", "order_1", 15_000)
    assert verifier.verify_and_parse(body, good, "evt_1", "order_1", 15_000)["status"] == "DUPLICATE_IGNORED"
    etm.record_confirmed_online_upi(ticket("tx-upi-001", 15_000, PaymentMode.ONLINE_UPI, "USER-1"), result)
    with pytest.raises(ReplayAttackError, match="already has a ticket"):
        etm.record_confirmed_online_upi(ticket("tx-upi-002", 15_000, PaymentMode.ONLINE_UPI, "USER-1"), result)


def test_refund_and_deleted_record_detection(env):
    etm, card = env["etm"], env["card"]
    pay(env, ticket("tx-audit-01"))
    etm.issue_refund_or_cancellation(depot_user(), "tx-refund-01", "tx-audit-01", RecordType.REFUND)
    with pytest.raises(ReplayAttackError):
        etm.issue_refund_or_cancellation(depot_user(), "tx-refund-02", "tx-audit-01", RecordType.REFUND)
    audit = etm.verify_ledger_integrity_and_reconcile(list(card.recent_receipts))
    assert audit["final_running_total_paise"] == 0
    etm.conn.execute("DELETE FROM ledger")
    with pytest.raises(CryptoVerificationError, match="Tail deletion"):
        etm.verify_ledger_integrity_and_reconcile(list(card.recent_receipts))


def test_edited_amount_detected(env):
    pay(env, ticket("tx-edit-001"))
    env["etm"].conn.execute("UPDATE ledger SET fare_paise = 100")
    with pytest.raises(CryptoVerificationError):
        env["etm"].verify_ledger_integrity_and_reconcile()


def test_old_blocklist_stale_sync_and_clock_reset(env):
    etm, clock = env["etm"], env["clock"]
    old = env["auth"].publish_signed_blocklist([], NOW)
    old["payload"]["version"] = 1
    old["signature"] = env["ks"].sign_with_key("HQ-ROOT-V1", canonical_json_bytes(old["payload"])).model_dump()
    with pytest.raises(ReplayAttackError, match="rollback"):
        etm.sync_with_server(old, NOW + 10)
    clock.sync_from_server(NOW + 25 * 3600)
    with pytest.raises(SyncRequiredError, match="24 hours"):
        etm.create_payment_challenge(ticket("tx-stale-01"))
    clock.simulate_power_loss_reset()
    with pytest.raises(SyncRequiredError, match="unreliable"):
        etm.create_payment_challenge(ticket("tx-stale-02"))


def test_mfa_lockout_and_two_admin_approval():
    acm = AccessControlManager()
    s1 = acm.register_user("admin_one", Role.ADMIN, "StrongPass#2026A")
    s2 = acm.register_user("admin_two", Role.ADMIN, "StrongPass#2026B")
    acm.register_user("admin_bad", Role.ADMIN, "StrongPass#2026C")
    for _ in range(5):
        with pytest.raises(AccessDeniedError, match="MFA"):
            acm.authenticate("admin_bad", "StrongPass#2026C", "abcdef")
    with pytest.raises(AccessDeniedError, match="locked"):
        acm.authenticate("admin_bad", "StrongPass#2026C", "abcdef")
    a1 = acm.authenticate("admin_one", "StrongPass#2026A", pyotp.TOTP(s1).now())
    a2 = acm.authenticate("admin_two", "StrongPass#2026B", pyotp.TOTP(s2).now())
    action = acm.propose_critical_action(a1, "ROTATE_ROOT_KEY", {})
    with pytest.raises(AccessDeniedError, match="distinct"):
        acm.approve_critical_action(a1, action)
    assert acm.approve_critical_action(a2, action).executed