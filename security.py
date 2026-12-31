"""
security.py - Payment-security SIMULATION for a bus ticketing machine (ETM).
No real money, no real hardware. See the notes given with this file for limits.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import time
import uuid
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ConfigDict, Field, model_validator


# ===== 1. SETTINGS (all limits in one place; 100 paise = Rs 1) =====
class SecurityConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    max_single_tx_paise: int = 200_000
    offline_phone_tx_cap_paise: int = 5_000
    offline_phone_daily_cap_paise: int = 20_000
    offline_card_tx_cap_paise: int = 20_000
    offline_card_daily_cap_paise: int = 50_000
    smart_card_max_balance_paise: int = 50_000
    etm_unsynced_offline_cap_paise: int = 500_000
    max_passengers_per_ticket: int = 20
    challenge_ttl_seconds: int = 30
    max_offline_sync_age_seconds: int = 24 * 3600
    max_clock_skew_seconds: int = 60
    payer_receipt_history_size: int = 5
    max_failed_logins: int = 5
    lockout_duration_seconds: int = 300
    required_dual_approvals: int = 2
    default_sig_alg_id: str = "ECDSA-P256-SHA256"
    default_enc_alg_id: str = "AES-256-GCM"


DEFAULT_CONFIG = SecurityConfig()


# ===== 2. ERRORS (safe messages, no secrets) =====
class SecurityError(Exception):
    pass


class ValidationSecurityError(SecurityError):
    pass


class CryptoVerificationError(SecurityError):
    pass


class LimitExceededError(SecurityError):
    pass


class ReplayAttackError(SecurityError):
    pass


class SyncRequiredError(SecurityError):
    pass


class AccessDeniedError(SecurityError):
    pass


# ===== 3. SHARED HELPERS =====
def canonical_json_bytes(payload: Dict[str, Any]) -> bytes:
    """One fixed text format, so signer and checker see identical bytes."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


FORBIDDEN_PII_FIELDS = frozenset(
    {"card_number", "pan", "cvv", "cvv2", "upi_pin", "pin", "aadhaar", "aadhaar_number"}
)


def assert_no_forbidden_pii(data: Dict[str, Any]) -> None:
    for key in data:
        if key.lower() in FORBIDDEN_PII_FIELDS:
            raise ValidationSecurityError(f"Data minimisation violation: field '{key}' is prohibited.")


# ===== 4. DATA SHAPES =====
class PaymentMode(str, Enum):
    CASH = "CASH"
    ONLINE_UPI = "ONLINE_UPI"
    SMART_CARD = "SMART_CARD"
    OFFLINE_PHONE = "OFFLINE_PHONE"


OFFLINE_MODES = (PaymentMode.SMART_CARD, PaymentMode.OFFLINE_PHONE)


class RecordType(str, Enum):
    SALE = "SALE"
    REFUND = "REFUND"
    CANCELLATION = "CANCELLATION"


class Role(str, Enum):
    CONDUCTOR = "CONDUCTOR"
    DEPOT = "DEPOT"
    ADMIN = "ADMIN"


class TicketRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    tx_id: str = Field(min_length=8, max_length=64)
    etm_id: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_-]+$")
    route_code: str = Field(min_length=2, max_length=32, pattern=r"^[A-Za-z0-9_-]+$")
    passenger_count: int = Field(ge=1, le=DEFAULT_CONFIG.max_passengers_per_ticket, strict=True)
    fare_paise: int = Field(gt=0, le=DEFAULT_CONFIG.max_single_tx_paise, strict=True)
    payment_mode: PaymentMode
    payer_id: Optional[str] = Field(default=None, min_length=3, max_length=64)

    @model_validator(mode="after")
    def check_payer(self) -> "TicketRequest":
        if self.payment_mode != PaymentMode.CASH and not self.payer_id:
            raise ValueError("Digital payments require an anonymous payer_id.")
        return self


class SignatureEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alg_id: str
    key_version: str
    signer_id: str
    signature_hex: str


class DeviceCertificate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_id: str
    device_type: str  # "ETM", "SMART_CARD" or "OFFLINE_PHONE"
    public_key_pem: str
    issued_at: int
    expires_at: int
    key_version: str
    alg_id: str
    server_signature: SignatureEnvelope


# ===== 5. KEY STORAGE (a secure chip can replace this later) =====
class KeyStore(ABC):
    @abstractmethod
    def generate_ecdsa_keypair(self, key_id: str, key_version: str = "v1") -> str: ...

    @abstractmethod
    def sign_with_key(self, key_id: str, data: bytes) -> SignatureEnvelope: ...

    @abstractmethod
    def get_or_create_master_secret(self, secret_name: str) -> bytes: ...


class InMemorySimulatedKeyStore(KeyStore):
    def __init__(self) -> None:
        self._keys: Dict[str, Tuple[ec.EllipticCurvePrivateKey, str]] = {}
        self._secrets: Dict[str, bytes] = {}

    def generate_ecdsa_keypair(self, key_id: str, key_version: str = "v1") -> str:
        if key_id in self._keys:
            raise ValidationSecurityError("Key ID already exists.")
        private = ec.generate_private_key(ec.SECP256R1())
        self._keys[key_id] = (private, key_version)
        return private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")

    def sign_with_key(self, key_id: str, data: bytes) -> SignatureEnvelope:
        if key_id not in self._keys:
            raise CryptoVerificationError("Signing key unavailable.")
        private, version = self._keys[key_id]
        return SignatureEnvelope(
            alg_id=DEFAULT_CONFIG.default_sig_alg_id,
            key_version=version,
            signer_id=key_id,
            signature_hex=private.sign(data, ec.ECDSA(hashes.SHA256())).hex(),
        )

    def get_or_create_master_secret(self, secret_name: str) -> bytes:
        if secret_name not in self._secrets:
            value = os.environ.get(secret_name)  # never hardcoded
            self._secrets[secret_name] = value.encode("utf-8") if value else os.urandom(32)
        return self._secrets[secret_name]


def verify_ecdsa_signature(public_key_pem: str, data: bytes, envelope: SignatureEnvelope) -> None:
    if envelope.alg_id != DEFAULT_CONFIG.default_sig_alg_id:
        raise CryptoVerificationError("Unsupported signature algorithm.")
    try:
        key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        key.verify(bytes.fromhex(envelope.signature_hex), data, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError, AttributeError) as exc:
        raise CryptoVerificationError("Digital signature verification failed.") from exc


# ===== 6. CLOCK =====
class ProtectedClock:
    def __init__(self, initial_server_epoch: Optional[int] = None) -> None:
        self._reliable = initial_server_epoch is not None
        self._anchor = initial_server_epoch or 0
        self._mono = time.monotonic()

    def now(self) -> int:
        if not self._reliable:
            raise SyncRequiredError("ETM clock unreliable; server time sync required.")
        return self._anchor + int(time.monotonic() - self._mono)

    def sync_from_server(self, server_epoch: int) -> None:
        if server_epoch <= 0:
            raise ValidationSecurityError("Invalid server timestamp.")
        self._anchor, self._mono, self._reliable = server_epoch, time.monotonic(), True

    def simulate_power_loss_reset(self) -> None:
        self._reliable = False


# ===== 7. CENTRAL SERVER: certificates, revocation, blocklist =====
class CentralSecurityAuthority:
    def __init__(self, key_store: KeyStore, config: SecurityConfig = DEFAULT_CONFIG) -> None:
        self.key_store = key_store
        self.config = config
        self.active_root_key_id = "HQ-ROOT-V1"
        self.root_keys = {"HQ-ROOT-V1": key_store.generate_ecdsa_keypair("HQ-ROOT-V1", "v1")}
        self.revoked_root_keys: Set[str] = set()
        self.revoked_devices: Set[str] = set()
        self.blocklist_version = 0

    def rotate_root_key(self, new_key_id: str, version: str, revoke_previous: bool = True) -> None:
        """If the old key is revoked, every certificate it signed must be reissued."""
        self.root_keys[new_key_id] = self.key_store.generate_ecdsa_keypair(new_key_id, version)
        if revoke_previous:
            self.revoked_root_keys.add(self.active_root_key_id)
        self.active_root_key_id = new_key_id

    def verify_server_signature(self, payload: Dict[str, Any], signature: SignatureEnvelope) -> None:
        signer = signature.signer_id
        if signer in self.revoked_root_keys or signer not in self.root_keys:
            raise CryptoVerificationError("Signed by unknown or revoked server key.")
        verify_ecdsa_signature(self.root_keys[signer], canonical_json_bytes(payload), signature)

    def issue_device_certificate(self, device_id: str, device_type: str, public_key_pem: str,
                                 now_ts: int, validity_seconds: int = 30 * 24 * 3600) -> DeviceCertificate:
        body = {
            "device_id": device_id, "device_type": device_type, "public_key_pem": public_key_pem,
            "issued_at": now_ts, "expires_at": now_ts + validity_seconds,
            "key_version": self.active_root_key_id, "alg_id": self.config.default_sig_alg_id,
        }
        signature = self.key_store.sign_with_key(self.active_root_key_id, canonical_json_bytes(body))
        return DeviceCertificate(**body, server_signature=signature)

    def verify_device_certificate(self, cert: DeviceCertificate, now_ts: int) -> None:
        self.verify_server_signature(cert.model_dump(exclude={"server_signature"}), cert.server_signature)
        if cert.device_id in self.revoked_devices:
            raise CryptoVerificationError("Device certificate has been revoked.")
        if now_ts < cert.issued_at - self.config.max_clock_skew_seconds:
            raise CryptoVerificationError("Certificate not yet valid.")
        if now_ts > cert.expires_at:
            raise CryptoVerificationError("Device certificate has expired.")

    def revoke_device(self, device_id: str) -> None:
        self.revoked_devices.add(device_id)

    def publish_signed_blocklist(self, blocked_ids: List[str], issued_at: int) -> Dict[str, Any]:
        self.blocklist_version += 1
        payload = {"version": self.blocklist_version, "issued_at": issued_at,
                   "blocked_ids": sorted(set(blocked_ids))}
        signature = self.key_store.sign_with_key(self.active_root_key_id, canonical_json_bytes(payload))
        return {"payload": payload, "signature": signature.model_dump()}


# ===== 8. ENCRYPTION: one key per device and purpose =====
class DeviceCipher:
    def __init__(self, key_store: KeyStore, secret_name: str = "ETM_SAM_MASTER_SECRET") -> None:
        self._master = key_store.get_or_create_master_secret(secret_name)

    def _key(self, device_id: str, purpose: str) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"hr-roadways-hkdf-salt-2026",
                    info=f"{purpose}:{device_id}".encode("utf-8")).derive(self._master)

    def encrypt_for_device(self, device_id: str, purpose: str, plaintext: Dict[str, Any],
                           aad: Dict[str, Any]) -> Dict[str, str]:
        assert_no_forbidden_pii(plaintext)
        nonce = os.urandom(12)
        data = AESGCM(self._key(device_id, purpose)).encrypt(
            nonce, canonical_json_bytes(plaintext), canonical_json_bytes(aad))
        return {"alg_id": DEFAULT_CONFIG.default_enc_alg_id, "nonce_hex": nonce.hex(),
                "ciphertext_hex": data.hex()}

    def decrypt_for_device(self, device_id: str, purpose: str, blob: Dict[str, str],
                           aad: Dict[str, Any]) -> Dict[str, Any]:
        if blob.get("alg_id") != DEFAULT_CONFIG.default_enc_alg_id:
            raise CryptoVerificationError("Unsupported encryption algorithm.")
        try:
            raw = AESGCM(self._key(device_id, purpose)).decrypt(
                bytes.fromhex(blob["nonce_hex"]), bytes.fromhex(blob["ciphertext_hex"]),
                canonical_json_bytes(aad))
            return json.loads(raw)
        except Exception as exc:
            raise CryptoVerificationError("Decryption or AAD integrity check failed.") from exc


# ===== 9. PASSENGER'S CARD OR PHONE =====
@dataclass
class PayerReceipt:
    tx_id: str
    etm_id: str
    etm_seq: int
    amount_paise: int
    timestamp: int
    etm_signature: Dict[str, Any]
    signed_record: str  # the exact text the ETM signed


class PayerDevice:
    def __init__(self, device_id: str, device_type: str, key_store: KeyStore,
                 certificate: DeviceCertificate, authority: CentralSecurityAuthority,
                 initial_balance_paise: int = 0, config: SecurityConfig = DEFAULT_CONFIG) -> None:
        if device_type not in ("SMART_CARD", "OFFLINE_PHONE"):
            raise ValidationSecurityError("Invalid payer device type.")
        if initial_balance_paise < 0:
            raise ValidationSecurityError("Initial balance cannot be negative.")
        if device_type == "SMART_CARD" and initial_balance_paise > config.smart_card_max_balance_paise:
            raise LimitExceededError("Initial balance exceeds Rs 500 smart card cap.")
        self.device_id, self.device_type = device_id, device_type
        self.key_store, self.certificate = key_store, certificate
        self.authority, self.config = authority, config
        self.balance_paise = initial_balance_paise
        self.counter = 0
        self.current_day = 0
        self.daily_spent_paise = 0
        self.redeemed_topup_ids: Set[str] = set()
        self.payments: Dict[str, Dict[str, Any]] = {}  # tx_id -> signed body, for safe retry
        self.recent_receipts: Deque[PayerReceipt] = deque(maxlen=config.payer_receipt_history_size)

    def apply_signed_topup(self, topup_id: str, amount_paise: int, server_sig: SignatureEnvelope) -> int:
        if amount_paise <= 0:
            raise ValidationSecurityError("Top-up amount must be positive.")
        if topup_id in self.redeemed_topup_ids:
            raise ReplayAttackError("Duplicate top-up rejected.")
        self.authority.verify_server_signature(
            {"action": "TOPUP", "device_id": self.device_id, "topup_id": topup_id,
             "amount_paise": amount_paise}, server_sig)
        if (self.device_type == "SMART_CARD"
                and self.balance_paise + amount_paise > self.config.smart_card_max_balance_paise):
            raise LimitExceededError("Top-up would exceed Rs 500 smart card balance cap.")
        self.balance_paise += amount_paise
        self.redeemed_topup_ids.add(topup_id)
        return self.balance_paise

    def authorize_payment(self, etm_cert: DeviceCertificate, challenge: Dict[str, Any],
                          challenge_sig: SignatureEnvelope, current_ts: int) -> Dict[str, Any]:
        # 1. Is this a genuine ETM? (not just any device with a certificate)
        self.authority.verify_device_certificate(etm_cert, current_ts)
        if etm_cert.device_type != "ETM" or challenge["etm_id"] != etm_cert.device_id:
            raise CryptoVerificationError("Challenge does not come from a genuine ETM.")
        verify_ecdsa_signature(etm_cert.public_key_pem, canonical_json_bytes(challenge), challenge_sig)
        if current_ts > challenge["expires_at"]:
            raise ReplayAttackError("ETM payment challenge expired.")

        tx_id, amount = challenge["tx_id"], challenge["amount_paise"]
        old = self.payments.get(tx_id)
        if old:  # retry after an interrupted tap: sign again, never deduct again
            if old["amount_paise"] != amount or old["etm_id"] != challenge["etm_id"]:
                raise ReplayAttackError("Transaction ID reused with different details.")
            body = {**old, "nonce": challenge["nonce"]}
        else:
            body = self._deduct(challenge, current_ts)
        self.payments[tx_id] = body
        signature = self.key_store.sign_with_key(self.device_id, canonical_json_bytes(body))
        return {"body": body, "payer_cert": self.certificate.model_dump(),
                "payer_signature": signature.model_dump()}

    def _deduct(self, challenge: Dict[str, Any], now_ts: int) -> Dict[str, Any]:
        day = now_ts // 86400
        if day != self.current_day:
            self.current_day, self.daily_spent_paise = day, 0
        amount = challenge["amount_paise"]
        c = self.config
        if self.device_type == "OFFLINE_PHONE":
            if amount > c.offline_phone_tx_cap_paise:
                raise LimitExceededError("Offline phone payment exceeds Rs 50 per-transaction limit.")
            if self.daily_spent_paise + amount > c.offline_phone_daily_cap_paise:
                raise LimitExceededError("Offline phone payment exceeds Rs 200 daily limit.")
        else:
            if amount > c.offline_card_tx_cap_paise:
                raise LimitExceededError("Smart card payment exceeds Rs 200 per-transaction limit.")
            if self.daily_spent_paise + amount > c.offline_card_daily_cap_paise:
                raise LimitExceededError("Smart card payment exceeds Rs 500 daily limit.")
        if amount <= 0 or self.balance_paise < amount:
            raise LimitExceededError("Insufficient balance on payer device.")
        self.balance_paise -= amount
        self.daily_spent_paise += amount
        self.counter += 1
        return {"tx_id": challenge["tx_id"], "etm_id": challenge["etm_id"], "nonce": challenge["nonce"],
                "payer_id": self.device_id, "payer_type": self.device_type, "amount_paise": amount,
                "passenger_count": challenge["passenger_count"], "counter": self.counter,
                "new_balance_paise": self.balance_paise, "timestamp": now_ts}

    def store_etm_receipt(self, receipt: PayerReceipt) -> None:
        self.recent_receipts.append(receipt)


# ===== 10. ONLINE UPI: Razorpay test-mode webhook =====
class RazorpayWebhookVerifier:
    def __init__(self, key_store: KeyStore, secret_name: str = "RAZORPAY_WEBHOOK_SECRET") -> None:
        self._secret = key_store.get_or_create_master_secret(secret_name)
        self._seen_events: Set[str] = set()

    def verify_and_parse(self, raw_body: bytes, signature: str, event_id: str,
                         expected_order_id: str, expected_amount_paise: int) -> Dict[str, Any]:
        if not signature or not event_id:
            raise CryptoVerificationError("Missing Razorpay signature or event ID header.")
        expected = hmac.new(self._secret, raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected.encode(), signature.encode()):
            raise CryptoVerificationError("Razorpay webhook signature mismatch.")
        if event_id in self._seen_events:
            return {"status": "DUPLICATE_IGNORED", "event_id": event_id}
        try:
            payment = json.loads(raw_body)["payload"]["payment"]["entity"]
            payment_id = payment["id"]
        except (KeyError, ValueError, TypeError) as exc:
            raise ValidationSecurityError("Malformed Razorpay webhook payload.") from exc
        if payment.get("order_id") != expected_order_id:
            raise ValidationSecurityError("Order ID mismatch in webhook.")
        if payment.get("amount") != expected_amount_paise:
            raise ValidationSecurityError("Amount mismatch in webhook.")
        if payment.get("status") != "captured":
            raise ValidationSecurityError("Payment is not captured.")
        self._seen_events.add(event_id)
        return {"status": "VERIFIED_CAPTURED", "event_id": event_id, "payment_id": payment_id,
                "order_id": expected_order_id, "amount_paise": expected_amount_paise}


# ===== 11. TICKET MACHINE AND ITS LEDGER =====
class ETMSecurityEngine:
    def __init__(self, etm_id: str, key_store: KeyStore, certificate: DeviceCertificate,
                 authority: CentralSecurityAuthority, clock: ProtectedClock, cipher: DeviceCipher,
                 db_path: str = ":memory:", config: SecurityConfig = DEFAULT_CONFIG) -> None:
        self.etm_id, self.key_store, self.certificate = etm_id, key_store, certificate
        self.authority, self.clock, self.cipher, self.config = authority, clock, cipher, config
        self.blocklist_version = 0
        self.blocked_ids: Set[str] = set()
        self.last_sync_ts: Optional[int] = None
        self.active_challenges: Dict[str, Dict[str, Any]] = {}
        self.conn = sqlite3.connect(db_path)
        self.conn.isolation_level = None
        self.conn.execute("""CREATE TABLE IF NOT EXISTS ledger (
            seq INTEGER PRIMARY KEY, tx_id TEXT UNIQUE NOT NULL, record_type TEXT NOT NULL,
            ref_tx_id TEXT, route_code TEXT NOT NULL, passenger_count INTEGER NOT NULL,
            fare_paise INTEGER NOT NULL, signed_delta_paise INTEGER NOT NULL,
            running_total_paise INTEGER NOT NULL, payment_mode TEXT NOT NULL, payer_id TEXT,
            encrypted_meta_json TEXT NOT NULL, timestamp INTEGER NOT NULL, prev_hash TEXT NOT NULL,
            record_hash TEXT NOT NULL, etm_signature_json TEXT NOT NULL,
            synced INTEGER NOT NULL DEFAULT 0)""")
        # Saved on disk, so a restart does not forget which payments were already used
        self.conn.execute("CREATE TABLE IF NOT EXISTS counters (payer_id TEXT PRIMARY KEY, counter INTEGER)")

    def sync_with_server(self, signed_blocklist: Dict[str, Any], server_epoch: int) -> int:
        """Simulation: assumes the server received every unsynced row."""
        payload = signed_blocklist["payload"]
        self.authority.verify_server_signature(payload, SignatureEnvelope(**signed_blocklist["signature"]))
        if payload["version"] <= self.blocklist_version:
            raise ReplayAttackError("Blocklist rollback rejected: version is not newer.")
        if server_epoch < payload["issued_at"] - self.config.max_clock_skew_seconds:
            raise ValidationSecurityError("Server time is older than the blocklist.")
        self.clock.sync_from_server(server_epoch)  # only after all checks pass
        self.blocklist_version = payload["version"]
        self.blocked_ids = set(payload["blocked_ids"])
        self.last_sync_ts = server_epoch
        return self.conn.execute("UPDATE ledger SET synced = 1 WHERE synced = 0").rowcount

    def _assert_ready(self, payer_id: Optional[str]) -> int:
        now_ts = self.clock.now()
        self.authority.verify_device_certificate(self.certificate, now_ts)
        if self.last_sync_ts is None or now_ts - self.last_sync_ts > self.config.max_offline_sync_age_seconds:
            raise SyncRequiredError("Offline payments locked: ETM has not synced within 24 hours.")
        if payer_id in self.blocked_ids:
            raise AccessDeniedError("Payer device is on the signed blocklist.")
        return now_ts

    def get_unsynced_offline_digital_total(self) -> int:
        # Only sales count: refunds must not free up room under the cap
        row = self.conn.execute("""SELECT COALESCE(SUM(fare_paise), 0) FROM ledger
            WHERE synced = 0 AND record_type = 'SALE'
            AND payment_mode IN ('SMART_CARD', 'OFFLINE_PHONE')""").fetchone()
        return int(row[0])

    def _check_etm_cap(self, amount: int) -> None:
        if self.get_unsynced_offline_digital_total() + amount > self.config.etm_unsynced_offline_cap_paise:
            raise LimitExceededError("ETM unsynced offline digital limit (Rs 5,000) reached. Sync required.")

    def create_payment_challenge(self, req: TicketRequest) -> Tuple[Dict[str, Any], SignatureEnvelope]:
        if req.payment_mode not in OFFLINE_MODES or req.etm_id != self.etm_id:
            raise ValidationSecurityError("Not an offline payment for this ETM.")
        now_ts = self._assert_ready(req.payer_id)
        self._check_etm_cap(req.fare_paise)
        challenge = {"tx_id": req.tx_id, "etm_id": self.etm_id, "nonce": uuid.uuid4().hex,
                     "amount_paise": req.fare_paise, "passenger_count": req.passenger_count,
                     "expires_at": now_ts + self.config.challenge_ttl_seconds}
        self.active_challenges[req.tx_id] = challenge
        return challenge, self.key_store.sign_with_key(self.etm_id, canonical_json_bytes(challenge))

    def _append_atomic_record(self, tx_id: str, record_type: RecordType, ref_tx_id: Optional[str],
                              route_code: str, passenger_count: int, fare_paise: int,
                              signed_delta_paise: int, payment_mode: PaymentMode,
                              payer_id: Optional[str], timestamp: int, synced: int,
                              payer_counter: Optional[int] = None) -> Dict[str, Any]:
        cur = self.conn.cursor()
        cur.execute("SAVEPOINT rec")  # all or nothing, also inside a bigger transaction
        try:
            old = cur.execute("""SELECT seq, record_hash, etm_signature_json, record_type,
                fare_paise, payment_mode, running_total_paise FROM ledger WHERE tx_id = ?""",
                              (tx_id,)).fetchone()
            if old:
                if (old[3], old[4], old[5]) != (record_type.value, fare_paise, payment_mode.value):
                    raise ReplayAttackError("Transaction ID reused with different details.")
                cur.execute("RELEASE rec")
                return {"seq": old[0], "tx_id": tx_id, "record_hash": old[1],
                        "etm_signature": json.loads(old[2]), "running_total_paise": old[6]}
            if record_type != RecordType.SALE and cur.execute(
                    "SELECT 1 FROM ledger WHERE ref_tx_id = ? AND record_type != 'SALE'",
                    (ref_tx_id,)).fetchone():
                raise ReplayAttackError("Original ticket has already been refunded or cancelled.")
            if payment_mode == PaymentMode.ONLINE_UPI and record_type == RecordType.SALE and cur.execute(
                    "SELECT 1 FROM ledger WHERE ref_tx_id = ? AND record_type = 'SALE'",
                    (ref_tx_id,)).fetchone():
                raise ReplayAttackError("This UPI payment already has a ticket.")

            last = cur.execute("""SELECT seq, running_total_paise, record_hash
                FROM ledger ORDER BY seq DESC LIMIT 1""").fetchone()
            seq, total, prev_hash = (last[0] + 1, last[1], last[2]) if last else (1, 0, "0" * 64)
            total += signed_delta_paise
            record = {"etm_id": self.etm_id, "seq": seq, "tx_id": tx_id, "record_type": record_type.value,
                      "ref_tx_id": ref_tx_id, "route_code": route_code, "passenger_count": passenger_count,
                      "fare_paise": fare_paise, "signed_delta_paise": signed_delta_paise,
                      "running_total_paise": total, "payment_mode": payment_mode.value,
                      "payer_id": payer_id, "timestamp": timestamp, "prev_hash": prev_hash}
            record_bytes = canonical_json_bytes(record)
            record_hash = hashlib.sha256(record_bytes).hexdigest()
            signature = self.key_store.sign_with_key(self.etm_id, record_bytes).model_dump()
            meta = self.cipher.encrypt_for_device(
                self.etm_id, "LEDGER_AT_REST",
                {"route_code": route_code, "payer_id": payer_id or "CASH_RIDER"},
                {"etm_id": self.etm_id, "seq": seq, "tx_id": tx_id})
            cur.execute("INSERT INTO ledger VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (seq, tx_id, record_type.value, ref_tx_id, route_code, passenger_count,
                         fare_paise, signed_delta_paise, total, payment_mode.value, payer_id,
                         json.dumps(meta), timestamp, prev_hash, record_hash,
                         json.dumps(signature), synced))
            if payer_counter is not None:
                cur.execute("INSERT OR REPLACE INTO counters VALUES (?, ?)", (payer_id, payer_counter))
            cur.execute("RELEASE rec")
            return {"seq": seq, "tx_id": tx_id, "record_hash": record_hash,
                    "etm_signature": signature, "running_total_paise": total,
                    "signed_record": record_bytes.decode("utf-8")}
        except Exception:
            cur.execute("ROLLBACK TO rec")
            cur.execute("RELEASE rec")
            raise

    def process_offline_digital_payment(self, req: TicketRequest,
                                        payer_response: Dict[str, Any]) -> PayerReceipt:
        now_ts = self._assert_ready(req.payer_id)
        challenge = self.active_challenges.get(req.tx_id)
        if not challenge:
            raise ReplayAttackError("No active challenge found for transaction.")
        body = payer_response["body"]
        cert = DeviceCertificate(**payer_response["payer_cert"])
        self.authority.verify_device_certificate(cert, now_ts)
        if cert.device_id != req.payer_id or body["payer_id"] != req.payer_id:
            raise CryptoVerificationError("Payer identity mismatch.")
        if cert.device_type != req.payment_mode.value:
            raise CryptoVerificationError("Device type does not match payment mode.")
        verify_ecdsa_signature(cert.public_key_pem, canonical_json_bytes(body),
                               SignatureEnvelope(**payer_response["payer_signature"]))
        if (body["nonce"], body["tx_id"], body["etm_id"]) != (challenge["nonce"], req.tx_id, self.etm_id):
            raise ReplayAttackError("Nonce mismatch or replay detected.")
        if now_ts > challenge["expires_at"]:
            raise ReplayAttackError("Challenge expired before completion.")
        if (body["amount_paise"], body["passenger_count"]) != (req.fare_paise, req.passenger_count) \
                or challenge["amount_paise"] != req.fare_paise:
            raise ValidationSecurityError("Signed amount or passenger count mismatch.")
        row = self.conn.execute("SELECT counter FROM counters WHERE payer_id = ?", (req.payer_id,)).fetchone()
        if body["counter"] <= (row[0] if row else 0):
            raise ReplayAttackError("Payer monotonic counter did not advance.")

        # The ETM checks limits itself; it never relies only on the card or phone
        phone = req.payment_mode == PaymentMode.OFFLINE_PHONE
        tx_cap = self.config.offline_phone_tx_cap_paise if phone else self.config.offline_card_tx_cap_paise
        day_cap = (self.config.offline_phone_daily_cap_paise if phone
                   else self.config.offline_card_daily_cap_paise)
        spent = self.conn.execute("""SELECT COALESCE(SUM(fare_paise), 0) FROM ledger
            WHERE payer_id = ? AND record_type = 'SALE' AND payment_mode = ? AND timestamp / 86400 = ?""",
            (req.payer_id, req.payment_mode.value, now_ts // 86400)).fetchone()[0]
        if req.fare_paise > tx_cap or spent + req.fare_paise > day_cap:
            raise LimitExceededError("Offline limit exceeded at ETM.")
        self._check_etm_cap(req.fare_paise)

        entry = self._append_atomic_record(
            req.tx_id, RecordType.SALE, None, req.route_code, req.passenger_count, req.fare_paise,
            req.fare_paise, req.payment_mode, req.payer_id, now_ts, 0, body["counter"])
        del self.active_challenges[req.tx_id]
        return PayerReceipt(req.tx_id, self.etm_id, entry["seq"], req.fare_paise, now_ts,
                            entry["etm_signature"], entry["signed_record"])

    def record_cash_ticket(self, req: TicketRequest) -> Dict[str, Any]:
        if req.payment_mode != PaymentMode.CASH or req.etm_id != self.etm_id:
            raise ValidationSecurityError("Not a cash ticket for this ETM.")
        return self._append_atomic_record(
            req.tx_id, RecordType.SALE, None, req.route_code, req.passenger_count, req.fare_paise,
            req.fare_paise, PaymentMode.CASH, None, self.clock.now(), 0)

    def record_confirmed_online_upi(self, req: TicketRequest, result: Dict[str, Any]) -> Dict[str, Any]:
        if req.payment_mode != PaymentMode.ONLINE_UPI or req.etm_id != self.etm_id:
            raise ValidationSecurityError("Not an online UPI ticket for this ETM.")
        if result.get("status") != "VERIFIED_CAPTURED":
            raise CryptoVerificationError("Online payment not verified by server webhook.")
        if result.get("amount_paise") != req.fare_paise:
            raise ValidationSecurityError("Verified webhook amount does not match ticket fare.")
        return self._append_atomic_record(
            req.tx_id, RecordType.SALE, result["payment_id"], req.route_code, req.passenger_count,
            req.fare_paise, req.fare_paise, PaymentMode.ONLINE_UPI, req.payer_id, self.clock.now(), 1)

    def issue_refund_or_cancellation(self, actor: "UserAccount", refund_tx_id: str,
                                     original_tx_id: str, record_type: RecordType) -> Dict[str, Any]:
        """Adds a correction row. It does NOT send money back; that is a separate step."""
        if actor.role not in (Role.DEPOT, Role.ADMIN):
            raise AccessDeniedError("Only depot or admin staff can refund.")
        if record_type not in (RecordType.REFUND, RecordType.CANCELLATION):
            raise ValidationSecurityError("Must specify REFUND or CANCELLATION.")
        row = self.conn.execute("""SELECT route_code, passenger_count, fare_paise, payment_mode, payer_id
            FROM ledger WHERE tx_id = ? AND record_type = 'SALE'""", (original_tx_id,)).fetchone()
        if not row:
            raise ValidationSecurityError("Original sale ticket not found.")
        route, passengers, fare, mode, payer_id = row
        return self._append_atomic_record(
            refund_tx_id, record_type, original_tx_id, route, passengers, fare, -fare,
            PaymentMode(mode), payer_id, self.clock.now(), 0)

    def verify_ledger_integrity_and_reconcile(
            self, payer_receipts: Optional[List[PayerReceipt]] = None) -> Dict[str, Any]:
        rows = self.conn.execute("""SELECT seq, tx_id, record_type, ref_tx_id, route_code,
            passenger_count, fare_paise, signed_delta_paise, running_total_paise, payment_mode,
            payer_id, timestamp, prev_hash, record_hash, etm_signature_json
            FROM ledger ORDER BY seq""").fetchall()
        names = ("seq", "tx_id", "record_type", "ref_tx_id", "route_code", "passenger_count",
                 "fare_paise", "signed_delta_paise", "running_total_paise", "payment_mode",
                 "payer_id", "timestamp", "prev_hash")
        prev_hash, total, seen = "0" * 64, 0, set()
        for expected_seq, row in enumerate(rows, start=1):
            record = {"etm_id": self.etm_id, **dict(zip(names, row[:13]))}
            if record["seq"] != expected_seq:
                raise CryptoVerificationError(f"Sequence gap detected at seq {record['seq']}.")
            if record["prev_hash"] != prev_hash:
                raise CryptoVerificationError(f"Hash chain broken at seq {expected_seq}.")
            total += record["signed_delta_paise"]
            if record["running_total_paise"] != total:
                raise CryptoVerificationError(f"Running total tampering detected at seq {expected_seq}.")
            data = canonical_json_bytes(record)
            if hashlib.sha256(data).hexdigest() != row[13]:
                raise CryptoVerificationError(f"Record hash mismatch at seq {expected_seq}.")
            verify_ecdsa_signature(self.certificate.public_key_pem, data,
                                   SignatureEnvelope(**json.loads(row[14])))
            prev_hash = row[13]
            seen.add(record["tx_id"])

        missing = 0
        for receipt in payer_receipts or []:
            if receipt.etm_id != self.etm_id:
                continue
            # Reject forged receipts before raising an alarm
            verify_ecdsa_signature(self.certificate.public_key_pem, receipt.signed_record.encode("utf-8"),
                                   SignatureEnvelope(**receipt.etm_signature))
            if json.loads(receipt.signed_record)["tx_id"] not in seen:
                missing += 1
        if missing:
            raise CryptoVerificationError(
                f"Tail deletion detected! {missing} payer receipt(s) missing from ETM ledger.")
        return {"valid": True, "total_records": len(rows), "latest_seq": len(rows),
                "final_running_total_paise": total}


# ===== 12. STAFF LOGINS, MFA AND TWO-PERSON APPROVAL =====
@dataclass
class UserAccount:
    username: str
    role: Role
    password_hash: str
    totp_secret: Optional[str] = None
    failed_attempts: int = 0
    locked_until: float = 0.0


@dataclass
class PendingCriticalAction:
    action_id: str
    action_name: str
    payload: Dict[str, Any]
    proposer: str
    approvers: Set[str] = field(default_factory=set)
    executed: bool = False  # means "approved"; nothing is run automatically


class AccessControlManager:
    def __init__(self, config: SecurityConfig = DEFAULT_CONFIG) -> None:
        self.config = config
        self._hasher = PasswordHasher()  # Argon2id
        self._users: Dict[str, UserAccount] = {}
        self._pending: Dict[str, PendingCriticalAction] = {}

    def register_user(self, username: str, role: Role, password: str) -> Optional[str]:
        if username in self._users:
            raise ValidationSecurityError("Username already exists.")
        if len(password) < 10:
            raise ValidationSecurityError("Password must be at least 10 characters.")
        secret = pyotp.random_base32() if role == Role.ADMIN else None
        self._users[username] = UserAccount(username, role, self._hasher.hash(password), secret)
        return secret

    def _fail(self, user: UserAccount, message: str) -> None:
        user.failed_attempts += 1
        if user.failed_attempts >= self.config.max_failed_logins:
            user.locked_until = time.monotonic() + self.config.lockout_duration_seconds
        raise AccessDeniedError(message)

    def authenticate(self, username: str, password: str, totp_code: Optional[str] = None) -> UserAccount:
        user = self._users.get(username)
        if not user:
            raise AccessDeniedError("Invalid credentials.")
        if time.monotonic() < user.locked_until:
            raise AccessDeniedError("Account temporarily locked due to failed login attempts.")
        try:
            self._hasher.verify(user.password_hash, password)
        except VerifyMismatchError:
            self._fail(user, "Invalid credentials.")
        if user.role == Role.ADMIN and not (
                totp_code and pyotp.TOTP(user.totp_secret).verify(totp_code)):
            self._fail(user, "Valid Admin MFA code required.")  # wrong codes also lock
        user.failed_attempts = 0
        return user

    def propose_critical_action(self, actor: UserAccount, name: str, payload: Dict[str, Any]) -> str:
        if actor.role != Role.ADMIN:
            raise AccessDeniedError("Only ADMIN role can propose critical actions.")
        action_id = uuid.uuid4().hex
        self._pending[action_id] = PendingCriticalAction(action_id, name, payload, actor.username,
                                                         {actor.username})
        return action_id

    def approve_critical_action(self, approver: UserAccount, action_id: str) -> PendingCriticalAction:
        if approver.role != Role.ADMIN:
            raise AccessDeniedError("Only ADMIN role can approve critical actions.")
        action = self._pending.get(action_id)
        if not action:
            raise ValidationSecurityError("Critical action not found.")
        if approver.username in action.approvers:
            raise AccessDeniedError("Two distinct admins are required for dual approval.")
        action.approvers.add(approver.username)
        action.executed = len(action.approvers) >= self.config.required_dual_approvals
        return action
