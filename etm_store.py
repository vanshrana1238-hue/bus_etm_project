"""
etm_store.py - Layer 2: saves keys, tickets, cards, staff and shifts to disk.
SIMULATION ONLY. Fares come from sample_fares.json and are not official.
One ETM, one running program at a time.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import time
import uuid
from collections import deque
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from security import (
    DEFAULT_CONFIG, AccessControlManager, AccessDeniedError, CentralSecurityAuthority,
    CryptoVerificationError, DeviceCertificate, DeviceCipher, ETMSecurityEngine,
    InMemorySimulatedKeyStore, LimitExceededError, PayerDevice, PayerReceipt, PaymentMode,
    ProtectedClock, RazorpayWebhookVerifier, ReplayAttackError, Role, SyncRequiredError,
    TicketRequest, UserAccount, ValidationSecurityError, canonical_json_bytes,
)

DEFAULT_FARES = Path(__file__).with_name("sample_fares.json")


def load_env(path: str = ".env") -> None:
    """Reads NAME=value lines from .env into the environment."""
    if Path(path).exists():
        for line in Path(path).read_text(encoding="utf-8-sig").splitlines():
            name, sep, value = line.strip().partition("=")
            if sep and not name.startswith("#"):
                os.environ.setdefault(name.strip(), value.strip())


# ===== 1. KEYS SAVED ON DISK, LOCKED WITH A PASSWORD =====
class EncryptedDiskKeyStore(InMemorySimulatedKeyStore):
    AAD = b"HR-ETM-KEYSTORE-V1"

    def __init__(self, path: str, password: str) -> None:
        super().__init__()
        if not password or len(password) < 12:
            raise ValidationSecurityError("Keystore password must be at least 12 characters.")
        self.path = path
        existing = os.path.exists(path)
        if existing:
            try:
                box = json.loads(Path(path).read_text())
                salt = bytes.fromhex(box["salt"])
                self._wrap = self._derive(password, salt)
                data = json.loads(AESGCM(self._wrap).decrypt(
                    bytes.fromhex(box["nonce"]), bytes.fromhex(box["data"]), self.AAD))
                for key_id, (pem, version) in data["keys"].items():
                    self._keys[key_id] = (serialization.load_pem_private_key(pem.encode(), None), version)
                self._secrets = {k: bytes.fromhex(v) for k, v in data["secrets"].items()}
            except Exception as exc:
                raise CryptoVerificationError(
                    "Failed to unlock keystore (wrong password or damaged file).") from exc
        else:
            salt = os.urandom(16)
            self._wrap = self._derive(password, salt)
        self._salt = salt
        if not existing:
            self._save()

    @staticmethod
    def _derive(password: str, salt: bytes) -> bytes:
        return hash_secret_raw(password.encode(), salt, time_cost=3, memory_cost=65536,
                               parallelism=2, hash_len=32, type=Type.ID)

    def _save(self) -> None:
        keys = {k: [key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()).decode(), version]
                for k, (key, version) in self._keys.items()}
        nonce = os.urandom(12)
        data = AESGCM(self._wrap).encrypt(nonce, json.dumps(
            {"keys": keys, "secrets": {k: v.hex() for k, v in self._secrets.items()}}).encode(), self.AAD)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as handle:
            json.dump({"salt": self._salt.hex(), "nonce": nonce.hex(), "data": data.hex()}, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.path)  # old file stays intact if the power fails

    def has_key(self, key_id: str) -> bool:
        return key_id in self._keys

    def public_pem(self, key_id: str) -> str:
        return self._keys[key_id][0].public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def generate_ecdsa_keypair(self, key_id: str, key_version: str = "v1") -> str:
        pem = super().generate_ecdsa_keypair(key_id, key_version)
        self._save()
        return pem

    def get_or_create_master_secret(self, name: str) -> bytes:
        is_new = name not in self._secrets
        value = super().get_or_create_master_secret(name)
        if is_new:
            self._save()
        return value

    def set_secret(self, name: str, value: bytes) -> None:
        self._secrets[name] = value
        self._save()


# ===== 2. FARES =====
class SampleFareCalculator:
    def __init__(self, path: Path = DEFAULT_FARES) -> None:
        self.table = json.loads(Path(path).read_text(encoding="utf-8"))
        for route in self.table["routes"].values():
            if any(type(f) is not int or f <= 0 for f in route["fares_paise"].values()):
                raise ValidationSecurityError("Fare file contains an invalid fare.")

    def quote(self, route_code: str, start: str, end: str, full: int, half: int) -> Dict[str, Any]:
        cfg = DEFAULT_CONFIG
        if type(full) is not int or type(half) is not int or full < 0 or half < 0 \
                or not 1 <= full + half <= cfg.max_passengers_per_ticket:
            raise ValidationSecurityError("Invalid passenger count.")
        route = self.table["routes"].get(route_code)
        if not route or start not in route["stops"] or end not in route["stops"]:
            raise ValidationSecurityError("Unknown route or stop.")
        if route["stops"].index(start) >= route["stops"].index(end):
            raise ValidationSecurityError("Destination must come after boarding stop.")
        unit = route["fares_paise"].get(f"{start}>{end}")
        if unit is None:
            raise ValidationSecurityError("No fare defined for these stops.")
        total = full * unit + half * (unit // 2)
        if total > cfg.max_single_tx_paise:
            raise LimitExceededError("Fare exceeds the single transaction limit.")
        modes = [PaymentMode.CASH, PaymentMode.ONLINE_UPI]
        if total <= cfg.offline_card_tx_cap_paise:
            modes.append(PaymentMode.SMART_CARD)
        if total <= cfg.offline_phone_tx_cap_paise:
            modes.append(PaymentMode.OFFLINE_PHONE)
        return {"route": route_code, "start": start, "end": end, "full": full, "half": half,
                "total_paise": total, "modes": modes}


# ===== 3. THE SAVED SYSTEM =====
class PersistentETMSystem:
    def __init__(self, db_path: str, keystore_path: str, password: str, etm_id: str = "ETM-HR-01",
                 rtc: Callable[[], float] = time.time) -> None:
        self.etm_id, self.rtc = etm_id, rtc
        self.fares = SampleFareCalculator()
        self.keys = EncryptedDiskKeyStore(keystore_path, password)
        self.conn = sqlite3.connect(db_path, isolation_level=None)
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT, mac TEXT)")
        first_run = not self.conn.execute("SELECT 1 FROM state WHERE key='authority'").fetchone()
        if first_run and self.keys.has_key("HQ-ROOT-V1"):
            raise CryptoVerificationError("Keystore exists but database is missing or reset.")
        if not first_run and not self.keys.has_key("HQ-ROOT-V1"):
            raise CryptoVerificationError("Database exists but its keystore is missing.")
        self._mac_key = self.keys.get_or_create_master_secret("STATE_MAC_KEY")

        # Server side (simulated). Public keys come from the keystore, never from the database.
        self.authority = CentralSecurityAuthority.__new__(CentralSecurityAuthority)
        a = self.authority
        a.key_store, a.config, a.active_root_key_id = self.keys, DEFAULT_CONFIG, "HQ-ROOT-V1"
        if first_run:
            self.keys.generate_ecdsa_keypair("HQ-ROOT-V1")
            self.keys.generate_ecdsa_keypair(etm_id)
        saved = self._get("authority") or {"version": 0, "revoked": []}
        a.root_keys = {"HQ-ROOT-V1": self.keys.public_pem("HQ-ROOT-V1")}
        a.revoked_root_keys, a.revoked_devices = set(), set(saved["revoked"])
        a.blocklist_version = saved["version"]
        if first_run:
            self._save_authority()

        # Clock: trusted after restart only if the machine's clock has not gone backwards
        self.clock = ProtectedClock()
        seen = self._get("clock")
        if seen and rtc() >= seen["last"] - DEFAULT_CONFIG.max_clock_skew_seconds:
            self.clock.sync_from_server(int(rtc()))

        sync = self._get("sync")
        cert = DeviceCertificate(**sync["cert"]) if sync else self.authority.issue_device_certificate(
            etm_id, "ETM", self.keys.public_pem(etm_id), int(rtc()))
        self.etm = ETMSecurityEngine(etm_id, self.keys, cert, self.authority, self.clock,
                                     DeviceCipher(self.keys), db_path=db_path)
        self.etm.conn.close()
        self.etm.conn = self.conn  # one connection, so one transaction covers everything
        if sync:
            self.etm.blocklist_version = sync["version"]
            self.etm.blocked_ids = set(sync["blocked"])
            self.etm.last_sync_ts = sync["last"]

        self.staff = AccessControlManager()
        if first_run:
            self._save_head()
        self.verify_storage()

    # ----- tamper-checked storage -----
    def _mac(self, key: str, value: str) -> str:
        return hmac.new(self._mac_key, f"{key}\n{value}".encode(), hashlib.sha256).hexdigest()

    def _get(self, key: str) -> Optional[Any]:
        row = self.conn.execute("SELECT value, mac FROM state WHERE key=?", (key,)).fetchone()
        if not row:
            return None
        if not hmac.compare_digest(row[1], self._mac(key, row[0])):
            raise CryptoVerificationError(f"Saved data was edited: {key}")
        return json.loads(row[0])

    def _put(self, key: str, value: Any) -> None:
        text = canonical_json_bytes(value).decode()
        self.conn.execute("INSERT OR REPLACE INTO state VALUES (?,?,?)", (key, text, self._mac(key, text)))

    @contextmanager
    def _transaction(self):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise

    def _save_authority(self) -> None:
        self._put("authority", {"version": self.authority.blocklist_version,
                                "revoked": sorted(self.authority.revoked_devices)})

    def _current_head(self) -> List[Any]:
        row = self.conn.execute("SELECT seq, record_hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
        shift = self._get("open_shift")
        return [*(row or (0, "")), shift["id"] if shift else ""]

    def _save_head(self) -> None:
        self._put("head", self._current_head())

    def verify_storage(self) -> Dict[str, Any]:
        """Checks the ticket chain, the newest ticket and the open shift."""
        report = self.etm.verify_ledger_integrity_and_reconcile()
        if self._get("head") != self._current_head():
            raise CryptoVerificationError("Latest tickets or the open shift are missing or changed.")
        return report

    # ----- sync -----
    def sync_with_server(self, blocked_ids: List[str], server_epoch: int) -> int:
        """Simulated sync. Also renews certificates."""
        last = self.etm.last_sync_ts
        if last and server_epoch < last - DEFAULT_CONFIG.max_clock_skew_seconds:
            raise ValidationSecurityError("Server time is older than the last sync.")
        previous = self.etm.certificate
        with self._transaction():
            blocked = sorted(self.etm.blocked_ids | set(blocked_ids))
            bundle = self.authority.publish_signed_blocklist(blocked, server_epoch)
            self.etm.certificate = self.authority.issue_device_certificate(
                self.etm_id, "ETM", self.keys.public_pem(self.etm_id), server_epoch)
            try:
                count = self.etm.sync_with_server(bundle, server_epoch)
            except Exception:
                self.etm.certificate = previous
                raise
            rows = self.conn.execute("SELECT key FROM state WHERE key LIKE 'device:%'").fetchall()
            for (key,) in rows:
                d = self._get(key)
                old = d["cert"]
                d["cert"] = self.authority.issue_device_certificate(
                    old["device_id"], old["device_type"], old["public_key_pem"], server_epoch).model_dump()
                self._put(key, d)
            self._save_authority()
            self._put("sync", {"cert": self.etm.certificate.model_dump(), "blocked": blocked,
                               "version": self.etm.blocklist_version, "last": server_epoch})
            self._put("clock", {"last": server_epoch})
        return count

    # ----- staff -----
    def register_staff(self, username: str, role: Role, password: str) -> Optional[str]:
        """Setup tool. Returns the MFA secret once, for admins."""
        if self._get(f"user:{username}"):
            raise ValidationSecurityError("Username already exists.")
        secret = self.staff.register_user(username, role, password)
        if secret:
            self.keys.set_secret(f"totp:{username}", secret.encode())
        self._save_user(self.staff._users[username])
        return secret

    def _save_user(self, u: UserAccount) -> None:
        locked = self.rtc() + max(0.0, u.locked_until - time.monotonic()) if u.locked_until else 0
        self._put(f"user:{u.username}", {"role": u.role.value, "hash": u.password_hash,
                                         "failed": u.failed_attempts, "locked": int(locked)})

    def login(self, username: str, password: str, totp_code: Optional[str] = None) -> UserAccount:
        row = self._get(f"user:{username}")
        if not row:
            raise AccessDeniedError("Invalid credentials.")
        role = Role(row["role"])
        secret = self.keys.get_or_create_master_secret(f"totp:{username}").decode() \
            if role == Role.ADMIN else None
        left = max(0.0, row["locked"] - self.rtc())
        self.staff._users[username] = UserAccount(username, role, row["hash"], secret, row["failed"],
                                                  time.monotonic() + left if left else 0.0)
        try:
            return self.staff.authenticate(username, password, totp_code)
        finally:
            self._save_user(self.staff._users[username])  # lockouts survive restarts

    # ----- cards and phones -----
    def provision_device(self, actor: UserAccount, device_id: str, device_type: str,
                         balance_paise: int) -> None:
        if actor.role not in (Role.DEPOT, Role.ADMIN):
            raise AccessDeniedError("Only depot or admin staff can issue cards.")
        with self._transaction():
            if self._get(f"device:{device_id}") or self.keys.has_key(device_id):
                raise ValidationSecurityError("Device ID already used.")
            now = self.clock.now()
            pem = self.keys.generate_ecdsa_keypair(device_id)
            cert = self.authority.issue_device_certificate(device_id, device_type, pem, now)
            self._save_device(PayerDevice(device_id, device_type, self.keys, cert,
                                          self.authority, balance_paise))

    def load_device(self, device_id: str) -> PayerDevice:
        d = self._get(f"device:{device_id}")
        if not d:
            raise ValidationSecurityError("Unknown card or phone.")
        cert = DeviceCertificate(**d["cert"])
        dev = PayerDevice(device_id, cert.device_type, self.keys, cert, self.authority)
        dev.balance_paise, dev.counter = d["balance"], d["counter"]
        dev.current_day, dev.daily_spent_paise = d["day"], d["spent"]
        dev.redeemed_topup_ids, dev.payments = set(d["topups"]), d["payments"]
        dev.recent_receipts = deque((PayerReceipt(**r) for r in d["receipts"]), maxlen=5)
        row = self.conn.execute("SELECT counter FROM counters WHERE payer_id=?", (device_id,)).fetchone()
        if row and dev.counter < row[0]:
            raise ReplayAttackError("Saved card state is older than the ledger (rolled back).")
        return dev

    def _save_device(self, d: PayerDevice) -> None:
        self._put(f"device:{d.device_id}", {
            "cert": d.certificate.model_dump(), "balance": d.balance_paise, "counter": d.counter,
            "day": d.current_day, "spent": d.daily_spent_paise, "topups": sorted(d.redeemed_topup_ids),
            "payments": dict(list(d.payments.items())[-5:]),
            "receipts": [vars(r) for r in d.recent_receipts]})

    def top_up(self, actor: UserAccount, device_id: str, topup_id: str, amount_paise: int) -> int:
        if actor.role not in (Role.DEPOT, Role.ADMIN):
            raise AccessDeniedError("Only depot or admin staff can top up.")
        with self._transaction():
            dev = self.load_device(device_id)
            sig = self.keys.sign_with_key("HQ-ROOT-V1", canonical_json_bytes(
                {"action": "TOPUP", "device_id": device_id, "topup_id": topup_id,
                 "amount_paise": amount_paise}))
            balance = dev.apply_signed_topup(topup_id, amount_paise, sig)
            self._save_device(dev)
        return balance

    # ----- shifts -----
    def open_shift(self, actor: UserAccount, route_code: str) -> str:
        if actor.role != Role.CONDUCTOR:
            raise AccessDeniedError("Only a conductor can open a shift.")
        if route_code not in self.fares.table["routes"]:
            raise ValidationSecurityError("Unknown route.")
        with self._transaction():
            current = self._get("open_shift")
            if current:
                raise ValidationSecurityError("A shift is already open.")
            shift_id = f"SHF-{uuid.uuid4().hex[:8]}"
            self._put("open_shift", {"id": shift_id, "who": actor.username, "route": route_code,
                                     "cash": 0, "digital": 0, "pending": []})
            self._save_head()
        return shift_id

    def _shift(self, actor: UserAccount, shift_id: str) -> Dict[str, Any]:
        shift = self._get("open_shift")
        if not shift or shift["id"] != shift_id:
            raise ValidationSecurityError("Shift is not open.")
        if actor.username != shift["who"]:
            raise AccessDeniedError("This shift belongs to another conductor.")
        return shift

    def close_shift(self, actor: UserAccount, shift_id: str) -> Dict[str, Any]:
        with self._transaction():
            s = self._shift(actor, shift_id)
            if s["pending"]:
                raise ValidationSecurityError("Confirm or cancel pending UPI payments first.")
            summary = {"shift_id": shift_id, "who": s["who"], "cash_paise": s["cash"],
                       "digital_paise": s["digital"],
                       "total_paise": s["cash"] + s["digital"]}
            self._put(f"closed:{shift_id}", summary)
            self.conn.execute("DELETE FROM state WHERE key='open_shift'")
            self._save_head()
        return summary

    # ----- tickets -----
    def _request(self, tx_id: str, q: Dict[str, Any], mode: PaymentMode,
                 payer: Optional[str]) -> TicketRequest:
        return TicketRequest(tx_id=tx_id, etm_id=self.etm_id, route_code=q["route"],
                             passenger_count=q["full"] + q["half"], fare_paise=q["total_paise"],
                             payment_mode=mode, payer_id=payer)

    def _add_to_shift(self, shift: Dict[str, Any], tx_id: str, q: Dict[str, Any], mode: PaymentMode,
                      payer: Optional[str], seq: int) -> Dict[str, Any]:
        ticket = {"tx_id": tx_id, "shift_id": shift["id"], "start": q["start"], "end": q["end"],
                  "full": q["full"], "half": q["half"], "total_paise": q["total_paise"],
                  "mode": mode.value, "payer": payer, "seq": seq}
        self._put(f"ticket:{tx_id}", ticket)
        shift["cash" if mode == PaymentMode.CASH else "digital"] += q["total_paise"]
        self._put("open_shift", shift)
        self._save_head()
        self._put("clock", {"last": self.clock.now()})
        return ticket

    def sell(self, actor: UserAccount, shift_id: str, start: str, end: str, full: int, half: int,
             mode: PaymentMode, payer_id: Optional[str] = None,
             request_id: Optional[str] = None) -> Dict[str, Any]:
        """Cash, smart card or offline phone. Reuse request_id when retrying a tap."""
        if mode == PaymentMode.ONLINE_UPI:
            raise ValidationSecurityError("Use create_upi_order for UPI.")
        payer = None if mode == PaymentMode.CASH else payer_id
        with self._transaction():
            shift = self._shift(actor, shift_id)
            tx_id = request_id or f"TX-{uuid.uuid4().hex}"
            old = self._get(f"ticket:{tx_id}")
            if old:  # double press: return the same ticket, charge nothing
                if (old["start"], old["end"], old["full"], old["half"], old["mode"], old["payer"]) \
                        != (start, end, full, half, mode.value, payer):
                    raise ReplayAttackError("Request ID reused with different details.")
                return old
            q = self.fares.quote(shift["route"], start, end, full, half)
            if mode not in q["modes"]:
                raise LimitExceededError("Fare too high for this mode. Use cash or UPI.")
            req = self._request(tx_id, q, mode, payer)
            if mode == PaymentMode.CASH:
                seq = self.etm.record_cash_ticket(req)["seq"]
            else:
                dev = self.load_device(payer)
                challenge, sig = self.etm.create_payment_challenge(req)
                response = dev.authorize_payment(self.etm.certificate, challenge, sig, self.clock.now())
                receipt = self.etm.process_offline_digital_payment(req, response)
                dev.store_etm_receipt(receipt)
                self._save_device(dev)
                seq = receipt.etm_seq
            return self._add_to_shift(shift, tx_id, q, mode, payer, seq)

    # ----- online UPI: PENDING -> PAID -----
    def create_upi_order(self, actor: UserAccount, shift_id: str, start: str, end: str,
                         full: int, half: int, payer_id: str) -> Dict[str, Any]:
        with self._transaction():
            shift = self._shift(actor, shift_id)
            q = self.fares.quote(shift["route"], start, end, full, half)
            q.pop("modes")
            order_id = f"order_sim_{uuid.uuid4().hex[:16]}"
            self._request(f"TX-{order_id}", q, PaymentMode.ONLINE_UPI, payer_id)  # validate now
            order = {"order_id": order_id, "status": "PENDING", "quote": q, "payer": payer_id,
                     "shift_id": shift_id}
            self._put(f"order:{order_id}", order)
            shift["pending"].append(order_id)
            self._put("open_shift", shift)
        return order

    def cancel_upi_order(self, actor: UserAccount, shift_id: str, order_id: str) -> None:
        with self._transaction():
            shift = self._shift(actor, shift_id)
            order = self._get(f"order:{order_id}")
            if order_id not in shift["pending"]:
                raise ValidationSecurityError("No such pending order.")
            shift["pending"].remove(order_id)
            self._put("open_shift", shift)
            self._put(f"order:{order_id}", {**order, "status": "CANCELLED"})

    def confirm_upi(self, raw_body: bytes, signature: str, event_id: str) -> Dict[str, Any]:
        """Called by the server when Razorpay (test mode) sends a webhook."""
        try:
            order_id = json.loads(raw_body)["payload"]["payment"]["entity"]["order_id"]
        except (KeyError, ValueError, TypeError) as exc:
            raise ValidationSecurityError("Malformed webhook.") from exc
        with self._transaction():
            order = self._get(f"order:{order_id}")
            if not order:
                raise ValidationSecurityError("Unknown order.")
            # Nothing above is trusted until the signature passes here
            result = RazorpayWebhookVerifier(self.keys).verify_and_parse(
                raw_body, signature, event_id, order_id, order["quote"]["total_paise"])
            if order["status"] in ("PAID", "REFUND_NEEDED"):
                return order
            shift = self._get("open_shift")
            if order["status"] == "CANCELLED" or not shift or shift["id"] != order["shift_id"]:
                order["status"] = "REFUND_NEEDED"  # money arrived for a cancelled order
            else:
                tx_id = f"TX-{order_id}"
                req = self._request(tx_id, order["quote"], PaymentMode.ONLINE_UPI, order["payer"])
                entry = self.etm.record_confirmed_online_upi(req, result)
                shift["pending"].remove(order_id)
                self._add_to_shift(shift, tx_id, order["quote"], PaymentMode.ONLINE_UPI,
                                   order["payer"], entry["seq"])
                order["status"] = "PAID"
            self._put(f"order:{order_id}", order)
        return order

    def close(self) -> None:
        self.conn.close()