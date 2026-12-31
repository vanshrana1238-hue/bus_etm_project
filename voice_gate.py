"""
voice_gate.py - Lets only the enrolled conductor's voice reach the AI.
An extra filter, NOT proof of identity: recordings and cloned voices can fool it.

Try the real model:
  python voice_gate.py record me1.wav
  python voice_gate.py compare me1.wav,me2.wav,me3.wav me4.wav,friend1.wav
"""
from __future__ import annotations

import io
import json
import math
import sys
import uuid
import wave
from array import array
from typing import Callable, List, Sequence

from security import AccessDeniedError, Role, UserAccount, ValidationSecurityError

RATE = 16_000
DEFAULT_THRESHOLD = 0.45  # a starting guess: tune it with your own recordings
MIN_SAMPLES = 3
Embedder = Callable[[bytes], List[float]]


def read_wav(data: bytes) -> array:
    """Accepts only a clear 16 kHz, mono, 16-bit WAV of 1.5 to 15 seconds."""
    try:
        with wave.open(io.BytesIO(data)) as w:
            if (w.getframerate(), w.getnchannels(), w.getsampwidth()) != (RATE, 1, 2):
                raise ValidationSecurityError("Audio must be 16 kHz, mono, 16-bit WAV.")
            samples = array("h", w.readframes(w.getnframes()))  # WAV is little-endian
    except (wave.Error, EOFError, ValueError) as exc:
        raise ValidationSecurityError("Not a valid WAV file.") from exc
    if sys.byteorder == "big":
        samples.byteswap()
    if not 1.5 * RATE <= len(samples) <= 15 * RATE:
        raise ValidationSecurityError("Speak for 1.5 to 15 seconds.")
    if math.sqrt(sum(s * s for s in samples) / len(samples)) < 200:
        raise ValidationSecurityError("Too quiet. Speak closer to the microphone.")
    return samples


def cosine(a: Sequence[float], b: Sequence[float]) -> float:
    """1.0 means the two voice fingerprints point the same way."""
    size = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return sum(x * y for x, y in zip(a, b, strict=True)) / size if size else 0.0


class SpeechBrainEmbedder:
    """Turns speech into numbers using a model already trained by others (runs on this device)."""

    def __init__(self) -> None:
        from speechbrain.inference.speaker import EncoderClassifier
        from speechbrain.utils.fetching import LocalStrategy
        self._model = EncoderClassifier.from_hparams(
            source="speechbrain/spkrec-ecapa-voxceleb", savedir="pretrained_models/ecapa",
            local_strategy=LocalStrategy.COPY)  # copying avoids a Windows permission error

    def __call__(self, data: bytes) -> List[float]:
        import torch
        signal = torch.tensor(read_wav(data).tolist(), dtype=torch.float32) / 32768.0
        return self._model.encode_batch(signal.unsqueeze(0)).squeeze().tolist()


class VoiceGate:
    def __init__(self, store, embed: Embedder, threshold: float = DEFAULT_THRESHOLD) -> None:
        self.store, self.embed, self.threshold = store, embed, threshold

    def _voiceprint(self, data: bytes) -> List[float]:
        read_wav(data)
        return self.embed(data)

    def enrol(self, witness: UserAccount, username: str, samples: List[bytes], consent: bool) -> None:
        """A depot person watches, so a stolen password cannot enrol a new voice."""
        if witness.role not in (Role.DEPOT, Role.ADMIN):
            raise AccessDeniedError("Depot or admin staff must supervise enrolment.")
        user = self.store._get(f"user:{username}")
        if not user or user["role"] != Role.CONDUCTOR.value:
            raise ValidationSecurityError("Unknown conductor.")
        if consent is not True:
            raise ValidationSecurityError("The conductor's consent is required.")
        if len(samples) < MIN_SAMPLES:
            raise ValidationSecurityError(f"Record at least {MIN_SAMPLES} samples.")
        prints = [self._voiceprint(s) for s in samples]
        if any(cosine(a, b) < self.threshold for i, a in enumerate(prints) for b in prints[i + 1:]):
            raise ValidationSecurityError("Samples do not sound like one person. Record again.")
        average = [sum(column) / len(prints) for column in zip(*prints)]
        # Saved inside the encrypted keystore; the recordings themselves are not kept
        self.store.keys.set_secret(f"voice:{username}", json.dumps(average).encode())

    def delete(self, actor: UserAccount, username: str) -> None:
        if actor.username != username and actor.role not in (Role.DEPOT, Role.ADMIN):
            raise AccessDeniedError("You cannot delete this voiceprint.")
        if self.store.keys._secrets.pop(f"voice:{username}", None) is not None:
            self.store.keys._save()

    def verify(self, actor: UserAccount, data: bytes) -> float:
        saved = self.store.keys._secrets.get(f"voice:{actor.username}")
        if saved is None:
            raise AccessDeniedError("Voice not enrolled. Use the manual menu.")
        score = cosine(json.loads(saved), self._voiceprint(data))
        if score < self.threshold:
            self.store._put(f"alert:{uuid.uuid4().hex}", {
                "type": "VOICE_MISMATCH", "who": actor.username, "detail": "Voice did not match."})
            raise AccessDeniedError("Voice did not match. Try again or use the manual menu.")
        return score


def _record(path: str, seconds: int = 4) -> None:
    import sounddevice
    input(f"Press Enter, then speak for {seconds} seconds...")
    audio = sounddevice.rec(seconds * RATE, samplerate=RATE, channels=1, dtype="int16")
    sounddevice.wait()
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(RATE)
        w.writeframes(audio.tobytes())
    print("Saved", path)


def _compare(enrol_files: str, test_files: str) -> None:
    embed = SpeechBrainEmbedder()

    def load(path: str) -> List[float]:
        with open(path, "rb") as handle:
            return embed(handle.read())

    prints = [load(p) for p in enrol_files.split(",")]
    average = [sum(column) / len(prints) for column in zip(*prints)]
    for path in test_files.split(","):
        print(f"{path}: {cosine(average, load(path)):.3f}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "record":
        _record(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == "compare":
        _compare(sys.argv[2], sys.argv[3])
    else:
        print(__doc__)