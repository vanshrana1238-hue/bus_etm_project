"""Voice gate tests with a fake voice model: no microphone or downloads needed."""
import io
import wave
from array import array

import pytest

from genai_engine import GenAIEngine
from security import AccessDeniedError, ValidationSecurityError
from test_genai import FakeLLM, HEARD, shop  # noqa: F401  (shop is a shared fixture)
from voice_gate import VoiceGate


def wav(level, seconds=2, rate=16_000):
    out = io.BytesIO()
    with wave.open(out, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(array("h", [level] * int(rate * seconds)).tobytes())
    return out.getvalue()


RAM, STRANGER = wav(1000), wav(9000)


def fake_embed(data):
    with wave.open(io.BytesIO(data)) as w:
        first = array("h", w.readframes(1))[0]
    return [1.0, 0.0] if first < 5000 else [0.0, 1.0]


@pytest.fixture
def gate(shop):  # noqa: F811
    store, _, llm, ram, depot, shift = shop
    voice = VoiceGate(store, fake_embed)
    voice.enrol(depot, "ram", [RAM] * 3, consent=True)
    llm.reply = HEARD
    return voice, GenAIEngine(store, llm, voice), llm, ram, depot, shift


def test_right_voice_reaches_ai(gate):
    _, ai, _, ram, _, shift = gate
    assert ai.suggest(ram, shift, audio=RAM, mime="audio/wav")["full_count"] == 2


def test_wrong_voice_never_reaches_ai(gate):
    _, ai, llm, ram, depot, shift = gate
    llm.reply = RuntimeError("AI must not be called")
    with pytest.raises(AccessDeniedError, match="did not match"):
        ai.suggest(ram, shift, audio=STRANGER, mime="audio/wav")
    assert any("rejected" in line for line in ai.alerts(depot))


def test_no_gate_means_no_audio(shop):  # noqa: F811
    _, ai, _, ram, _, shift = shop
    with pytest.raises(AccessDeniedError):
        ai.suggest(ram, shift, audio=RAM, mime="audio/wav")


def test_enrolment_rules(gate):
    voice, _, _, ram, depot, _ = gate
    with pytest.raises(AccessDeniedError):
        voice.enrol(ram, "ram", [RAM] * 3, consent=True)
    for samples, consent in ([[RAM] * 3, False], [[RAM] * 2, True], [[RAM, RAM, STRANGER], True]):
        with pytest.raises(ValidationSecurityError):
            voice.enrol(depot, "ram", samples, consent=consent)


@pytest.mark.parametrize("bad", [b"junk", wav(0), wav(1000, 0.5), wav(1000, 2, 8_000)])
def test_bad_audio_rejected(gate, bad):
    voice, _, _, ram, _, _ = gate
    with pytest.raises(ValidationSecurityError):
        voice.verify(ram, bad)


def test_delete_voiceprint(gate):
    voice, _, _, ram, _, _ = gate
    voice.delete(ram, "ram")
    with pytest.raises(AccessDeniedError, match="not enrolled"):
        voice.verify(ram, RAM)