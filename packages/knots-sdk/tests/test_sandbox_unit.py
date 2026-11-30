"""Parts of the sandbox that can be checked without confining the test process."""

import struct

import pytest
from knots.protocol import Mode
from knots.sandbox import Config, Limits, SandboxError, _assemble, _Insn, seccomp_program

LOAD_WORD_ABSOLUTE = 0x20
ARCHITECTURE_OFFSET = 4
RETURN = 0x06
JUMP_IF_EQUAL = 0x15
OWN_PID = 4242


def test_the_filter_program_assembles_and_ends_in_returns() -> None:
    program = seccomp_program(OWN_PID)
    assert len(program) % 8 == 0
    instructions = [struct.unpack("=HBBI", program[i : i + 8]) for i in range(0, len(program), 8)]
    first_code, _, _, first_k = instructions[0]
    assert (first_code, first_k) == (LOAD_WORD_ABSOLUTE, ARCHITECTURE_OFFSET)
    assert instructions[-1][0] == RETURN
    assert any(code == JUMP_IF_EQUAL and k == OWN_PID for code, _, _, k in instructions)


def test_a_jump_out_of_range_is_refused() -> None:
    far: list[_Insn | str] = [
        _Insn(0x15, 1, "end", 0),
        *(_Insn(0x06, 0) for _ in range(300)),
        "end",
        _Insn(0x06, 0),
    ]
    with pytest.raises(SandboxError):
        _assemble(far)


def test_the_config_round_trips() -> None:
    config = Config(
        Mode.TEST,
        "/run/knots-x",
        ("/usr/lib",),
        Limits(memory_bytes=1 << 30),
        notebook="f.ipynb",
        test="t.py",
    )
    assert Config.from_json(config.to_json()) == config
