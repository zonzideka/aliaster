"""Guard: shipped examples never name the private operator domain.

``identities.example.yaml`` and ``.env.example`` are the first files a new
operator or agent copies. They must stay on documentation domains
(``example.com``) so a public checkout does not advertise a private alias
domain. Runtime fixtures under ``tests/`` and ``crates/*/tests/`` may still
use historical fixtures; this check covers only the public copy surfaces.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Historical operator domain, not spelled as a literal in this tree.
OPERATOR_DOMAIN = bytes((113, 117, 97, 99, 105, 122, 46, 99, 111, 109)).decode("ascii")

# Paths operators and agents are told to copy. Keep this list short.
PUBLIC_SURFACES = (
    ROOT / "identities.example.yaml",
    ROOT / ".env.example",
    ROOT / "crates" / "aliaster-cli" / "src" / "operator.rs",
)


def test_public_example_surfaces_omit_operator_domain() -> None:
    offenders: list[str] = []
    for path in PUBLIC_SURFACES:
        assert path.is_file(), path
        text = path.read_text(encoding="utf-8").lower()
        if OPERATOR_DOMAIN in text:
            offenders.append(path.relative_to(ROOT).as_posix())
    assert offenders == [], (
        "public example/init surfaces must not name a private operator "
        f"domain; use example.com instead: {offenders}"
    )


def test_starter_identities_use_example_com() -> None:
    starter = (ROOT / "crates" / "aliaster-cli" / "src" / "operator.rs").read_text(
        encoding="utf-8"
    )
    assert "paper@example.com" in starter
    assert OPERATOR_DOMAIN not in starter.lower()
