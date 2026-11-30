"""Baysöz Labs <baysozlabs@proton.me> — CLI and report contract tests."""

from __future__ import annotations

import json

import pytest
from baysoz_certlattice import VENDOR, __version__
from baysoz_certlattice.cli import main

from .fixtures import certificate, cluster_issuer, documents


def _write_fixture(tmp_path, text: str):
    path = tmp_path / "adversarial.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_version_output_attributes_vendor(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert __version__ in output
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output


def test_help_output_attributes_vendor(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output


def test_clean_check_returns_zero(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write_fixture(tmp_path, documents(certificate(), cluster_issuer()))
    assert main(["check", str(path)]) == 0
    output = capsys.readouterr().out
    assert "No conformance findings." in output
    assert VENDOR in output


def test_failing_check_returns_one(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write_fixture(
        tmp_path,
        documents(
            certificate(spec_extra={"duration": "30m"}),
            cluster_issuer(),
        ),
    )
    assert main(["check", str(path)]) == 1
    output = capsys.readouterr().out
    assert "CERT007" in output
    assert "Gate: FAIL" in output


def test_fail_on_none_returns_zero(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write_fixture(
        tmp_path,
        documents(certificate(spec_extra={"duration": "30m"}), cluster_issuer()),
    )
    assert main(["check", str(path), "--fail-on", "none"]) == 0
    assert "Gate: PASS" in capsys.readouterr().out


def test_sarif_output_is_valid_and_attributed(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write_fixture(
        tmp_path,
        documents(certificate(spec_extra={"duration": "30m"}), cluster_issuer()),
    )
    assert main(["check", str(path), "--format", "sarif"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["organization"] == VENDOR
    assert run["properties"]["vendor"] == VENDOR
    assert any(result["ruleId"] == "CERT007" for result in run["results"])
    assert len(run["tool"]["driver"]["rules"]) == 30


def test_json_output_is_valid(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write_fixture(tmp_path, documents(certificate(), cluster_issuer()))
    assert main(["check", str(path), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["vendor"] == VENDOR
    assert payload["findings"] == []


def test_rules_and_explain_commands(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules", "--format", "json"]) == 0
    catalog = json.loads(capsys.readouterr().out)
    assert catalog["vendor"] == VENDOR
    assert len(catalog["rules"]) == 30
    assert main(["explain", "cert016"]) == 0
    explanation = capsys.readouterr().out
    assert "CERT016" in explanation
    assert "Baysöz Labs" in explanation
    assert main(["explain", "CERT999"]) == 2
