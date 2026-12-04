"""Friendly entry points for people who do not know the command-line flags."""

import pytest
from typer.testing import CliRunner

from mailrecon.cli.app import app
from tests.test_cli import FakeInvestigationService, FakeReconService, FakeRefinementStateService


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr("mailrecon.cli.app._build_recon_service", lambda use_hibp: FakeReconService())
    monkeypatch.setattr("mailrecon.cli.app._build_investigation_service", lambda use_hibp: FakeInvestigationService())
    monkeypatch.setattr("mailrecon.cli.app._build_refinement_state_service", lambda: FakeRefinementStateService())
    monkeypatch.setattr("mailrecon.cli.app._is_interactive_terminal", lambda: True)


def test_menu_analyzes_an_email(offline):
    result = CliRunner().invoke(app, [], input="1\nperson@example.com\nn\n")
    assert result.exit_code == 0, result.exception
    assert "Verificar um e-mail" in result.stdout
    assert "Análise MailRecon" in result.stdout
    assert "Resultados em poucas palavras" in result.stdout


def test_menu_can_save_report(offline, tmp_path):
    report = tmp_path / "analise.md"
    result = CliRunner().invoke(app, [], input=f"1\nperson@example.com\ns\n{report}\n")
    assert result.exit_code == 0, result.exception
    assert report.exists()


def test_menu_in_english_and_exit(offline):
    result = CliRunner().invoke(app, ["--language", "en"], input="0\n")
    assert result.exit_code == 0
    assert "Check one email address" in result.stdout
    assert "Done." in result.stdout


def test_menu_rejects_unknown_option(offline):
    result = CliRunner().invoke(app, [], input="9\n")
    assert result.exit_code == 0
    assert "não existe" in result.stdout


def test_menu_shows_help(offline):
    result = CliRunner().invoke(app, [], input="4\n")
    assert "Exemplos" in result.stdout


def test_analyze_asks_for_missing_email_in_a_terminal(offline):
    result = CliRunner().invoke(app, ["analyze"], input="person@example.com\n")
    assert result.exit_code == 0, result.exception
    assert "Digite o e-mail" in result.stdout


def test_scripts_without_terminal_still_get_help():
    result = CliRunner().invoke(app, [])
    assert result.exit_code == 0
    assert "Exemplos" in result.stdout
    assert "Comandos" in result.stdout


def test_plain_summary_keeps_masked_email(offline):
    result = CliRunner().invoke(app, ["analyze", "person@example.com"])
    assert "p****n@example.com" in result.stdout.split("Detalhes")[0]
