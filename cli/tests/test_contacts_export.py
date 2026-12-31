"""contacts export [--format vcf|csv|md] [--book] [--label] [--q] [--starred] [--bom] [-o <file>]: the address book as one file,
to standard output unless -o names a file (a text file one pipes on), the query as given, a refusal in the server's words."""

from hearth_cli import abilities
from hearth_cli.abilities import usage_lines

from conftest import CONTACTS_CSV, CONTACTS_MD, CONTACTS_VCF, phase2_index


def test_the_command():
    cmds = {c.ability["id"]: c for c in abilities.commands(phase2_index())}
    ex = cmds["contacts-export"]
    assert ex.words == ("contacts", "export") and ex.bytes and ex.stdout_default
    assert not cmds["contacts-vcard"].stdout_default, "the other files keep the server's name by default"
    assert usage_lines(phase2_index())["contacts-export"] == "hearth-cli contacts export [--format <value>] [--book <value>] [--label <value>] [--q <value>] [--starred <value>] [--bom <value>] [-o <file>]"


def test_to_standard_output_by_default(signed_in, run):
    api = signed_in
    code, out, err = run("contacts", "export")
    assert code == 0, err
    method, path, headers, body, query = api.log[-1]
    assert (method, path, query) == ("GET", "/api/v1/contacts/export", {})
    assert out == CONTACTS_VCF.decode() and err == "", "the vCard alone on standard output, no line about it"
    code, out, err = run("contacts", "export", "--format", "md")
    assert out == CONTACTS_MD.decode() and api.log[-1][4] == {"format": "md"}


def test_formats_and_a_file(signed_in, run, tmp_path):
    api = signed_in
    target = tmp_path / "mine.csv"
    code, out, err = run("contacts", "export", "--format", "csv", "--label", "Família", "--bom", "1", "-o", str(target))
    assert code == 0, err
    assert target.read_bytes() == CONTACTS_CSV
    assert api.log[-1][4] == {"format": "csv", "label": "Família", "bom": "1"}, "the options travel as the query"
    assert "saved" in out
    code, out, err = run("contacts", "export", "--format", "md", "-o", str(tmp_path))
    assert code == 0, err
    assert (tmp_path / "contacts-2026-12-31.md").read_bytes() == CONTACTS_MD, "-o <folder>: the server's name, in there"
    code, out, err = run("contacts", "export", "--format", "pdf")
    assert code == 1 and err.strip() == "hearth-cli: format is vcf, csv or md"
