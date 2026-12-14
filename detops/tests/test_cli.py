from __future__ import annotations

import copy
import json

from conftest import BASE_RULE
from detops.cli import main


def test_validate_cli_json(repo, capsys) -> None:
    code = main(["--config", str(repo.root / "detops.yml"), "validate", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["ok"] is True
    assert payload["rule_count"] == 1


def test_validate_cli_fails_bad_rule(repo, capsys) -> None:
    data = copy.deepcopy(BASE_RULE)
    data["id"] = "broken"
    repo.write_rule(data)
    code = main(["--config", str(repo.root / "detops.yml"), "validate"])
    output = capsys.readouterr().out
    assert code == 1
    assert "invalid_id" in output
