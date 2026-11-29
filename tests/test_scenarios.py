"""scenarios.py testleri. Sadece dosya okur; VAmPI'nin çalışması gerekmez."""

from pathlib import Path

from authz_tester.openapi import load_operations
from authz_tester.policy import load_policy
from authz_tester.scenarios import ActorRole, Scenario, generate_scenarios

POLICY_PATH = Path(__file__).parent.parent / "policies" / "vampi.yaml"


def _scenarios() -> list[Scenario]:
    policy = load_policy(POLICY_PATH)
    return generate_scenarios(policy, load_operations(policy.target.openapi))


def _expectations(operation_key: str) -> dict[ActorRole | None, bool | None]:
    return {s.actor: s.expect_allowed for s in _scenarios() if s.operation.key == operation_key}


def test_four_actors_per_rule_and_one_scenario_for_skip() -> None:
    # 14 işlemden 13'ü test ediliyor (4 aktör), GET /createdb atlanıyor (1 senaryo).
    assert len(_scenarios()) == 13 * 4 + 1


def test_owner_rule_allows_only_the_owner() -> None:
    assert _expectations("GET /books/v1/{book_title}") == {
        ActorRole.OWNER: True,
        ActorRole.OTHER: False,
        ActorRole.ADMIN: False,
        ActorRole.ANONYMOUS: False,
    }


def test_authenticated_rule_denies_only_anonymous() -> None:
    expectations = _expectations("GET /me")
    assert expectations[ActorRole.ANONYMOUS] is False
    assert all(expectations[actor] for actor in (ActorRole.OWNER, ActorRole.OTHER, ActorRole.ADMIN))


def test_admin_rule_allows_only_the_admin() -> None:
    expectations = _expectations("GET /users/v1/_debug")
    assert [actor for actor, allowed in expectations.items() if allowed] == [ActorRole.ADMIN]


def test_skip_rule_produces_a_single_scenario_without_actor() -> None:
    assert _expectations("GET /createdb") == {None: None}


def test_anonymous_scenario_has_no_user() -> None:
    anonymous = [s for s in _scenarios() if s.actor is ActorRole.ANONYMOUS]
    assert anonymous and all(s.user is None for s in anonymous)
