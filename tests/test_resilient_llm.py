import pytest
from langchain_core.runnables import RunnableLambda
from langchain_google_genai.chat_models import GoogleAPIError

from app.llm import ResilientLLM

FAST = {"initial": 0.0, "max": 0.0}


def overloaded():
    return GoogleAPIError(code=503, response_json={"error": {"message": "high demand"}}, response=None)


class StubModel:
    """Fails with the given errors in order, then succeeds. Counts every attempt."""

    def __init__(self, errors=(), result="OK", always=None):
        self.errors = list(errors)
        self.result = result
        self.always = always
        self.attempts = 0

    def with_structured_output(self, schema, **kwargs):
        def run(_):
            self.attempts += 1
            if self.always is not None:
                raise self.always
            if self.errors:
                raise self.errors.pop(0)
            return self.result

        return RunnableLambda(run)


def test_temporary_overload_is_retried_until_success():
    primary = StubModel(errors=[overloaded(), overloaded()])
    chain = ResilientLLM(primary, attempts=4, wait=FAST).with_structured_output(dict)
    assert chain.invoke("x") == "OK"
    assert primary.attempts == 3


def test_backup_model_is_used_when_primary_stays_overloaded():
    primary = StubModel(always=overloaded())
    backup = StubModel(result="FROM_BACKUP")
    chain = ResilientLLM(primary, backup, attempts=3, wait=FAST).with_structured_output(dict)
    assert chain.invoke("x") == "FROM_BACKUP"
    assert primary.attempts == 3 and backup.attempts == 1


def test_gives_up_when_everything_is_overloaded():
    primary = StubModel(always=overloaded())
    backup = StubModel(always=overloaded())
    chain = ResilientLLM(primary, backup, attempts=2, wait=FAST).with_structured_output(dict)
    with pytest.raises(GoogleAPIError):
        chain.invoke("x")


def test_permanent_errors_are_not_retried_and_skip_the_backup():
    primary = StubModel(always=ValueError("bad request"))
    backup = StubModel()
    chain = ResilientLLM(primary, backup, attempts=4, wait=FAST).with_structured_output(dict)
    with pytest.raises(ValueError):
        chain.invoke("x")
    assert primary.attempts == 1 and backup.attempts == 0


def test_dropped_connections_are_retried():
    """Regression found by the Step 13 evaluation: WinError 10054 (httpx.ConnectError) ended whole runs."""
    import httpx

    for error in (httpx.ConnectError("[WinError 10054] connection forcibly closed"), httpx.ReadError("reset"),
                  ConnectionResetError("reset by peer")):
        primary = StubModel(errors=[error, error])
        chain = ResilientLLM(primary, attempts=4, wait=FAST).with_structured_output(dict)
        assert chain.invoke("x") == "OK" and primary.attempts == 3
