"""
The SQL Server `max server memory (mb)` parameter comes from the scanned
account and is never passed to eval() (Security Agent finding f-3d76f1e4).
Only arithmetic over numbers is evaluated; anything else skips the check.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from services.rds.drivers import RdsMssql as mssql  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


@pytest.mark.parametrize('expression, expected', [
    ('100', 100),
    ('16777216*3/4', 12582912.0),
    ('(16777216 - 1048576) // 2', 7864320),
    ('-5 + 10', 5),
])
def test_arithmetic_formulas_are_evaluated(expression, expected):
    assert mssql._evalArithmetic(expression) == expected


@pytest.mark.parametrize('expression', [
    "().__class__.__base__.__subclasses__()",
    "__import__('os').system('id')",
    "16777216 ** 99999999",
    "[1, 2]",
    "'1' * 3",
    "True + 1",
    "1/0",
    "1" * 300,
    "",
    None,
])
def test_anything_else_is_rejected(expression):
    assert mssql._evalArithmetic(expression) is None


def _driver(value):
    driver = mssql.RdsMssql.__new__(mssql.RdsMssql)
    driver.isCustom = False
    driver.results = {}
    driver.instInfo = {'specification': {'memoryInGiB': 16}}
    driver.dbParams = {'max server memory (mb)': value}
    return driver


def test_check_skips_a_non_arithmetic_parameter_without_evaluating_it(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('eval must not be called')

    monkeypatch.setattr('builtins.eval', forbidden)
    driver = _driver("{DBInstanceClassMemory.__class__.__base__.__subclasses__()}")
    driver._checkParamMaxServerMemory()
    assert driver.results == {}


def test_check_still_evaluates_the_documented_formula():
    driver = _driver('{DBInstanceClassMemory*3/4}')
    driver._checkParamMaxServerMemory()
    assert 'MSSQL__ParamMaxMemoryTooHigh' in driver.results
