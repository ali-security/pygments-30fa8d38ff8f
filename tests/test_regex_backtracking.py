"""
    Catastrophic regex backtracking tests
    ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

    Checks that inputs which made some lexers backtrack for minutes or
    longer (CVE-2022-40896, CVE-2026-4539) are tokenized quickly.

    :copyright: Copyright 2006-2021 by the Pygments team, see AUTHORS.
    :license: BSD, see LICENSE for details.
"""

import time

import pytest

from pygments.lexers import AdlLexer, AutoItLexer, FantomLexer, \
    PropertiesLexer, SmithyLexer

# Generous, so that the tests do not fail when starved for CPU time.
MAX_TIME = 5


def assert_fast_tokenization(lexer, text):
    """Show that a given string is tokenized quickly."""
    start_time = time.time()
    list(lexer.get_tokens(text))
    assert time.time() - start_time < MAX_TIME, 'possible backtracking bug'


@pytest.mark.parametrize(
    'text',
    (
        # metadata statement without an assignment
        'metadata' + ' ' * 5000 + '\n',
        # unterminated strings full of backslashes
        '"' + '\\' * 100 + '\n',
        "'" + '\\' * 100 + '\n',
        # unterminated strings full of newlines
        '"' + '\n' * 100 + 'x\n',
        "'" + '\n' * 100 + 'x\n',
    ),
    ids=('metadata', 'dq-backslashes', 'sq-backslashes', 'dq-newlines',
         'sq-newlines'),
)
def test_smithy_backtracking(text):
    assert_fast_tokenization(SmithyLexer(), text)


@pytest.mark.parametrize(
    'text',
    (
        # line without a separator, with a long run of whitespace
        'key' + ' ' * 5000 + 'value\n',
        'key' + '\t' * 5000 + 'value\n',
    ),
    ids=('spaces', 'tabs'),
)
def test_properties_backtracking(text):
    assert_fast_tokenization(PropertiesLexer(), text)


@pytest.mark.parametrize(
    'text',
    (
        # long run of whitespace on a single line
        ' \t' * 10000 + 'x\n',
        # many whitespace-only lines
        ' \n' * 10000 + 'y\n',
    ),
    ids=('whitespace-run', 'whitespace-lines'),
)
def test_autoit_backtracking(text):
    assert_fast_tokenization(AutoItLexer(), text)


@pytest.mark.parametrize(
    'text',
    (
        # long word
        'a' * 30000 + '\n',
        # long word in an unterminated comment
        '/*' + 'b' * 30000 + '\n',
    ),
    ids=('long-word', 'long-word-in-comment'),
)
def test_fantom_backtracking(text):
    assert_fast_tokenization(FantomLexer(), text)


@pytest.mark.parametrize(
    'text',
    (
        # long run of blanks followed by an unexpected character
        ' ' * 30000 + 'a',
        '\t' * 30000 + 'x',
        # long word that is not an archetype id
        'A' * 30000 + '-',
        # long run of hex digits in the metadata that is not a GUID
        'archetype (uid=' + 'A' * 30000 + '-)',
    ),
    ids=('blanks', 'tabs', 'long-word', 'guid'),
)
def test_adl_backtracking(text):
    assert_fast_tokenization(AdlLexer(), text)
