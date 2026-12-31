"""A YAML reader for text that somebody sends us (TEL-05, RSP-02). Pure code.

PyYAML's scanner looks back over every open bracket at each new token, so 3 KB of `[` keep it busy
for many seconds. `BoundedLoader` is its safe loader that gives up at a depth no honest file
reaches. It asks the scanner itself how deep it is: counting brackets in the text beforehand would
have to guess which ones are in quotes and comments, and `it's` is enough to guess wrong.

Limit the length of the text as well: the time still grows with it.
"""

from typing import Any

import yaml

MAX_LEVELS = 20


class TooDeepError(yaml.MarkedYAMLError):
    """More levels than any honest file has."""


class BadValueError(yaml.MarkedYAMLError):
    """A value that is not what its tag says, such as `!!int ''` or a date in month 13."""


class BoundedLoader(yaml.SafeLoader):
    """yaml.SafeLoader that raises TooDeepError, a YAMLError, beyond MAX_LEVELS, and a YAMLError
    with the line for a value it cannot make: PyYAML lets a KeyError or an IndexError out there."""

    # What PyYAML's scanner keeps; its types are not published.
    flow_level: int  # open brackets and braces
    indents: list[int]  # the open levels of indentation

    def _refuse(self) -> None:
        raise TooDeepError(problem=f"more than {MAX_LEVELS} levels", problem_mark=self.get_mark())

    def fetch_flow_collection_start(self, token_class: Any) -> None:
        if self.flow_level >= MAX_LEVELS:
            self._refuse()
        super().fetch_flow_collection_start(token_class)

    def add_indent(self, column: int) -> bool:
        added: bool = super().add_indent(column)
        if len(self.indents) > MAX_LEVELS:
            self._refuse()
        return added

    def construct_object(self, node: yaml.Node, deep: bool = False) -> Any:
        try:
            return super().construct_object(node, deep=deep)
        except (LookupError, ValueError, AttributeError, TypeError, ArithmeticError) as error:
            raise BadValueError(
                problem=f"this is not a valid {node.tag.rsplit(':', 1)[-1]}",
                problem_mark=node.start_mark,
            ) from error
