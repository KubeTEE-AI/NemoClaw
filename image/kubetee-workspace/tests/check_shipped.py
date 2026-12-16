# SPDX-License-Identifier: Apache-2.0
"""Check that a kubetee_workspace.py is the shipped build, not a test build.

    check_shipped.py PROGRAM

The shipped program binds TEST_BUILD exactly once, at module level, as
`TEST_BUILD = False`, and nothing else names it as a string. The image build
runs this check on the program it installs; the unit tests run it too.
"""

import ast
import sys

NAME = "TEST_BUILD"


def bindings(tree):
    """Every node that binds NAME, or names it as a string."""
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == NAME and not isinstance(node.ctx, ast.Load):
            found.append(node)
        elif isinstance(node, ast.Constant) and node.value == NAME:
            found.append(node)
        elif isinstance(node, (ast.Global, ast.Nonlocal)) and NAME in node.names:
            found.append(node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)) and any(
            (alias.asname or alias.name) == NAME for alias in node.names
        ):
            found.append(node)
        elif (
            isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)
            )
            and getattr(node, "name", None) == NAME
        ):
            found.append(node)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == NAME:
            found.append(node)
        elif isinstance(node, ast.MatchMapping) and node.rest == NAME:
            found.append(node)
        elif isinstance(node, ast.Attribute) and node.attr == NAME:
            found.append(node)
    return found


def problem(source):
    """Why SOURCE is not the shipped build, or None."""
    tree = ast.parse(source)
    found = bindings(tree)
    shipped = [
        node
        for node in tree.body
        if isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == NAME
        and isinstance(node.value, ast.Constant)
        and node.value.value is False
    ]
    if len(shipped) != 1:
        return f"{NAME} is not set to False exactly once at module level"
    if len(found) != 1:
        return f"{NAME} is bound or named {len(found)} times, not once"
    if found[0] is not shipped[0].targets[0]:
        return f"{NAME} is bound somewhere other than `{NAME} = False`"
    return None


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as handle:
        reason = problem(handle.read())
    if reason:
        print(f"{argv[1]}: {reason}", file=sys.stderr)
        return 1
    print(f"{argv[1]}: shipped build")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
