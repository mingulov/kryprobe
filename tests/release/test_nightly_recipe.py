# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate the single-line fresh nightly recipe without executing Markdown."""
import argparse
from pathlib import Path
import re
import shlex
import unittest


ROOT = Path(__file__).resolve().parents[2]


def recipe(line):
    tokens = shlex.split(line, comments=True)
    if tokens[:3] != ["rustup", "toolchain", "install"]:
        raise ValueError("unexpected toolchain command")
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("channel")
    parser.add_argument("-c", "--component", action="append", default=[])
    parser.add_argument("--profile", default="default", choices=("minimal", "default"))
    args = parser.parse_args(tokens[3:])
    extras = {item for value in args.component for item in value.split(",")}
    if args.profile == "default":
        extras.update({"clippy", "rustfmt"})
    return args.channel, extras


def published_recipe():
    doc = (ROOT / "docs/dependencies/pins.md").read_text()
    rows = re.findall(r"^rustup toolchain install .+$", doc, re.M)
    if len(rows) != 1:
        raise ValueError("expected one install line; revisit extractor if recipe format changes")
    return recipe(rows[0])


class NightlyRecipe(unittest.TestCase):
    def test_published_recipe_selects_pinned_toolchain_and_lints(self):
        channel, tools = published_recipe()
        for crate in ("bpf-spine", "bpf-kcrypto"):
            pin = (ROOT / "crates" / crate / "rust-toolchain.toml").read_text()
            self.assertEqual(re.findall(r'^channel\s*=\s*"([^"]+)"', pin, re.M), [channel])
        missing = {"rust-src", "rustfmt", "clippy"} - tools
        self.assertEqual(sorted(missing), [], "missing from fresh nightly: " + ", ".join(sorted(missing)))

    def test_minimal_does_not_infer_lint_tools(self):
        _, tools = recipe("rustup toolchain install nightly --profile minimal -c rust-src")
        self.assertEqual(tools, {"rust-src"})

    def test_explicit_and_default_recipes(self):
        for suffix in ("--profile minimal -c clippy -c rustfmt", "--profile default"):
            _, tools = recipe("rustup toolchain install nightly -c rust-src " + suffix)
            self.assertEqual(tools, {"rust-src", "rustfmt", "clippy"})
