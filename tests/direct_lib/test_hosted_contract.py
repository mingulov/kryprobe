# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline mutation controls for why the native lane has an asymmetric trace."""
import unittest

from hosted import expect_directional


def rows(a, b):
    return [("fixture", a), ("fixture", b)]


class DirectionalOracle(unittest.TestCase):
    def test_symmetric_control_is_necessary_but_not_discriminating(self):
        for pair in [(48, 48), (48, 48)[::-1], (48,) * 2, (96 // 2,) * 2]:
            expect_directional(rows(*pair), [48, 48])

    def test_edge_identity_and_exactness_survive_one_way_control(self):
        # All ordered nonnegative alternatives through the reference bound;
        # also explicitly reject aliases, swapped edges, total-only, rounding,
        # out-of-range values and missing results. Retaining just total=7
        # would accept eight possibilities, not just the correct one.
        for enc in range(8):
            for dec in range(8):
                if (enc, dec) == (7, 0):
                    expect_directional(rows(enc, dec), [7, 0])
                else:
                    with self.assertRaises(AssertionError):
                        expect_directional(rows(enc, dec), [7, 0])
        for pair in ((0, 7), (7, 7), (0, 0), (3, 4), (4, 3), (8, 0), (7, None), (7, False)):
            with self.assertRaises(AssertionError):
                expect_directional(rows(*pair), [7, 0])
