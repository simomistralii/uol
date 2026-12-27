"""curvecheck: an evaluation of elliptic curves against the SafeCurves criteria.

The package answers one question per curve, with the working shown: do the
parameters follow from their documented seed, does the curve meet the criteria
that make a discrete-log curve safe to implement, and what should a reader
conclude. It computes what can be computed, cites what cannot, and says which is
which.

Nothing here breaks a curve. The lab's subject is the parameter sets, not
implementations, and no result here recovers a key at any real size.
"""

from __future__ import annotations

from . import bounds, claims, criteria, curves, ecdlp, field, points, report, seed, sources, standards
from .curves import CURVES, ORDER, Curve, resolve
from .report import Report
from .verdict import Verdict

__version__ = "0.1.1"

__all__ = [
    "CURVES",
    "ORDER",
    "Curve",
    "Report",
    "Verdict",
    "__version__",
    "bounds",
    "claims",
    "criteria",
    "curves",
    "ecdlp",
    "field",
    "points",
    "report",
    "resolve",
    "seed",
    "sources",
    "standards",
]
