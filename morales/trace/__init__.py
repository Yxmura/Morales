"""Reusable trace-level RL data conversion and custom loss (Miles hooks).

Generic, dependency-light building blocks any RL engineer can reuse:

- :func:`convert_with_echo_masks` — Miles
  ``--custom-convert-samples-to-train-data-path`` hook producing echo
  observation masks, action-fork weights, and RLTL;DR insight masks.
- :func:`up_echo_loss` — Miles ``--loss-type custom_loss`` hook implementing
  UP-GRPO plus ECHO and RLTL;DR auxiliary cross-entropy terms.

Both are stdlib-only in the default install (the loss uses torch
automatically when torch is installed; see the ``torch`` extra).
"""

from morales.trace.data import convert_with_echo_masks, normalize_fork_weights
from morales.trace.loss import ECHO_COEF, RLTL_COEF, token_policy_term, up_echo_loss

__all__ = [
    "convert_with_echo_masks",
    "normalize_fork_weights",
    "up_echo_loss",
    "token_policy_term",
    "ECHO_COEF",
    "RLTL_COEF",
]
