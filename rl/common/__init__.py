"""Miles hook modules resolved as ``common.*`` from the launch contract.

The launch script names three entry points here:

- :func:`common.harbor_abort.generate` — ``--custom-generate-function-path``,
  the rollout generator wrapper that turns infrastructure faults into an
  explicit abort instead of a silently empty rollout group.
- :func:`harbor_rollout.reward_func` — ``--custom-rm-path``, one sample's
  scalar reward under the public Section 6.1 law.
- :func:`harbor_rollout.check_no_infra_failure` —
  ``--dynamic-sampling-filter-path``, the filter that drops infrastructure
  failures and keeps genuine zero-reward rollouts in the batch.

Both modules are stdlib-only, ship neutral defaults, and read no task content.
"""

from common.harbor_abort import InfraAbort, clear_provider, generate, register_provider
from common.harbor_rollout import (
    check_no_infra_failure,
    filter_infra_failures,
    infra_failure_reason,
    is_infra_exception,
    is_infra_failure,
    reward_func,
)

__all__ = [
    "InfraAbort",
    "generate",
    "register_provider",
    "clear_provider",
    "reward_func",
    "check_no_infra_failure",
    "filter_infra_failures",
    "is_infra_failure",
    "infra_failure_reason",
    "is_infra_exception",
]
