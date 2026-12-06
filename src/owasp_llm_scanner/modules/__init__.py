from __future__ import annotations

from .base import Module
from .garak import GarakModule
from .manual import ManualModule
from .probes import ProbesModule
from .promptfoo import PromptfooModule
from .static import StaticModule
from .supply_chain import SupplyChainModule

REGISTRY: dict[str, type[Module]] = {
    "probes": ProbesModule,
    "promptfoo": PromptfooModule,
    "garak": GarakModule,
    "supply_chain": SupplyChainModule,
    "static": StaticModule,
    "manual": ManualModule,
}
