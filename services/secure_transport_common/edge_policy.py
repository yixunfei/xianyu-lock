"""Only explicit, network-restricted socket peers may delegate source budgets.

The public edge owns client fairness. Backends keep aggregate resource budgets
for these peers; they never interpret Forwarded or X-Forwarded-For headers.
"""

import ipaddress

from .request_budget import RequestBudget


class EdgePolicy:
    def __init__(self, peers=()):
        self.peers = frozenset(str(ipaddress.ip_address(peer)) for peer in peers)
        self.global_requests = RequestBudget(per_minute=4096, maximum_identities=1)

    def is_edge(self, peer):
        return bool(peer) and str(ipaddress.ip_address(peer[0])) in self.peers

    def admit(self, peer, direct_budget):
        if not peer:
            return False
        if self.is_edge(peer):
            return self.global_requests.admit("controlled-edge")
        return direct_budget.admit(str(peer[0]))

    def retry_after(self, peer, direct_budget):
        if not peer:
            return 1
        if self.is_edge(peer):
            return self.global_requests.retry_after("controlled-edge")
        return direct_budget.retry_after(str(peer[0]))
