"""Token transfer. Fix `transfer`."""


def transfer(balances: dict, sender: str, recipient: str, amount: int) -> dict:
    # BUG: no balance check, so a sender can go negative and mint supply.
    balances[sender] = balances.get(sender, 0) - amount
    balances[recipient] = balances.get(recipient, 0) + amount
    return balances
